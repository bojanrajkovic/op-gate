package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// state is where an approval request stands. pending is the only state that
// changes; the others are final.
type state int

const (
	pending state = iota
	approved
	approvedAndCached // approved, and the same command runs again without asking for a while
	denied
	expired // the client gave up or the approval window closed
	failed  // the notification couldn't be sent
)

func (s state) String() string {
	return [...]string{"pending", "approved", "approved and cached", "denied", "expired", "failed"}[s]
}

// settle returns a request's state after an attempt to change it from `from` to
// `to`, and whether the state changed. Only a pending request changes, so a tap
// can't revive an expired request, and a deadline can't undo an approval.
func settle(from, to state) (state, bool) {
	if from != pending {
		return from, false
	}
	return to, true
}

// verdict is what ask decided. verdictDenied is the zero value, so an error
// path that returns verdict(0) can never be read as an approval.
type verdict int

const (
	verdictDenied verdict = iota
	verdictApproved
	verdictApprovedAndCached
	verdictCacheHit // a cached approval allowed it; nobody was asked
)

// String is the request's outcome in logs and spans.
func (v verdict) String() string {
	return [...]string{"denied", "approved", "approved_and_cached", "cache_hit"}[v]
}

// verdictOf maps a request's final state to ask's answer.
func verdictOf(st state) verdict {
	switch st {
	case approved:
		return verdictApproved
	case approvedAndCached:
		return verdictApprovedAndCached
	default:
		return verdictDenied
	}
}

// A cached approval expires after cacheIdle without use, or cacheMax after the
// owner approved it, whichever comes first.
const (
	cacheIdle = 5 * time.Minute
	cacheMax  = time.Hour
)

type cachedApproval struct {
	by                   string // ID of the request whose tap created it
	approvedAt, lastUsed time.Time
}

// fresh reports whether the approval still allows a command at now.
func (e cachedApproval) fresh(now time.Time) bool {
	return now.Sub(e.lastUsed) < cacheIdle && now.Sub(e.approvedAt) < cacheMax
}

// cacheKey joins the client's ID and args with NUL, which neither a hex ID
// nor an argument can contain, so two different requests never share a key.
func cacheKey(c client, args []string) string {
	return c.id + "\x00" + strings.Join(args, "\x00")
}

var errUnknownRequest = errors.New("unknown or expired request")

type approval struct {
	client  client
	args    []string
	state   state
	session *webauthn.SessionData // the current passkey challenge; single use
	decided chan state            // receives the final state once
}

// approvals tracks requests waiting on the owner. It holds every request in
// memory, so op-gate runs as a single replica.
type approvals struct {
	baseURL   string // where the approval page is served, e.g. https://op-gate.example.com
	notify    func(ctx context.Context, link string) error
	keep      time.Duration // how long a final request's page still shows its outcome
	nameCache *nameCache    // names the IDs in a command for its page; nil looks nothing up

	mu   sync.Mutex
	reqs map[string]*approval
	// shortcut: entries are removed only when looked up, so an approval for a
	// command that never runs again stays in memory. One owner creates
	// too few approvals for this to matter. Add a periodic sweep if that changes.
	cache map[string]cachedApproval // by cacheKey
}

func newApprovals(baseURL string, notify func(context.Context, string) error) *approvals {
	return &approvals{baseURL: baseURL, notify: notify, keep: 10 * time.Minute, reqs: map[string]*approval{},
		cache: map[string]cachedApproval{}}
}

func newID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// ask returns verdictCacheHit if a cached approval covers args. Otherwise it
// opens request id, sends the owner a link to its page, and waits for a
// decision or for ctx to end.
func (a *approvals) ask(ctx context.Context, id string, c client, args []string) (verdict, error) {
	if by, ok := a.cached(c, args); ok {
		trace.SpanFromContext(ctx).SetAttributes(attribute.String("op_gate.approved_by", by))
		slog.InfoContext(ctx, "cached approval used", "request_id", id, "approved_by", by)
		return verdictCacheHit, nil
	}

	r := &approval{client: c, args: args, state: pending, decided: make(chan state, 1)}
	a.mu.Lock()
	a.reqs[id] = r
	a.mu.Unlock()

	if err := a.notify(ctx, a.baseURL+"/approve/"+id); err != nil {
		a.decide(id, failed)
		return verdictDenied, fmt.Errorf("sending notification: %w", err)
	}
	// Warm the names while the notification reaches the phone, so the page needn't wait.
	go a.nameCache.describe(context.WithoutCancel(ctx), id, args)

	select {
	case st := <-r.decided:
		return verdictOf(st), nil
	case <-ctx.Done():
		// The owner may have approved just before the deadline. When both
		// channels are ready, select picks one at random, so check the request's
		// final state.
		if st, _ := a.decide(id, expired); st != expired {
			return verdictOf(st), nil
		}
		return verdictDenied, ctx.Err()
	}
}

// decide tries to change request id's state to `to`, and returns the resulting
// state. See settle.
func (a *approvals) decide(id string, to state) (state, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	r, ok := a.reqs[id]
	if !ok {
		return 0, errUnknownRequest
	}
	st, moved := settle(r.state, to)
	if moved {
		r.state = st
		r.session = nil
		r.decided <- st
		if st == approvedAndCached {
			now := time.Now()
			a.cache[cacheKey(r.client, r.args)] = cachedApproval{by: id, approvedAt: now, lastUsed: now}
		}
		time.AfterFunc(a.keep, func() {
			a.mu.Lock()
			delete(a.reqs, id)
			a.mu.Unlock()
		})
	}
	return st, nil
}

// cached reports whether a fresh cached approval covers args from client c,
// and which request created it. A hit counts as a use; a stale entry is dropped.
func (a *approvals) cached(c client, args []string) (by string, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	key := cacheKey(c, args)
	e, ok := a.cache[key]
	if !ok {
		return "", false
	}
	now := time.Now()
	if !e.fresh(now) {
		delete(a.cache, key)
		return "", false
	}
	e.lastUsed = now
	a.cache[key] = e
	return e.by, true
}

// view returns request id's client, command, and state for its page.
func (a *approvals) view(id string) (client, []string, state, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	r, ok := a.reqs[id]
	if !ok {
		return client{}, nil, 0, false
	}
	return r.client, r.args, r.state, true
}

// setSession stores a fresh passkey challenge for a pending request.
func (a *approvals) setSession(id string, s *webauthn.SessionData) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	r, ok := a.reqs[id]
	switch {
	case !ok:
		return errUnknownRequest
	case r.state != pending:
		return fmt.Errorf("request is %s", r.state)
	}
	r.session = s
	return nil
}

// takeSession returns and clears request id's challenge, so each challenge
// allows only one attempt, even if it fails.
func (a *approvals) takeSession(id string) (*webauthn.SessionData, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	r, ok := a.reqs[id]
	if !ok || r.state != pending || r.session == nil {
		return nil, false
	}
	s := r.session
	r.session = nil
	return s, true
}
