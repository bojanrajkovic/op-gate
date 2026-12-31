package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/singleflight"
)

// The approval page names the vaults and items that a command refers to by ID.
// The names come from a snapshot of everything the service account can read.
// op-gate reuses a snapshot for namesTTL. If an ID isn't in the snapshot, or the
// last refresh failed, op-gate refreshes sooner. It still waits namesRetry
// between refreshes, because 1Password limits how many requests a service
// account can make.
const (
	namesTTL   = 10 * time.Minute
	namesRetry = 30 * time.Second
	namesWait  = 5 * time.Second // how long the page waits on a refresh
)

const namesFailed = "Couldn't look up names."

var opID = regexp.MustCompile(`^[a-z0-9]{26}$`)

// itemRef is an item ID from a command. vault is the ID or name of the vault
// that the command specifies for the item, or "" if it doesn't specify one.
type itemRef struct{ id, vault string }

// refs are the vault and item IDs in a command's arguments, each listed once.
// Names aren't refs: the page already shows them as typed.
type refs struct {
	vaults []string
	items  []itemRef
}

func (r refs) count() int { return len(r.vaults) + len(r.items) }

func (r *refs) addVault(id string) {
	if !slices.Contains(r.vaults, id) {
		r.vaults = append(r.vaults, id)
	}
}

func (r *refs) addItem(it itemRef) {
	if !slices.Contains(r.items, it) {
		r.items = append(r.items, it)
	}
}

func findRefs(args []string) refs {
	var r refs
	var vault string
	var bare []string
	for i := 1; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--vault" && i+1 < len(args):
			i++
			vault = args[i]
		case strings.HasPrefix(a, "--vault="):
			vault = strings.TrimPrefix(a, "--vault=")
		case strings.HasPrefix(a, "op://"):
			seg := strings.SplitN(strings.TrimPrefix(a, "op://"), "/", 3)
			if opID.MatchString(seg[0]) {
				r.addVault(seg[0])
			}
			if len(seg) > 1 && opID.MatchString(seg[1]) {
				r.addItem(itemRef{seg[1], seg[0]})
			}
		// shortcut: findRefs treats every argument shaped like an ID as an ID,
		// including names of that shape and other flags' values (--account <id>).
		// The page shows those as not found. Telling them apart needs op's flag
		// table and a lookup by name.
		case opID.MatchString(a):
			bare = append(bare, a)
		}
	}
	if opID.MatchString(vault) {
		r.addVault(vault)
	}
	for _, id := range bare {
		switch args[0] {
		case "vault":
			r.addVault(id)
		case "item", "document":
			r.addItem(itemRef{id, vault})
		}
	}
	return r
}

type itemEntry struct {
	title string
	vault string // vault ID
}

// snapshot maps the IDs the service account can read to names.
type snapshot struct {
	vaults map[string]string // vault ID -> name
	items  map[string]itemEntry
}

// vaultLine returns the approval page's line for the vault with this ID.
func (s snapshot) vaultLine(id string) string {
	if name, ok := s.vaults[id]; ok {
		return "vault " + id[:8] + " = " + name
	}
	return "vault " + id[:8] + " not found"
}

// itemLine returns the approval page's line for r. If the command specifies a
// vault, itemLine reports an item in any other vault as not found, as op does.
func (s snapshot) itemLine(r itemRef) string {
	head := "item " + r.id[:8]
	it, ok := s.items[r.id]
	switch {
	case !ok:
		return head + " not found"
	case r.vault != "" && r.vault != it.vault && !strings.EqualFold(r.vault, s.vaults[it.vault]):
		return head + " not found in " + s.vaultLabel(r.vault)
	}
	return head + " = " + it.title
}

// vaultLabel returns the vault's name if v is a name or a known ID. For an
// unknown ID, it returns "vault" and the first 8 characters.
func (s snapshot) vaultLabel(v string) string {
	if name, ok := s.vaults[v]; ok {
		return name
	}
	if opID.MatchString(v) {
		return "vault " + v[:8]
	}
	return v
}

// missing reports whether rs has an ID s doesn't know.
func (s snapshot) missing(rs refs) bool {
	for _, id := range rs.vaults {
		if _, ok := s.vaults[id]; !ok {
			return true
		}
	}
	for _, it := range rs.items {
		if _, ok := s.items[it.id]; !ok {
			return true
		}
	}
	return false
}

// describeRefs returns the approval page's lines for rs, and the number of IDs
// in rs that aren't in s. If the lookup failed, an ID can be missing because it
// was created after s was fetched. In that case, describeRefs replaces all the
// "not found" lines for missing IDs with a single namesFailed line.
func describeRefs(s snapshot, rs refs, lookupFailed bool) (lines []string, unknown int) {
	for _, id := range rs.vaults {
		if _, ok := s.vaults[id]; !ok {
			unknown++
			if lookupFailed {
				continue
			}
		}
		lines = append(lines, s.vaultLine(id))
	}
	for _, it := range rs.items {
		if _, ok := s.items[it.id]; !ok {
			unknown++
			if lookupFailed {
				continue
			}
		}
		lines = append(lines, s.itemLine(it))
	}
	if lookupFailed && unknown > 0 {
		lines = append(lines, namesFailed)
	}
	return lines, unknown
}

// needsRefresh decides whether to fetch a new snapshot, given the time since
// the last attempt, whether it failed, and whether the IDs wanted are missing.
func needsRefresh(age time.Duration, failed, missing bool) bool {
	switch {
	case age >= namesTTL:
		return true
	case age < namesRetry:
		return false
	default:
		return failed || missing
	}
}

// nameCache holds the last good snapshot and refreshes it as needsRefresh
// says. A nil *nameCache describes nothing.
type nameCache struct {
	list func(context.Context) (snapshot, error)

	mu    sync.Mutex
	snap  snapshot  // the last good snapshot
	err   error     // the last attempt's error
	at    time.Time // the last attempt; zero means never
	group singleflight.Group
}

// describe returns the approval page's lines for the vault and item IDs in
// args, which belong to request requestID.
func (c *nameCache) describe(ctx context.Context, requestID string, args []string) []string {
	rs := findRefs(args)
	if c == nil || rs.count() == 0 {
		return nil
	}
	ctx, span := tracer.Start(ctx, "op_gate.names")
	defer span.End()

	s, refreshed, err := c.snapshotFor(ctx, requestID, rs)
	lines, unknown := describeRefs(s, rs, err != nil)

	span.SetAttributes(
		attribute.String("op_gate.request_id", requestID),
		attribute.Int("op_gate.names.refs", rs.count()),
		attribute.Int("op_gate.names.unknown", unknown),
		attribute.Bool("op_gate.names.refreshed", refreshed),
	)
	if err != nil {
		span.SetStatus(codes.Error, "name lookup failed")
	}
	return lines
}

// snapshotFor returns the snapshot to describe rs with, whether this call
// waited for a refresh, and an error. The error is from the last refresh, or
// from ctx if ctx ended first. After a failed refresh, the snapshot is still
// the last good one. Concurrent callers share one refresh, which continues even
// if a caller's ctx ends.
func (c *nameCache) snapshotFor(ctx context.Context, requestID string, rs refs) (snapshot, bool, error) {
	c.mu.Lock()
	s, err, at := c.snap, c.err, c.at
	c.mu.Unlock()
	if !needsRefresh(time.Since(at), err != nil, s.missing(rs)) {
		return s, false, err
	}

	ch := c.group.DoChan("", func() (any, error) {
		fresh, err := c.list(context.WithoutCancel(ctx))
		if err != nil {
			slog.WarnContext(ctx, "looking up names", "request_id", requestID, "err", err)
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if err == nil {
			c.snap = fresh
		}
		c.err, c.at = err, time.Now()
		return c.snap, err
	})
	select {
	case r := <-ch:
		return r.Val.(snapshot), true, r.Err
	case <-ctx.Done():
		return s, true, ctx.Err()
	}
}

// listNames reads the ID and name of every vault and item the service account
// can read. It runs only list commands: op item get would return field values,
// putting secrets in op-gate's memory before anyone approved them.
func listNames(ctx context.Context, run func(context.Context, []string) result) (snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()

	var vaults []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	var items []struct {
		ID    string `json:"id"`
		Title string `json:"title"`
		Vault struct {
			ID string `json:"id"`
		} `json:"vault"`
	}
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error { return opJSON(gctx, run, &vaults, "vault", "list") })
	g.Go(func() error { return opJSON(gctx, run, &items, "item", "list") })
	if err := g.Wait(); err != nil {
		return snapshot{}, err
	}

	s := snapshot{vaults: make(map[string]string, len(vaults)), items: make(map[string]itemEntry, len(items))}
	for _, v := range vaults {
		s.vaults[v.ID] = v.Name
	}
	for _, it := range items {
		s.items[it.ID] = itemEntry{title: it.Title, vault: it.Vault.ID}
	}
	return s, nil
}

// opJSON runs op with args and --format json, and decodes its output into v.
func opJSON(ctx context.Context, run func(context.Context, []string) result, v any, args ...string) error {
	res := run(ctx, append(args, "--format", "json"))
	if res.ExitCode != 0 {
		return fmt.Errorf("op %s: %s", strings.Join(args, " "), strings.TrimSpace(res.Stderr))
	}
	if err := json.Unmarshal([]byte(res.Stdout), v); err != nil {
		return fmt.Errorf("op %s: %w", strings.Join(args, " "), err)
	}
	return nil
}
