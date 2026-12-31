package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

var tracer = otel.Tracer("github.com/bojanrajkovic/op-gate")

// The op-forward client gives up after OP_FORWARD_FETCH_TIMEOUT_MS plus 5s
// (305s with the recommended 300000), and the shim then runs the local op. The
// sum of these timeouts must be less than 305s, so that the client is still
// waiting when op finishes.
const (
	approvalTimeout = 4 * time.Minute
	opTimeout       = 30 * time.Second
)

// allowed maps each permitted op subcommand to its permitted second word.
// nil means the subcommand takes no second word (its next argument is data).
// The subcommand must be the first argument: flags before it are rejected,
// because telling a flag's value from a subcommand needs op's flag table.
var allowed = map[string][]string{
	"read":     nil,
	"whoami":   nil,
	"item":     {"get", "list"},
	"vault":    {"get", "list"},
	"document": {"get"},
}

func checkArgs(args []string) error {
	if len(args) == 0 {
		return errors.New("no command given")
	}
	verbs, ok := allowed[args[0]]
	if !ok {
		return fmt.Errorf("%q is not allowed", args[0])
	}
	if verbs != nil && (len(args) < 2 || !slices.Contains(verbs, args[1])) {
		return fmt.Errorf("%q is not allowed", strings.Join(args[:min(2, len(args))], " "))
	}
	return nil
}

// subcommand names the command for logs and spans without its arguments,
// which carry item and vault names.
func subcommand(args []string) string {
	if checkArgs(args) != nil {
		return "rejected"
	}
	if allowed[args[0]] == nil {
		return args[0]
	}
	return args[0] + " " + args[1]
}

// client identifies the sender of a request. The name comes from the token and
// isn't verified. The ID is a hash of the whole token, so it differs between two
// clients that use the same name.
type client struct {
	name string // usually the client's hostname
	id   string // hex SHA-256 of the whole token
}

// short is the client's ID as shown on the approval page, in logs, and in spans.
func (c client) short() string { return c.id[:8] }

func (c client) String() string { return c.name + " (" + c.short() + ")" }

var clientName = regexp.MustCompile(`^[a-z0-9.-]{1,32}$`)

var errNoClient = errors.New(`this client has no token. If access.token is missing or holds "placeholder", create one:
  dir="${OP_FORWARD_TOKEN_DIR:-$HOME/.cache/op-forward}"
  name=$(hostname -s | tr 'A-Z' 'a-z' | tr -c 'a-z0-9.\n-' '-' | cut -c1-32)
  printf '%s:%s\n2099-01-01T00:00:00Z\n' "$name" "$(openssl rand -hex 32)" > "$dir/access.token"
  chmod 600 "$dir/access.token"
Otherwise don't replace it; ask the owner`)

// parseClient reads the client from the op-forward shim's Authorization
// header, "Bearer <name>:<secret>", where the token is the first line of the
// client's access.token.
func parseClient(header string) (client, error) {
	token, ok := strings.CutPrefix(header, "Bearer ")
	name, secret, _ := strings.Cut(token, ":")
	if !ok || !clientName.MatchString(name) || len(secret) < 32 {
		return client{}, errNoClient
	}
	sum := sha256.Sum256([]byte(token))
	return client{name: name, id: hex.EncodeToString(sum[:])}, nil
}

// opRequest and result mirror op-forward's internal/executor Request and Result.
type opRequest struct {
	Args []string `json:"args"`
}

type result struct {
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	ExitCode int    `json:"exit_code"`

	opFailed bool // true if op ran and then failed or timed out; false if op-gate rejected the request or the owner denied it
}

func fail(format string, a ...any) result {
	return result{Stderr: "op-gate: " + fmt.Sprintf(format, a...) + "\n", ExitCode: 1}
}

type server struct {
	// ask blocks until the owner approves or denies request id, or until ctx
	// ends.
	ask             func(ctx context.Context, id string, c client, args []string) (verdict, error)
	run             func(ctx context.Context, args []string) result
	approvalTimeout time.Duration
	opTimeout       time.Duration
	metrics         *requestMetrics
}

// handle returns the result to send back, and the request's outcome for logs,
// spans, and metrics. It never returns exit code 127: the op-forward shim reads 127 as
// "proxy unavailable" and silently runs the local op instead.
func (s *server) handle(ctx context.Context, id string, c client, args []string) (result, string) {
	if err := checkArgs(args); err != nil {
		return fail("%v", err), "rejected"
	}

	actx, cancel := context.WithTimeout(ctx, s.approvalTimeout)
	defer cancel()
	v, err := s.ask(actx, id, c, args)
	switch {
	case ctx.Err() != nil:
		return fail("client disconnected"), "disconnected"
	// A Pushover request that times out returns an error that matches
	// context.DeadlineExceeded, so only actx.Err() shows that the approval
	// window has ended.
	case err != nil && actx.Err() != nil:
		return fail("no approval within %s", s.approvalTimeout), "timeout"
	case err != nil:
		return fail("%v", err), "error"
	case v == verdictDenied:
		return fail("denied"), v.String()
	}

	rctx, cancel := context.WithTimeout(ctx, s.opTimeout)
	defer cancel()
	res := s.run(rctx, args)
	if res.ExitCode == 127 {
		res.ExitCode = 1
		res.Stderr = "op-gate: op exited 127\n" + res.Stderr
	}
	res.opFailed = res.ExitCode != 0
	return res, v.String()
}

// execute returns HTTP 200 even when it rejects a command, because the
// op-forward shim runs the local op after any other status. If it can't decode
// the body, execute returns 400 and doesn't log or count the request.
func (s *server) execute(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	var req opRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	id := newID()
	ctx, span := tracer.Start(r.Context(), "op_gate.request")
	defer span.End()

	logAttrs := []any{"request_id", id, "subcommand", subcommand(req.Args)}
	var res result
	var outcome, clientID string
	c, err := parseClient(r.Header.Get("Authorization"))
	if err != nil {
		res, outcome = fail("%v", err), "no_client"
	} else {
		res, outcome = s.handle(ctx, id, c, req.Args)
		clientID = c.short()
		span.SetAttributes(attribute.String("op_gate.client_id", clientID), attribute.String("op_gate.client_name", c.name))
		logAttrs = append(logAttrs, "client_id", clientID, "client_name", c.name)
	}
	elapsed := time.Since(start)

	span.SetAttributes(
		attribute.String("op_gate.request_id", id),
		attribute.String("op_gate.subcommand", subcommand(req.Args)),
		attribute.String("op_gate.outcome", outcome),
		attribute.Int("op_gate.exit_code", res.ExitCode),
	)

	s.metrics.record(ctx, outcome, subcommand(req.Args), res.opFailed, clientID, elapsed)

	slog.InfoContext(ctx, "request", append(logAttrs, "outcome", outcome,
		"exit_code", res.ExitCode, "duration_ms", elapsed.Milliseconds())...)

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(res); err != nil {
		slog.WarnContext(ctx, "writing response", "request_id", id, "err", err)
	}
}

// runOp runs op with an environment holding only what op needs, so an
// approved command can never print op-gate's other configuration.
func runOp(ctx context.Context, args []string) result {
	ctx, span := tracer.Start(ctx, "op.run")
	defer span.End()

	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "op", args...)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"OP_SERVICE_ACCOUNT_TOKEN=" + os.Getenv("OP_SERVICE_ACCOUNT_TOKEN"),
	}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = time.Second // don't wait on pipes held open by a killed op's children
	err := cmd.Run()

	res := result{Stdout: stdout.String(), Stderr: stderr.String()}
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case ctx.Err() != nil:
		res.Stderr += "op-gate: op did not finish in time\n"
		res.ExitCode = 1
	case errors.As(err, &exitErr):
		res.ExitCode = exitErr.ExitCode()
	default:
		res.Stderr += fmt.Sprintf("op-gate: running op: %v\n", err)
		res.ExitCode = 1
	}

	span.SetAttributes(attribute.String("op_gate.subcommand", subcommand(args)), attribute.Int("op.exit_code", res.ExitCode))
	if res.ExitCode != 0 {
		span.SetStatus(codes.Error, "op failed")
	}
	return res
}
