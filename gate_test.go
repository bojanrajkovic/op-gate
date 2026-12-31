package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckArgs(t *testing.T) {
	tests := []struct {
		args []string
		ok   bool
	}{
		{[]string{"read", "op://Agent/x/credential"}, true},
		{[]string{"whoami"}, true},
		{[]string{"item", "get", "x", "--vault", "Agent", "--format", "json"}, true},
		{[]string{"item", "list", "--vault", "Agent"}, true},
		{[]string{"vault", "list"}, true},
		{[]string{"vault", "get", "Agent"}, true},
		{[]string{"document", "get", "kubeconfig"}, true},
		{nil, false},
		{[]string{"run", "--", "env"}, false},
		{[]string{"inject", "-i", "tpl"}, false},
		{[]string{"signin"}, false},
		{[]string{"item", "create", "--title", "x"}, false},
		{[]string{"item", "edit", "x"}, false},
		{[]string{"item"}, false},
		{[]string{"document", "list"}, false},
		{[]string{"--account", "x", "signin"}, false},
		{[]string{"--format", "json", "item", "get", "x"}, false},
	}
	for _, tt := range tests {
		err := checkArgs(tt.args)
		if (err == nil) != tt.ok {
			t.Errorf("checkArgs(%q) = %v, want ok=%v", tt.args, err, tt.ok)
		}
	}
}

func mustClient(token string) client {
	c, err := parseClient("Bearer " + token)
	if err != nil {
		panic(err)
	}
	return c
}

var (
	testClient  = mustClient("junction:" + strings.Repeat("s", 32))
	otherClient = mustClient("devbox:" + strings.Repeat("s", 32))
)

func TestParseClient(t *testing.T) {
	secret := strings.Repeat("s", 32)
	valid := []string{
		"Bearer junction:" + secret,
		"Bearer junction:abc:" + secret, // the secret may contain colons
		"Bearer a.b-c9:" + secret,
		"Bearer " + strings.Repeat("n", 32) + ":" + secret,
	}
	for _, h := range valid {
		if _, err := parseClient(h); err != nil {
			t.Errorf("parseClient(%q) = %v, want ok", h, err)
		}
	}
	invalid := []string{
		"",
		"Bearer placeholder",
		"Bearer junction" + secret,
		"Bearer :" + secret,
		"Bearer Junction:" + secret,
		"Bearer jun ction:" + secret,
		"Bearer " + strings.Repeat("n", 33) + ":" + secret,
		"Bearer junction:" + secret[1:],
		"junction:" + secret,
		"bearer junction:" + secret,
	}
	for _, h := range invalid {
		if _, err := parseClient(h); err == nil {
			t.Errorf("parseClient(%q) succeeded, want an error", h)
		}
	}

	c := mustClient("junction:" + secret)
	if c.name != "junction" || len(c.id) != 64 || c.short() != c.id[:8] {
		t.Errorf("client = %+v", c)
	}
	if c.id == mustClient("junction:"+strings.Repeat("t", 32)).id {
		t.Error("two tokens with the same name share an ID")
	}
}

// fakeServer returns a server whose approver answers with decide and whose
// runner records whether op ran.
func fakeServer(decide func(ctx context.Context) (verdict, error), res result) (*server, *bool) {
	ran := new(bool)
	return &server{
		ask: func(ctx context.Context, _ string, _ client, _ []string) (verdict, error) { return decide(ctx) },
		run: func(context.Context, []string) result {
			*ran = true
			return res
		},
		approvalTimeout: 50 * time.Millisecond,
		opTimeout:       time.Second,
	}, ran
}

func TestHandle(t *testing.T) {
	approve := func(context.Context) (verdict, error) { return verdictApproved, nil }
	waitForCtx := func(ctx context.Context) (verdict, error) {
		<-ctx.Done()
		return verdictDenied, ctx.Err()
	}
	okArgs := []string{"read", "op://Agent/x/credential"}

	t.Run("approved runs op and passes output through", func(t *testing.T) {
		s, ran := fakeServer(approve, result{Stdout: "secret", Stderr: "warn", ExitCode: 3})
		res, outcome := s.handle(context.Background(), "req1", testClient, okArgs)
		if !*ran || outcome != "approved" || res != (result{Stdout: "secret", Stderr: "warn", ExitCode: 3, opFailed: true}) {
			t.Fatalf("got %+v %q ran=%v", res, outcome, *ran)
		}
	})

	t.Run("approved and cached runs op", func(t *testing.T) {
		s, ran := fakeServer(func(context.Context) (verdict, error) { return verdictApprovedAndCached, nil }, result{Stdout: "secret"})
		res, outcome := s.handle(context.Background(), "req1", testClient, okArgs)
		if !*ran || outcome != "approved_and_cached" || res.Stdout != "secret" {
			t.Fatalf("got %+v %q ran=%v", res, outcome, *ran)
		}
	})

	t.Run("cache hit runs op", func(t *testing.T) {
		s, ran := fakeServer(func(context.Context) (verdict, error) { return verdictCacheHit, nil }, result{Stdout: "secret"})
		res, outcome := s.handle(context.Background(), "req1", testClient, okArgs)
		if !*ran || outcome != "cache_hit" || res.Stdout != "secret" {
			t.Fatalf("got %+v %q ran=%v", res, outcome, *ran)
		}
	})

	t.Run("denied", func(t *testing.T) {
		s, ran := fakeServer(func(context.Context) (verdict, error) { return verdictDenied, nil }, result{})
		res, outcome := s.handle(context.Background(), "req1", testClient, okArgs)
		if *ran || outcome != "denied" || res.ExitCode != 1 || !strings.Contains(res.Stderr, "denied") {
			t.Fatalf("got %+v %q ran=%v", res, outcome, *ran)
		}
	})

	t.Run("no approval in time", func(t *testing.T) {
		s, ran := fakeServer(waitForCtx, result{})
		res, outcome := s.handle(context.Background(), "req1", testClient, okArgs)
		if *ran || outcome != "timeout" || res.ExitCode != 1 {
			t.Fatalf("got %+v %q ran=%v", res, outcome, *ran)
		}
	})

	t.Run("Pushover request times out", func(t *testing.T) {
		s, ran := fakeServer(func(context.Context) (verdict, error) {
			return verdictDenied, fmt.Errorf("sending notification: %w", context.DeadlineExceeded)
		}, result{})
		s.approvalTimeout = time.Minute
		res, outcome := s.handle(context.Background(), "req1", testClient, okArgs)
		if *ran || outcome != "error" || res.ExitCode != 1 || !strings.Contains(res.Stderr, "sending notification") {
			t.Fatalf("got %+v %q ran=%v", res, outcome, *ran)
		}
	})

	t.Run("client disconnects", func(t *testing.T) {
		s, ran := fakeServer(waitForCtx, result{})
		s.approvalTimeout = time.Minute
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, outcome := s.handle(ctx, "req1", testClient, okArgs)
		if *ran || outcome != "disconnected" {
			t.Fatalf("got %q ran=%v", outcome, *ran)
		}
	})

	t.Run("rejected command never asks", func(t *testing.T) {
		asked := false
		s, ran := fakeServer(func(context.Context) (verdict, error) { asked = true; return verdictApproved, nil }, result{})
		res, outcome := s.handle(context.Background(), "req1", testClient, []string{"run", "--", "env"})
		if asked || *ran || outcome != "rejected" || res.ExitCode != 1 {
			t.Fatalf("got %+v %q asked=%v ran=%v", res, outcome, asked, *ran)
		}
	})

	t.Run("op exit 127 becomes 1", func(t *testing.T) {
		s, _ := fakeServer(approve, result{Stderr: "boom\n", ExitCode: 127})
		res, _ := s.handle(context.Background(), "req1", testClient, okArgs)
		if res.ExitCode != 1 || !strings.HasPrefix(res.Stderr, "op-gate: op exited 127") {
			t.Fatalf("got %+v", res)
		}
	})
}

func TestExecuteEndpoint(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(newLogger(&logs))
	t.Cleanup(func() { slog.SetDefault(old) })

	s, _ := fakeServer(func(context.Context) (verdict, error) { return verdictApproved, nil }, result{Stdout: "ok"})
	req := httptest.NewRequest(http.MethodPost, "/op/execute", strings.NewReader(`{"args":["whoami"],"timeout_ms":300000}`))
	req.Header.Set("Authorization", "Bearer junction:"+strings.Repeat("s", 32))
	rec := httptest.NewRecorder()
	s.execute(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (anything else makes the client fall back to local op)", rec.Code)
	}
	var res result
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || res.Stdout != "ok" {
		t.Fatalf("body %q: %v", rec.Body.String(), err)
	}

	var line map[string]any
	if err := json.Unmarshal(logs.Bytes(), &line); err != nil {
		t.Fatalf("log %q: %v", logs.String(), err)
	}
	if _, ok := line["duration_ms"].(float64); !ok || line["msg"] != "request" || line["client_name"] != "junction" {
		t.Errorf("request line = %v, want a numeric duration_ms", line)
	}
	if _, ok := line["duration"]; ok {
		t.Errorf("request line still has duration: %v", line)
	}
}

func TestExecuteWithoutClient(t *testing.T) {
	asked := false
	s, ran := fakeServer(func(context.Context) (verdict, error) { asked = true; return verdictApproved, nil }, result{})
	req := httptest.NewRequest(http.MethodPost, "/op/execute", strings.NewReader(`{"args":["whoami"]}`))
	req.Header.Set("Authorization", "Bearer placeholder")
	rec := httptest.NewRecorder()
	s.execute(rec, req)

	var res result
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("%d %q: %v", rec.Code, rec.Body.String(), err)
	}
	if asked || *ran || res.ExitCode != 1 || !strings.Contains(res.Stderr, "openssl rand -hex 32") {
		t.Fatalf("got %+v asked=%v ran=%v", res, asked, *ran)
	}
}

func TestRunOp(t *testing.T) {
	// A fake op that prints its environment and exits with the code in its first argument.
	dir := t.TempDir()
	script := "#!/bin/sh\nenv | sort\necho to-stderr >&2\nexit \"$1\"\n"
	if err := os.WriteFile(filepath.Join(dir, "op"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "sa-token")
	t.Setenv("HA_TOKEN_REF", "should-not-leak")

	res := runOp(context.Background(), []string{"7"})
	if res.ExitCode != 7 || res.Stderr != "to-stderr\n" {
		t.Fatalf("got %+v", res)
	}
	if !strings.Contains(res.Stdout, "OP_SERVICE_ACCOUNT_TOKEN=sa-token") || strings.Contains(res.Stdout, "HA_TOKEN_REF") {
		t.Fatalf("environment not scrubbed:\n%s", res.Stdout)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := os.WriteFile(filepath.Join(dir, "op"), []byte("#!/bin/sh\nsleep 5\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if res := runOp(ctx, nil); res.ExitCode != 1 || !strings.Contains(res.Stderr, "did not finish") {
		t.Fatalf("timeout: got %+v", res)
	}
}
