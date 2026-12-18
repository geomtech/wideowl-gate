package gate

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testKey = "wideowl_abcdefghijkl_secretsecretsecretsecretsecretsecretsecret1"

func fakeAPI(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	var slept []time.Duration
	return &Client{BaseURL: srv.URL, APIKey: testKey, Sleep: func(ctx context.Context, d time.Duration) error {
		slept = append(slept, d)
		return ctx.Err()
	}}
}

func TestClientRetriesTransientErrors(t *testing.T) {
	var n atomic.Int32
	c := fakeAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testKey {
			t.Errorf("auth header %q", r.Header.Get("Authorization"))
		}
		switch n.Add(1) {
		case 1:
			w.WriteHeader(http.StatusBadGateway)
		case 2:
			w.Header().Set("Retry-After", "3")
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			w.Write([]byte(`{"id":"r1","productId":"p1","version":"1.0.0","sbomCount":1}`))
		}
	})
	var waits []time.Duration
	c.Sleep = func(ctx context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	r, err := c.GetRelease(context.Background(), "o", "r1")
	if err != nil || r.Version != "1.0.0" || n.Load() != 3 {
		t.Fatalf("release %+v err %v after %d calls", r, err, n.Load())
	}
	if len(waits) != 2 || waits[1] != 3*time.Second {
		t.Fatalf("waits %v (Retry-After must be honored)", waits)
	}
}

func TestClientErrorsMapToExitCodes(t *testing.T) {
	cases := []struct {
		status int
		calls  int32
		hint   string
	}{
		{http.StatusUnauthorized, 1, "WIDEOWL_API_KEY"},
		{http.StatusForbidden, 1, "data:read"},
		{http.StatusNotFound, 1, "belongs to that organization"},
		{http.StatusServiceUnavailable, 5, "503"},
	}
	for _, tc := range cases {
		var n atomic.Int32
		c := fakeAPI(t, func(w http.ResponseWriter, r *http.Request) {
			n.Add(1)
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(tc.status)
			w.Write([]byte(`{"title":"x","detail":"Problem detail."}`))
		})
		c.Sleep = func(context.Context, time.Duration) error { return nil }
		_, err := c.GetRelease(context.Background(), "o", "r")
		if ExitCode(err) != ExitAPI || n.Load() != tc.calls {
			t.Fatalf("%d: exit %d after %d calls: %v", tc.status, ExitCode(err), n.Load(), err)
		}
		if !strings.Contains(err.Error(), tc.hint) || !strings.Contains(err.Error(), "Problem detail") {
			t.Errorf("%d: message %q", tc.status, err)
		}
		if strings.Contains(err.Error(), "secretsecret") {
			t.Fatalf("error echoes the key: %v", err)
		}
	}
}

func TestClientTimeouts(t *testing.T) {
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	c := fakeAPI(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	})
	c.RequestTTL = 50 * time.Millisecond
	c.Sleep = sleepCtx

	// A server that never answers exhausts the run's deadline: timeout, not API error.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := c.GetRelease(ctx, "o", "r")
	if ExitCode(err) != ExitTimeout {
		t.Fatalf("exit %d: %v", ExitCode(err), err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("deadline not enforced")
	}
	// Without a run deadline, unanswered attempts end as an API error after the retries.
	c.MaxRetries = 1
	c.Sleep = func(context.Context, time.Duration) error { return nil }
	_, err = c.GetRelease(context.Background(), "o", "r")
	if ExitCode(err) != ExitAPI || !strings.Contains(err.Error(), "no answer within") {
		t.Fatalf("exit %d: %v", ExitCode(err), err)
	}
}

func TestClientRejectsUnexpectedBodies(t *testing.T) {
	c := fakeAPI(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>proxy login</html>")) })
	_, err := c.GetRelease(context.Background(), "o", "r")
	if ExitCode(err) != ExitAPI || !strings.Contains(err.Error(), "unexpected answer") {
		t.Fatalf("%v", err)
	}
}
