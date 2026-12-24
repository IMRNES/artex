package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestClientCancellationIsNotRunnerUnavailable(t *testing.T) {
	for _, stage := range []string{"headers", "body"} {
		for _, reason := range []string{"cancel", "deadline"} {
			t.Run(stage+"/"+reason, func(t *testing.T) {
				entered := make(chan struct{})
				release := make(chan struct{})
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.Copy(io.Discard, r.Body)
					if stage == "body" {
						w.WriteHeader(http.StatusOK)
						w.(http.Flusher).Flush()
					}
					close(entered)
					<-release
				}))
				defer srv.Close()
				defer close(release)
				ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
				defer cancel()
				want := context.DeadlineExceeded
				if reason == "cancel" {
					want = context.Canceled
					go func() {
						select {
						case <-entered:
							cancel()
						case <-ctx.Done():
						}
					}()
				}
				_, err := NewClient(srv.URL, "").Exec(ctx, "1", ExecRequest{Argv: []string{"true"}})
				if !errors.Is(err, want) || !errors.Is(err, ErrRunnerCanceled) || IsUnavailable(err) {
					t.Fatalf("Exec error = %v, want %v and ErrRunnerCanceled without unavailability", err, want)
				}
			})
		}
	}
}

type cancelTestTransport func(*http.Request) (*http.Response, error)

func (f cancelTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type failedRunnerBody struct{}

func (failedRunnerBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (failedRunnerBody) Close() error             { return nil }

// A retryable failure that ends while the retry wait watches the context is a
// run cancellation too, not a runner outage (#1295).
func TestClientRetryWaitCancellationIsNotRunnerUnavailable(t *testing.T) {
	c := NewClient("http://runner.invalid", "")
	c.http.Transport = cancelTestTransport(func(*http.Request) (*http.Response, error) {
		return nil, &net.OpError{Op: "dial", Err: errors.New("connect: connection refused")}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := c.Exec(ctx, "1", ExecRequest{Argv: []string{"true"}})
	if !errors.Is(err, ErrRunnerCanceled) || !errors.Is(err, context.DeadlineExceeded) || IsUnavailable(err) {
		t.Fatalf("Exec error = %v, want ErrRunnerCanceled and deadline without unavailability", err)
	}
}

func TestClientLiveContextFailuresRemainUnavailable(t *testing.T) {
	for _, stage := range []string{"transport", "body", "http"} {
		t.Run(stage, func(t *testing.T) {
			c := NewClient("http://runner.invalid", "")
			c.http.Transport = cancelTestTransport(func(*http.Request) (*http.Response, error) {
				if stage == "transport" {
					return nil, context.DeadlineExceeded
				}
				if stage == "body" {
					return &http.Response{StatusCode: 200, Body: failedRunnerBody{}}, nil
				}
				return &http.Response{StatusCode: 503, Body: http.NoBody}, nil
			})
			_, err := c.Exec(context.Background(), "1", ExecRequest{Argv: []string{"true"}})
			if !IsUnavailable(err) {
				t.Fatalf("Exec error = %v, want unavailability", err)
			}
		})
	}
}

type failingExecBackend struct {
	Backend
	err error
}

func (b failingExecBackend) Exec(context.Context, string, ExecRequest) (ExecResponse, error) {
	return ExecResponse{}, b.err
}

// A backend can cancel an operation while the panel's request context remains
// live. Exercise the wire protocol: losing the error type over HTTP must not
// turn an operation failure into a task-wide sandbox outage.
func TestClientRemoteOperationFailureIsNotUnavailable(t *testing.T) {
	for _, tt := range []struct {
		name        string
		err         error
		unavailable bool
	}{
		{"canceled", context.Canceled, false},
		{"deadline", context.DeadlineExceeded, false},
		{"wrapped_canceled", fmt.Errorf("exec start: %w", context.Canceled), false},
		{"exec_error", errors.New("cannot prove exec completed"), false},
		{"docker_unavailable", ErrDockerUnavailable, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rs, err := NewRunnerServer("token", "test", failingExecBackend{err: tt.err})
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(rs.Handler())
			defer srv.Close()
			_, err = NewClient(srv.URL, "token").Exec(context.Background(), "1", ExecRequest{Argv: []string{"true"}})
			if err == nil || IsUnavailable(err) != tt.unavailable {
				t.Fatalf("Exec error = %v, want unavailable=%v", err, tt.unavailable)
			}
			if !tt.unavailable && !errors.Is(err, ErrBackendFailure) {
				t.Fatalf("Exec error = %v, want ErrBackendFailure", err)
			}
		})
	}
}

func TestDockerRequestCancellationIsNotUnavailable(t *testing.T) {
	for _, reason := range []string{"cancel", "deadline"} {
		t.Run(reason, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			want := context.Canceled
			if reason == "deadline" {
				ctx, cancel = context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
				want = context.DeadlineExceeded
			}
			cancel()
			b := NewDockerBackend(DockerConfig{})
			b.http.Transport = cancelTestTransport(func(*http.Request) (*http.Response, error) {
				return nil, ctx.Err()
			})
			if err := b.Ping(ctx); !errors.Is(err, want) || IsUnavailable(err) {
				t.Fatalf("Ping error = %v, want %v without unavailability", err, want)
			}
		})
	}
}
