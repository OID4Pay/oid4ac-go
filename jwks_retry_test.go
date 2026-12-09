// JWKS retry policy tests.
//
// Retry policy:
//
//   - JWKS fetch retries with exponential backoff + jitter (max 3
//     retries, base 100ms, max 5s).
//   - 5xx server errors retry.
//   - 4xx errors do not retry; surface immediately.
//   - Transport errors retry (treated as 5xx-equivalent).
//   - After the retry budget is exhausted, the SDK returns a
//     *NetworkError.
package oid4ac

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func newSequenceServer(statuses []int, bodies []string) *httptest.Server {
	var i int64
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		idx := int(atomic.AddInt64(&i, 1)) - 1
		if idx >= len(statuses) {
			idx = len(statuses) - 1
		}
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(statuses[idx])
		if idx < len(bodies) {
			fmt.Fprint(w, bodies[idx])
		}
	}))
}

func noSleep(time.Duration) {}

func TestJWKSFetchRetriesOn5xxThenSucceeds(t *testing.T) {
	srv := newSequenceServer(
		[]int{503, 200},
		[]string{`{"err":"x"}`, `{"keys":[]}`},
	)
	defer srv.Close()
	doc, err := FetchJWKS(context.Background(), srv.URL, FetchJWKSOptions{Sleep: noSleep})
	if err != nil {
		t.Fatalf("expected ok, got err: %v", err)
	}
	if doc == nil || doc.Keys == nil {
		t.Fatalf("expected JWKS with keys field")
	}
}

func TestJWKSFetchDoesNotRetryOn4xx(t *testing.T) {
	srv := newSequenceServer(
		[]int{404, 200},
		[]string{`{"err":"x"}`, `{"keys":[]}`},
	)
	defer srv.Close()
	_, err := FetchJWKS(context.Background(), srv.URL, FetchJWKSOptions{Sleep: noSleep})
	ne := AsNetworkError(err)
	if ne == nil {
		t.Fatalf("expected *NetworkError, got %T %v", err, err)
	}
	if ne.Code != "jwks_fetch_4xx" {
		t.Fatalf("expected code jwks_fetch_4xx, got %s", ne.Code)
	}
	if ne.Retryable {
		t.Fatalf("4xx must not be retryable")
	}
	if ne.StatusCode != 404 {
		t.Fatalf("expected status 404, got %d", ne.StatusCode)
	}
}

func TestJWKSFetchExhaustsRetryBudget(t *testing.T) {
	srv := newSequenceServer(
		[]int{500, 502, 503, 504},
		[]string{`{}`, `{}`, `{}`, `{}`},
	)
	defer srv.Close()
	_, err := FetchJWKS(context.Background(), srv.URL, FetchJWKSOptions{Sleep: noSleep})
	ne := AsNetworkError(err)
	if ne == nil {
		t.Fatalf("expected *NetworkError, got %T %v", err, err)
	}
	if ne.Code != "jwks_fetch_5xx" {
		t.Fatalf("expected code jwks_fetch_5xx, got %s", ne.Code)
	}
	if !ne.Retryable {
		t.Fatalf("5xx must be retryable=true")
	}
}

func TestJWKSFetchRetriesOnTransportError(t *testing.T) {
	// Create a server then close it so the first hit is a transport
	// failure; second attempt uses a new server. We do this by point
	// the transport at a server we control via a closure.
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("content-type", "application/json")
		fmt.Fprint(w, `{"keys":[]}`)
	}))
	defer good.Close()

	bad := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	bad.Close() // closed: every Dial fails

	// Custom http client that flips the URL on the second call.
	var calls int64
	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			n := atomic.AddInt64(&calls, 1)
			if n == 1 {
				return nil, errors.New("connection refused")
			}
			req2, _ := http.NewRequest(http.MethodGet, good.URL, nil)
			return http.DefaultTransport.RoundTrip(req2)
		}),
	}
	doc, err := FetchJWKS(context.Background(), good.URL, FetchJWKSOptions{
		Client: client,
		Sleep:  noSleep,
	})
	if err != nil {
		t.Fatalf("expected retry recovery, got err: %v", err)
	}
	if doc == nil {
		t.Fatalf("expected JWKS doc")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestJWKSFetchInvalidShapeNoRetry(t *testing.T) {
	srv := newSequenceServer([]int{200}, []string{`{"not_jwks":true}`})
	defer srv.Close()
	_, err := FetchJWKS(context.Background(), srv.URL, FetchJWKSOptions{Sleep: noSleep})
	ne := AsNetworkError(err)
	if ne == nil {
		t.Fatalf("expected *NetworkError, got %T %v", err, err)
	}
	if ne.Code != "jwks_invalid_shape" {
		t.Fatalf("expected jwks_invalid_shape, got %s", ne.Code)
	}
	if ne.Retryable {
		t.Fatalf("shape errors must be retryable=false")
	}
}

type trackingObserver struct {
	events []string
}

func (t *trackingObserver) OnJWKSFetchStart(string, int) { t.events = append(t.events, "start") }
func (t *trackingObserver) OnJWKSFetchOK(string, int)    { t.events = append(t.events, "ok") }
func (t *trackingObserver) OnJWKSFetchError(string, int, string) {
	t.events = append(t.events, "error")
}
func (t *trackingObserver) OnJWKSRetry(string, int, int) { t.events = append(t.events, "retry") }
func (t *trackingObserver) OnVerifyStart(string)         {}
func (t *trackingObserver) OnVerifyOK(string)            {}
func (t *trackingObserver) OnVerifyError(string, string) {}

func TestJWKSObserverEvents(t *testing.T) {
	srv := newSequenceServer([]int{503, 200}, []string{`{}`, `{"keys":[]}`})
	defer srv.Close()
	obs := &trackingObserver{}
	_, err := FetchJWKS(context.Background(), srv.URL, FetchJWKSOptions{
		Sleep:    noSleep,
		Observer: obs,
	})
	if err != nil {
		t.Fatalf("expected ok, got err: %v", err)
	}
	expected := []string{"start", "error", "retry", "start", "ok"}
	if len(obs.events) != len(expected) {
		t.Fatalf("expected %v, got %v", expected, obs.events)
	}
	for i, want := range expected {
		if obs.events[i] != want {
			t.Fatalf("event %d: want %q got %q", i, want, obs.events[i])
		}
	}
}
