package oid4ac

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultJWKSTTL is the default and the ceiling of a JWKSCache entry's
// lifetime. A response that carries a shorter Cache-Control max-age is
// cached for that long instead, one marked no-store is not cached, and a
// longer TTL or max-age is clamped to this value.
const DefaultJWKSTTL = 300 * time.Second

// DefaultJWKSTimeout caps the blocking GET; an unreachable JWKS
// must surface as a verifier error inside the SDK call rather than
// hanging the merchant request indefinitely.
const DefaultJWKSTimeout = 5 * time.Second

// DefaultMaxRetries is the retry budget for the JWKS fetch path
// (5xx + transport errors only; 4xx surfaces immediately).
const DefaultMaxRetries = 3

// DefaultRetryBase is the base delay for the exponential-backoff
// schedule (the actual delay is randomised between 0 and base*2^n,
// clamped at DefaultRetryMax).
const DefaultRetryBase = 100 * time.Millisecond

// DefaultRetryMax caps a single backoff sleep.
const DefaultRetryMax = 5 * time.Second

// MaxJWKSBodyBytes is the largest JWKS response body the SDK reads, 1 MiB.
// A larger body fails with code jwks_body_too_large.
const MaxJWKSBodyBytes = 1 << 20

// FetchJWKSOptions controls retry, timeout, and observability for
// a single JWKS fetch. Zero-value fields fall back to package
// defaults.
type FetchJWKSOptions struct {
	// Timeout bounds one attempt when the SDK builds the HTTP client.
	// Zero means DefaultJWKSTimeout. It does not apply to a Client the
	// caller supplies.
	Timeout time.Duration
	// MaxRetries is the number of retries after the first attempt. Zero
	// means DefaultMaxRetries.
	MaxRetries int
	// RetryBase is the base of the exponential backoff. Zero means
	// DefaultRetryBase.
	RetryBase time.Duration
	// RetryMax caps one backoff sleep. Zero means DefaultRetryMax.
	RetryMax time.Duration
	// Client is the HTTP client to use. Nil means a client with Timeout.
	// The SDK applies its own redirect rule on top of the client's: a
	// redirect is never followed, whatever the client's CheckRedirect says.
	Client *http.Client
	// Observer receives the JWKS fetch hooks. Nil means NoopObserver.
	Observer Observer
	// Sleep lets tests inject a fast no-op; defaults to time.Sleep.
	Sleep func(time.Duration)
}

func backoff(attempt int, base, maxDur time.Duration) time.Duration {
	exp := base << attempt
	if exp > maxDur || exp <= 0 {
		exp = maxDur
	}
	return time.Duration(rand.Int63n(int64(exp) + 1))
}

// jwksURLProblem returns why raw may not be fetched as a JWKS URL: the
// failure code (jwks_url_invalid or jwks_url_insecure) and a message, or two
// empty strings when it may. The URL must be absolute https; http is accepted
// only for localhost, 127.0.0.1 and ::1.
func jwksURLProblem(raw string) (code, problem string) {
	const insecure = "JWKS URL must use https (http is accepted only for localhost, 127.0.0.1 and ::1)"
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return "jwks_url_invalid", "JWKS URL is not a valid absolute URL"
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		if u.Hostname() == "" {
			return "jwks_url_invalid", "JWKS URL is not a valid absolute URL"
		}
		return "", ""
	case "http":
		host := strings.ToLower(u.Hostname())
		if host == "" {
			return "jwks_url_invalid", "JWKS URL is not a valid absolute URL"
		}
		if host == "localhost" || host == "127.0.0.1" || host == "::1" {
			return "", ""
		}
		return "jwks_url_insecure", insecure
	default:
		return "jwks_url_insecure", insecure
	}
}

// errRedirectRefused marks a redirect the SDK refuses to follow.
type errRedirectRefused struct{ target string }

func (e *errRedirectRefused) Error() string { return "redirect refused: " + e.target }

// jwksClient returns a copy of client that never follows a redirect: the
// 3xx response is returned to the fetch loop, which refuses it.
func jwksClient(client *http.Client) *http.Client {
	checked := *client
	checked.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &checked
}

// fetchMeta is what the cache reads from a response besides the document.
type fetchMeta struct {
	// maxAge is the Cache-Control max-age, capped at DefaultJWKSTTL; valid
	// only when hasMaxAge.
	maxAge    time.Duration
	hasMaxAge bool
	noStore   bool
}

// cacheControlMeta reads max-age and no-store from a Cache-Control header.
func cacheControlMeta(header http.Header) fetchMeta {
	var meta fetchMeta
	for _, value := range header.Values("Cache-Control") {
		for _, directive := range strings.Split(value, ",") {
			directive = strings.ToLower(strings.TrimSpace(directive))
			switch {
			case directive == "no-store":
				meta.noStore = true
			case strings.HasPrefix(directive, "max-age="):
				raw := strings.Trim(strings.TrimPrefix(directive, "max-age="), `"`)
				if seconds, err := strconv.ParseInt(raw, 10, 64); err == nil && seconds >= 0 {
					if seconds > int64(DefaultJWKSTTL/time.Second) {
						seconds = int64(DefaultJWKSTTL / time.Second)
					}
					meta.maxAge = time.Duration(seconds) * time.Second
					meta.hasMaxAge = true
				}
			}
		}
	}
	return meta
}

// FetchJWKS performs a blocking GET of a JWKS document with retries (max 3,
// base 100ms, max 5s, exp+jitter). The URL must be https; http is accepted
// only for localhost, 127.0.0.1 and ::1, and a redirect is never followed.
// The body is read up to MaxJWKSBodyBytes. Returns *NetworkError on
// transport, HTTP and body failures.
//
// The signature is (ctx, url, FetchJWKSOptions). Callers passing only an
// *http.Client should wrap it via FetchJWKSOptions{Client: c}.
func FetchJWKS(ctx context.Context, jwksURL string, opts FetchJWKSOptions) (*JWKSet, error) {
	doc, _, err := fetchJWKS(ctx, jwksURL, opts)
	return doc, err
}

func fetchJWKS(ctx context.Context, jwksURL string, opts FetchJWKSOptions) (*JWKSet, fetchMeta, error) {
	var none fetchMeta
	if code, problem := jwksURLProblem(jwksURL); problem != "" {
		return nil, none, &NetworkError{
			Code:      code,
			Message:   fmt.Sprintf("%s: %s", problem, jwksURL),
			Retryable: false,
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Timeout == 0 {
		opts.Timeout = DefaultJWKSTimeout
	}
	if opts.MaxRetries == 0 {
		opts.MaxRetries = DefaultMaxRetries
	}
	if opts.RetryBase == 0 {
		opts.RetryBase = DefaultRetryBase
	}
	if opts.RetryMax == 0 {
		opts.RetryMax = DefaultRetryMax
	}
	if opts.Client == nil {
		opts.Client = &http.Client{Timeout: opts.Timeout}
	}
	client := jwksClient(opts.Client)
	opts.Observer = guard(opts.Observer)
	if opts.Sleep == nil {
		opts.Sleep = time.Sleep
	}

	var lastErr *NetworkError
	for attempt := 0; attempt <= opts.MaxRetries; attempt++ {
		if attempt > 0 {
			delay := backoff(attempt-1, opts.RetryBase, opts.RetryMax)
			opts.Observer.OnJWKSRetry(jwksURL, attempt, int(delay/time.Millisecond))
			opts.Sleep(delay)
		}
		opts.Observer.OnJWKSFetchStart(jwksURL, attempt)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
		if err != nil {
			return nil, none, &NetworkError{
				Code:      "jwks_fetch_request_build",
				Message:   fmt.Sprintf("JWKS fetch request build failed for %s: %v", jwksURL, err),
				Retryable: false,
			}
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = &NetworkError{
				Code:      "jwks_fetch_transport_error",
				Message:   fmt.Sprintf("JWKS fetch failed for %s: %v", jwksURL, err),
				Retryable: true,
			}
			opts.Observer.OnJWKSFetchError(jwksURL, attempt, lastErr.Message)
			continue
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			_ = resp.Body.Close()
			failure := &NetworkError{
				Code: "jwks_redirect_refused",
				Message: fmt.Sprintf(
					"JWKS fetch for %s answered with a redirect (HTTP %d); redirects are not followed",
					jwksURL, resp.StatusCode,
				),
				Retryable:  false,
				StatusCode: resp.StatusCode,
			}
			opts.Observer.OnJWKSFetchError(jwksURL, attempt, failure.Message)
			return nil, none, failure
		}
		if resp.StatusCode >= 500 {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxJWKSBodyBytes))
			_ = resp.Body.Close()
			lastErr = &NetworkError{
				Code:       "jwks_fetch_5xx",
				Message:    fmt.Sprintf("JWKS fetch returned HTTP %d for %s", resp.StatusCode, jwksURL),
				Retryable:  true,
				StatusCode: resp.StatusCode,
			}
			opts.Observer.OnJWKSFetchError(jwksURL, attempt, lastErr.Message)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxJWKSBodyBytes))
			_ = resp.Body.Close()
			failure := &NetworkError{
				Code:       "jwks_fetch_4xx",
				Message:    fmt.Sprintf("JWKS fetch returned HTTP %d for %s", resp.StatusCode, jwksURL),
				Retryable:  false,
				StatusCode: resp.StatusCode,
			}
			opts.Observer.OnJWKSFetchError(jwksURL, attempt, failure.Message)
			return nil, none, failure
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxJWKSBodyBytes+1))
		meta := cacheControlMeta(resp.Header)
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = &NetworkError{
				Code:      "jwks_fetch_transport_error",
				Message:   fmt.Sprintf("JWKS body read failed for %s: %v", jwksURL, readErr),
				Retryable: true,
			}
			opts.Observer.OnJWKSFetchError(jwksURL, attempt, lastErr.Message)
			continue
		}
		if len(raw) > MaxJWKSBodyBytes {
			failure := &NetworkError{
				Code:      "jwks_body_too_large",
				Message:   fmt.Sprintf("JWKS body for %s is larger than %d bytes", jwksURL, MaxJWKSBodyBytes),
				Retryable: false,
			}
			opts.Observer.OnJWKSFetchError(jwksURL, attempt, failure.Message)
			return nil, none, failure
		}
		var doc JWKSet
		if decErr := json.Unmarshal(raw, &doc); decErr != nil {
			failure := &NetworkError{
				Code:      "jwks_invalid_json",
				Message:   fmt.Sprintf("JWKS body for %s is not valid JSON: %v", jwksURL, decErr),
				Retryable: false,
			}
			opts.Observer.OnJWKSFetchError(jwksURL, attempt, failure.Message)
			return nil, none, failure
		}
		if doc.Keys == nil {
			failure := &NetworkError{
				Code:      "jwks_invalid_shape",
				Message:   fmt.Sprintf("JWKS body for %s does not match {'keys': [...]} shape", jwksURL),
				Retryable: false,
			}
			opts.Observer.OnJWKSFetchError(jwksURL, attempt, failure.Message)
			return nil, none, failure
		}
		opts.Observer.OnJWKSFetchOK(jwksURL, attempt)
		return &doc, meta, nil
	}
	if lastErr != nil {
		return nil, none, lastErr
	}
	return nil, none, &NetworkError{
		Code:      "jwks_fetch_unreachable",
		Message:   "JWKS fetch failed: retry budget exhausted",
		Retryable: true,
	}
}

// JWKSCache is a thread-safe in-process JWKS cache, keyed on the URL.
//
// An entry lives for the shorter of TTL and the max-age of the response that
// filled it (both capped at DefaultJWKSTTL); a response marked no-store is
// returned but not kept. A kid that is missing from a cached document is the
// caller's cue to call Get with forceRefresh.
type JWKSCache struct {
	// TTL is the longest an entry lives. Zero means DefaultJWKSTTL, and
	// a longer value is clamped to it.
	TTL time.Duration
	// Timeout bounds one fetch attempt. Zero means DefaultJWKSTimeout.
	Timeout time.Duration
	// Client is the HTTP client for fetches. Nil means a client with
	// Timeout.
	Client *http.Client
	// MaxRetries is the number of retries per fetch. Zero means
	// DefaultMaxRetries.
	MaxRetries int
	// Observer receives the JWKS fetch hooks of every fetch the cache
	// makes. Nil means NoopObserver.
	Observer Observer

	mu      sync.Mutex
	entries map[string]*jwksEntry
}

type jwksEntry struct {
	expiresAt time.Time
	jwks      *JWKSet
}

// NewJWKSCache returns a JWKSCache with the package defaults.
func NewJWKSCache() *JWKSCache {
	return &JWKSCache{
		TTL:        DefaultJWKSTTL,
		Timeout:    DefaultJWKSTimeout,
		MaxRetries: DefaultMaxRetries,
		entries:    make(map[string]*jwksEntry),
	}
}

// Get returns the cached JWKS for jwksURL, refetching if stale or
// forced. ForceRefresh is the recovery path when a presented `kid`
// is missing from the cached document.
func (c *JWKSCache) Get(ctx context.Context, jwksURL string, forceRefresh bool) (*JWKSet, error) {
	c.mu.Lock()
	if c.entries == nil {
		c.entries = make(map[string]*jwksEntry)
	}
	entry, ok := c.entries[jwksURL]
	now := time.Now()
	if ok && !forceRefresh && entry.expiresAt.After(now) {
		c.mu.Unlock()
		return entry.jwks, nil
	}
	c.mu.Unlock()

	opts := FetchJWKSOptions{
		Timeout:    c.Timeout,
		MaxRetries: c.MaxRetries,
		Client:     c.Client,
		Observer:   c.Observer,
	}
	fresh, meta, err := fetchJWKS(ctx, jwksURL, opts)
	if err != nil {
		return nil, err
	}
	ttl := c.TTL
	if ttl == 0 || ttl > DefaultJWKSTTL {
		ttl = DefaultJWKSTTL
	}
	if meta.hasMaxAge && meta.maxAge < ttl {
		ttl = meta.maxAge
	}
	c.mu.Lock()
	if meta.noStore || ttl <= 0 {
		delete(c.entries, jwksURL)
	} else {
		c.entries[jwksURL] = &jwksEntry{
			expiresAt: time.Now().Add(ttl),
			jwks:      fresh,
		}
	}
	c.mu.Unlock()
	return fresh, nil
}

// Invalidate drops the cached entry for jwksURL (or all entries when
// jwksURL is the empty string).
func (c *JWKSCache) Invalidate(jwksURL string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if jwksURL == "" {
		c.entries = make(map[string]*jwksEntry)
		return
	}
	delete(c.entries, jwksURL)
}

// AsNetworkError unwraps a *NetworkError from an error chain.
// Returns nil if the chain has no NetworkError. Useful for callers
// that want to branch on the failure code without writing a manual
// errors.As. It reaches the *NetworkError behind a *VerifyError that
// reports a failed JWKS fetch.
func AsNetworkError(err error) *NetworkError {
	var ne *NetworkError
	if errors.As(err, &ne) {
		return ne
	}
	return nil
}
