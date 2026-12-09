package oid4ac

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Tests for the verification policy: required pins, the JWKS fetch rules and
// typed errors for malformed input.

func requireOptionError(t *testing.T, err error, option string) {
	t.Helper()
	var ve *VerifyError
	if !errors.As(err, &ve) || ve.Code != "invalid_options" {
		t.Fatalf("want invalid_options, got %v", err)
	}
	if !strings.Contains(ve.Message, option) {
		t.Fatalf("the message must name %s, got %q", option, ve.Message)
	}
}

// countingServer counts the requests it receives and answers a JWKS.
func countingServer(t *testing.T, header http.Header) (*httptest.Server, *int64) {
	t.Helper()
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&hits, 1)
		for k, values := range header {
			for _, v := range values {
				w.Header().Add(k, v)
			}
		}
		fmt.Fprint(w, `{"keys":[]}`)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// -------------------------------------------------------------------------
// Mandate: ExpectedIssuer and ExpectedNonce are required.
// -------------------------------------------------------------------------

func TestPolicy_MandateRequiresIssuerAndNonceBeforeAnyWork(t *testing.T) {
	srv, hits := countingServer(t, nil)
	cases := []struct {
		name    string
		options VerifyMandateOptions
		option  string
	}{
		{"missing nonce", VerifyMandateOptions{JWKSURL: srv.URL, ExpectedIssuer: DefaultASIssuer}, "ExpectedNonce"},
		{"empty nonce", VerifyMandateOptions{JWKSURL: srv.URL, ExpectedIssuer: DefaultASIssuer, ExpectedNonce: ""}, "ExpectedNonce"},
		{"missing issuer", VerifyMandateOptions{JWKSURL: srv.URL, ExpectedNonce: "n"}, "ExpectedIssuer"},
		{"empty trusted list and no issuer", VerifyMandateOptions{JWKSURL: srv.URL, ExpectedNonce: "n", TrustedIssuers: []TrustedIssuer{}}, "ExpectedIssuer"},
		{"nothing at all", VerifyMandateOptions{}, "ExpectedNonce"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The presentation is garbage: the option check must come first.
			_, err := VerifyMandate("not-a-presentation", DefaultMerchantAudience, tc.options)
			requireOptionError(t, err, tc.option)
		})
	}
	if n := atomic.LoadInt64(hits); n != 0 {
		t.Fatalf("an option failure must not touch the network, got %d requests", n)
	}
}

func TestPolicy_MandateIssuerOutsideConfiguredListRejected(t *testing.T) {
	asKey := makeMLKey(t, "as-policy-kid")
	holderKey := makeMLKey(t, "holder-policy-kid")
	presentation, _ := buildPresentation(t, buildPresentationOptions{
		asKey: asKey, holderKey: holderKey, nonce: "policy-nonce",
	})
	_, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		JWKS:           &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}},
		ExpectedIssuer: "https://another-as.example.com",
		ExpectedNonce:  "policy-nonce",
	})
	var ve *VerifyError
	if !errors.As(err, &ve) || ve.Code != "invalid_mandate_claims" || !strings.Contains(ve.Message, "iss") {
		t.Fatalf("an iss outside the configured one must be refused, got %v", err)
	}
}

func TestPolicy_MandateKBJWTWithoutNonceRejected(t *testing.T) {
	asKey := makeMLKey(t, "as-nonce-kid")
	holderKey := makeMLKey(t, "holder-nonce-kid")
	presentation, _ := buildPresentation(t, buildPresentationOptions{asKey: asKey, holderKey: holderKey})
	_, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		JWKS:           &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}},
		ExpectedIssuer: DefaultASIssuer,
		ExpectedNonce:  "expected-nonce",
	})
	expectCode(t, err, "kb_jwt_nonce_mismatch", "")
}

func TestPolicy_MandateJWKSAndJWKSURLAreExclusive(t *testing.T) {
	_, err := VerifyMandate("x", DefaultMerchantAudience, VerifyMandateOptions{
		JWKS:           &JWKSet{Keys: []JSONWebKey{}},
		JWKSURL:        "https://as.example.com/jwks.json",
		ExpectedIssuer: DefaultASIssuer,
		ExpectedNonce:  "n",
	})
	requireOptionError(t, err, "JWKSURL")
}

func TestPolicy_MandateSDAlgOtherThanSHA256Rejected(t *testing.T) {
	asKey := makeMLKey(t, "as-sdalg-kid")
	holderKey := makeMLKey(t, "holder-sdalg-kid")
	jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}
	for _, alg := range []interface{}{"sha-512", "SHA-256", "", float64(256)} {
		presentation, _ := buildPresentation(t, buildPresentationOptions{
			asKey: asKey, holderKey: holderKey, nonce: "sdalg-nonce", sdAlg: alg,
		})
		_, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
			JWKS: jwks, ExpectedIssuer: DefaultASIssuer, ExpectedNonce: "sdalg-nonce",
		})
		expectCode(t, err, "invalid_mandate_claims", "_sd_alg")
	}
	presentation, _ := buildPresentation(t, buildPresentationOptions{
		asKey: asKey, holderKey: holderKey, nonce: "sdalg-nonce", sdAlg: "sha-256",
	})
	if _, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		JWKS: jwks, ExpectedIssuer: DefaultASIssuer, ExpectedNonce: "sdalg-nonce",
	}); err != nil {
		t.Fatalf("sha-256 must verify: %v", err)
	}
}

// -------------------------------------------------------------------------
// Offer and catalog pins.
// -------------------------------------------------------------------------

func TestPolicy_OfferRequiresExpectedTargetURI(t *testing.T) {
	merchantKey := makeMLKey(t, "merchant-policy-kid")
	jwks := &JWKSet{Keys: []JSONWebKey{merchantKey.publicJWK}}
	bundle := signMLDSAOffer(t, merchantKey, defaultOfferBody(), signOfferOptions{})
	headers := OfferSignatureHeaders{
		SignatureInput: bundle.SignatureInput, Signature: bundle.Signature,
		ContentDigest: bundle.ContentDigest, ContentType: bundle.ContentType,
		Method: bundle.Method, TargetURI: bundle.TargetURI,
	}
	_, err := VerifyOffer(defaultOfferBody(), headers, jwks, VerifyOfferOptions{})
	requireOptionError(t, err, "ExpectedTargetURI")
	if _, err := VerifyOffer(defaultOfferBody(), headers, jwks, VerifyOfferOptions{ExpectedTargetURI: bundle.TargetURI}); err != nil {
		t.Fatalf("a pinned offer must verify: %v", err)
	}
}

func TestPolicy_CatalogRequiresExpectedMerchantBeforeAnyWork(t *testing.T) {
	srv, hits := countingServer(t, nil)
	_, err := VerifyCatalog(context.Background(), map[string]interface{}{}, srv.URL, VerifyCatalogOptions{})
	requireOptionError(t, err, "ExpectedMerchant")
	if n := atomic.LoadInt64(hits); n != 0 {
		t.Fatalf("an option failure must not touch the network, got %d requests", n)
	}
}

func TestPolicy_CatalogRejectsBadJWKSSource(t *testing.T) {
	opts := VerifyCatalogOptions{ExpectedMerchant: "https://shop.example.com"}
	for name, source := range map[string]interface{}{
		"nil":       nil,
		"an int":    42,
		"a nil set": (*JWKSet)(nil),
	} {
		_, err := VerifyCatalog(context.Background(), map[string]interface{}{}, source, opts)
		var ve *VerifyError
		if !errors.As(err, &ve) || ve.Code != "invalid_options" {
			t.Errorf("%s: want invalid_options, got %v", name, err)
		}
	}
}

func TestPolicy_CatalogItemMembersAreTyped(t *testing.T) {
	good := map[string]interface{}{
		"sku": "A", "name": "Tote", "amount_minor": float64(100), "currency": "EUR",
		"in_stock": true, "offer_url": "https://shop.example.com/o/A",
	}
	if _, err := catalogItemFromEntry(0, good); err != nil {
		t.Fatalf("a well-formed item: %v", err)
	}
	bad := map[string]interface{}{
		"sku":          42,
		"name":         nil,
		"amount_minor": "100",
		"currency":     []interface{}{},
		"in_stock":     "yes",
		"offer_url":    true,
		"image_url":    float64(1),
		"description":  map[string]interface{}{},
	}
	for key, value := range bad {
		entry := map[string]interface{}{}
		for k, v := range good {
			entry[k] = v
		}
		entry[key] = value
		_, err := catalogItemFromEntry(0, entry)
		var ve *VerifyError
		if !errors.As(err, &ve) || ve.Code != "catalog_signature_malformed" || !strings.Contains(ve.Message, key) {
			t.Errorf("%s=%v: want catalog_signature_malformed naming the member, got %v", key, value, err)
		}
	}
	entry := map[string]interface{}{}
	for k, v := range good {
		entry[k] = v
	}
	delete(entry, "sku")
	if _, err := catalogItemFromEntry(0, entry); err == nil {
		t.Error("a missing sku must be refused")
	}
}

// -------------------------------------------------------------------------
// JWKS fetch rules.
// -------------------------------------------------------------------------

func TestPolicy_JWKSURLScheme(t *testing.T) {
	ok := []string{
		"https://as.example.com/jwks.json",
		"http://localhost/jwks.json",
		"http://localhost:8080/jwks.json",
		"http://127.0.0.1:9/jwks.json",
		"http://[::1]:9/jwks.json",
		"HTTP://LOCALHOST/jwks.json",
	}
	for _, raw := range ok {
		if _, problem := jwksURLProblem(raw); problem != "" {
			t.Errorf("%s must be accepted, got %q", raw, problem)
		}
	}
	bad := []string{
		"http://as.example.com/jwks.json",
		"http://127.0.0.2/jwks.json",
		"http://localhost.example.com/jwks.json",
		"ftp://as.example.com/jwks.json",
		"file:///etc/passwd",
		"//as.example.com/jwks.json",
		"jwks.json",
		"",
		"https://",
	}
	for _, raw := range bad {
		code, problem := jwksURLProblem(raw)
		if problem == "" {
			t.Errorf("%q must be refused", raw)
		}
		want := "jwks_url_insecure"
		switch raw {
		case "//as.example.com/jwks.json", "jwks.json", "", "https://":
			want = "jwks_url_invalid"
		}
		if code != want {
			t.Errorf("%q: want code %s, got %s", raw, want, code)
		}
	}
}

func TestPolicy_FetchJWKSRefusesInsecureURLWithoutRequest(t *testing.T) {
	_, err := FetchJWKS(context.Background(), "http://as.example.com/jwks.json", FetchJWKSOptions{Sleep: noSleep})
	ne := AsNetworkError(err)
	if ne == nil || ne.Code != "jwks_url_insecure" || ne.Retryable {
		t.Fatalf("want a non-retryable jwks_url_insecure, got %v", err)
	}
}

func TestPolicy_FetchJWKSAllowsLoopbackHTTP(t *testing.T) {
	srv, hits := countingServer(t, nil)
	if _, err := FetchJWKS(context.Background(), srv.URL, FetchJWKSOptions{Sleep: noSleep}); err != nil {
		t.Fatalf("the loopback test server must be reachable: %v", err)
	}
	if atomic.LoadInt64(hits) != 1 {
		t.Fatalf("want one request, got %d", atomic.LoadInt64(hits))
	}
}

func TestPolicy_FetchJWKSRefusesAnyRedirect(t *testing.T) {
	var targetHits int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&targetHits, 1)
		fmt.Fprint(w, `{"keys":[]}`)
	}))
	defer target.Close()
	// The redirect names the same server by a host that is not loopback.
	redirectTo := strings.Replace(target.URL, "127.0.0.1", "localhost.example.com", 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTo, http.StatusFound)
	}))
	defer origin.Close()
	_, err := FetchJWKS(context.Background(), origin.URL, FetchJWKSOptions{Sleep: noSleep})
	ne := AsNetworkError(err)
	if ne == nil || ne.Code != "jwks_redirect_refused" || ne.Retryable {
		t.Fatalf("want a non-retryable jwks_redirect_refused, got %v", err)
	}
	if atomic.LoadInt64(&targetHits) != 0 {
		t.Fatal("the redirect target must not be contacted")
	}
}

func TestPolicy_FetchJWKSBodyCap(t *testing.T) {
	serve := func(size int) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			prefix := `{"keys":[],"pad":"`
			suffix := `"}`
			fill := size - len(prefix) - len(suffix)
			fmt.Fprint(w, prefix, strings.Repeat("a", fill), suffix)
		}))
	}
	atLimit := serve(MaxJWKSBodyBytes)
	defer atLimit.Close()
	if _, err := FetchJWKS(context.Background(), atLimit.URL, FetchJWKSOptions{Sleep: noSleep}); err != nil {
		t.Fatalf("a body of exactly 1 MiB must be accepted: %v", err)
	}
	over := serve(MaxJWKSBodyBytes + 1)
	defer over.Close()
	_, err := FetchJWKS(context.Background(), over.URL, FetchJWKSOptions{Sleep: noSleep})
	ne := AsNetworkError(err)
	if ne == nil || ne.Code != "jwks_body_too_large" || ne.Retryable {
		t.Fatalf("want a non-retryable jwks_body_too_large, got %v", err)
	}
}

func TestPolicy_JWKSCacheHonoursMaxAge(t *testing.T) {
	cases := []struct {
		name     string
		header   string
		wantHits int64 // after two Get calls
	}{
		{"no header caches", "", 1},
		{"max-age=0 refetches", "max-age=0", 2},
		{"no-store refetches", "no-store", 2},
		{"max-age=60 caches", "public, max-age=60", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			header := http.Header{}
			if tc.header != "" {
				header.Set("Cache-Control", tc.header)
			}
			srv, hits := countingServer(t, header)
			cache := NewJWKSCache()
			for i := 0; i < 2; i++ {
				if _, err := cache.Get(context.Background(), srv.URL, false); err != nil {
					t.Fatalf("Get: %v", err)
				}
			}
			if got := atomic.LoadInt64(hits); got != tc.wantHits {
				t.Fatalf("want %d fetches, got %d", tc.wantHits, got)
			}
		})
	}
}

func TestPolicy_JWKSCacheExpiresAtMaxAge(t *testing.T) {
	srv, hits := countingServer(t, http.Header{"Cache-Control": []string{"max-age=1"}})
	cache := NewJWKSCache()
	if _, err := cache.Get(context.Background(), srv.URL, false); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	if _, err := cache.Get(context.Background(), srv.URL, false); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt64(hits); got != 2 {
		t.Fatalf("an entry must expire at its max-age, got %d fetches", got)
	}
}

func TestPolicy_CacheControlMaxAgeIsCappedAt300Seconds(t *testing.T) {
	meta := cacheControlMeta(http.Header{"Cache-Control": []string{"max-age=86400"}})
	if !meta.hasMaxAge || meta.maxAge != 300*time.Second {
		t.Fatalf("max-age must be capped at 300s, got %+v", meta)
	}
	meta = cacheControlMeta(http.Header{"Cache-Control": []string{"max-age=oops, private"}})
	if meta.hasMaxAge {
		t.Fatalf("an unparsable max-age must be ignored, got %+v", meta)
	}
}

// -------------------------------------------------------------------------
// Typed errors.
// -------------------------------------------------------------------------

func TestPolicy_VerifyErrorUnwrapsToNetworkError(t *testing.T) {
	srv := newSequenceServer([]int{503}, []string{`{}`})
	defer srv.Close()
	cache := NewJWKSCache()
	cache.MaxRetries = 1
	asKey := makeMLKey(t, "as-net-kid")
	holderKey := makeMLKey(t, "holder-net-kid")
	presentation, _ := buildPresentation(t, buildPresentationOptions{asKey: asKey, holderKey: holderKey, nonce: "net-nonce"})
	options := VerifyMandateOptions{
		JWKSURL: srv.URL, JWKSCache: cache, ExpectedIssuer: DefaultASIssuer, ExpectedNonce: "net-nonce",
	}
	for name, call := range map[string]func() error{
		"VerifyMandate": func() error {
			_, err := VerifyMandate(presentation, DefaultMerchantAudience, options)
			return err
		},
		"VerifyCatalog": func() error {
			_, err := VerifyCatalog(context.Background(), validCatalogShell(t), srv.URL, VerifyCatalogOptions{
				ExpectedMerchant: "https://shop.example.com", JWKSCache: cache,
			})
			return err
		},
	} {
		err := call()
		var ve *VerifyError
		if !errors.As(err, &ve) || ve.Code != "jwks_fetch_failed" {
			t.Fatalf("%s: want jwks_fetch_failed, got %v", name, err)
		}
		var ne *NetworkError
		if !errors.As(err, &ne) {
			t.Fatalf("%s: errors.As must reach the *NetworkError", name)
		}
		if ne.Code != "jwks_fetch_5xx" || !ne.Retryable || ne.StatusCode != 503 {
			t.Fatalf("%s: unexpected network error %+v", name, ne)
		}
		if got := AsNetworkError(err); got != ne || !got.Retryable {
			t.Fatalf("%s: AsNetworkError must find the same error", name)
		}
	}
}

// validCatalogShell is a really signed catalog that passes every check
// before the JWKS is resolved (the Signature-Input parse and the
// algorithm gate included), so a failing fetch is the first thing that
// goes wrong.
func validCatalogShell(t *testing.T) map[string]interface{} {
	t.Helper()
	key := makeMLKey(t, "shell-merchant-kid")
	response, err := ServeCatalog(ServeCatalogOptions{
		MerchantAudience:   "https://shop.example.com",
		Items:              []CatalogItem{},
		MerchantSigningKey: key.private,
		KeyID:              key.kid,
	})
	if err != nil {
		t.Fatalf("ServeCatalog: %v", err)
	}
	return response
}

func TestPolicy_NumberToInt64Bounds(t *testing.T) {
	ok := map[float64]int64{
		0:                      0,
		1700000000:             1700000000,
		-1:                     -1,
		9007199254740991:       9007199254740991,
		-9223372036854775808.0: math.MinInt64,
	}
	for in, want := range ok {
		if got, valid := numberToInt64(in); !valid || got != want {
			t.Errorf("numberToInt64(%v) = %d, %v; want %d", in, got, valid, want)
		}
	}
	for _, in := range []float64{
		9223372036854775808.0, // 2^63
		1e19, math.MaxFloat64, math.Inf(1), math.Inf(-1), math.NaN(), 1.5,
		-9223372036854777856.0, // below -2^63
	} {
		if got, valid := numberToInt64(in); valid {
			t.Errorf("numberToInt64(%v) = %d; must be refused", in, got)
		}
	}
}
