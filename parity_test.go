package oid4ac

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// These tests pin behaviour the Go, Node, Python and CDN packages share, so
// the packages do not drift: a failed JWKS fetch reaches the caller as
// jwks_fetch_failed with the specific network code behind it, the cache
// lifetime has one ceiling, a signature lifetime has one ceiling, and a
// malformed KB-JWT payload has one code.

func TestParity_FailedFetchIsJWKSFetchFailedWithTheNetworkCodeBehindIt(t *testing.T) {
	var redirectTargetHits int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&redirectTargetHits, 1)
		fmt.Fprint(w, `{"keys":[]}`)
	}))
	defer target.Close()
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirecting.Close()
	oversized := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"keys":[],"pad":"`, strings.Repeat("a", MaxJWKSBodyBytes), `"}`)
	}))
	defer oversized.Close()

	asKey := makeMLKey(t, "as-parity-kid")
	holderKey := makeMLKey(t, "holder-parity-kid")
	presentation, _ := buildPresentation(t, buildPresentationOptions{asKey: asKey, holderKey: holderKey, nonce: "parity-nonce"})

	cases := []struct {
		name  string
		url   string
		cause string
	}{
		{"an http URL on a non-loopback host", "http://jwks.example.invalid/jwks.json", "jwks_url_insecure"},
		{"a non-http scheme", "ftp://127.0.0.1/jwks.json", "jwks_url_insecure"},
		{"not a URL", "not a url", "jwks_url_invalid"},
		{"a redirect", redirecting.URL, "jwks_redirect_refused"},
		{"an oversized body", oversized.URL, "jwks_body_too_large"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, mandateErr := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
				JWKSURL: tc.url, ExpectedIssuer: DefaultASIssuer, ExpectedNonce: "parity-nonce",
			})
			_, catalogErr := VerifyCatalog(context.Background(), validCatalogShell(t), tc.url, VerifyCatalogOptions{
				ExpectedMerchant: "https://shop.example.com",
			})
			for name, err := range map[string]error{"VerifyMandate": mandateErr, "VerifyCatalog": catalogErr} {
				var ve *VerifyError
				if !errors.As(err, &ve) || ve.Code != "jwks_fetch_failed" {
					t.Fatalf("%s: want jwks_fetch_failed, got %v", name, err)
				}
				ne := AsNetworkError(err)
				if ne == nil || ne.Code != tc.cause || ne.Retryable {
					t.Fatalf("%s: want a non-retryable %s behind it, got %+v", name, tc.cause, ne)
				}
			}
		})
	}
	if atomic.LoadInt64(&redirectTargetHits) != 0 {
		t.Fatal("a redirect target must never be contacted")
	}
}

func TestParity_CacheTTLAboveTheCeilingIsClamped(t *testing.T) {
	srv, hits := countingServer(t, http.Header{"Cache-Control": []string{"max-age=99999"}})
	cache := NewJWKSCache()
	cache.TTL = 24 * time.Hour
	if _, err := cache.Get(context.Background(), srv.URL, false); err != nil {
		t.Fatal(err)
	}
	cache.mu.Lock()
	entry := cache.entries[srv.URL]
	cache.mu.Unlock()
	if entry == nil {
		t.Fatal("the response must be cached")
	}
	if left := time.Until(entry.expiresAt); left > DefaultJWKSTTL {
		t.Fatalf("an entry may live %s at most, lives %s", DefaultJWKSTTL, left)
	}
	if atomic.LoadInt64(hits) != 1 {
		t.Fatalf("want one request, got %d", atomic.LoadInt64(hits))
	}
}

func TestParity_OfferLifetimeCeilingCannotBeRaised(t *testing.T) {
	// MaxLifetimeSeconds is not a public option any more: the only way to
	// reach the catalog ceiling is VerifyCatalog.
	if MaxOfferSignatureLifetimeSeconds != 300 {
		t.Fatalf("the offer ceiling is 300 s, got %d", MaxOfferSignatureLifetimeSeconds)
	}
	if maxCatalogTTLSeconds != 600 {
		t.Fatalf("the catalog ceiling is 600 s, got %d", maxCatalogTTLSeconds)
	}
}

func TestParity_MalformedKBJWTPayloadIsKBJWTPayloadInvalid(t *testing.T) {
	asKey := makeMLKey(t, "as-kbpayload-kid")
	holderKey := makeMLKey(t, "holder-kbpayload-kid")
	jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}
	for _, payload := range []string{"null", "[]", "7", `"text"`, "not json"} {
		t.Run(payload, func(t *testing.T) {
			compact, _, _ := issueMandateFixture(t, issueOptions{asKey: asKey, holderKey: holderKey})
			header, err := json.Marshal(map[string]interface{}{
				"typ": KBJWTTyp, "alg": MandateAlg, "jwk": holderKey.publicJWK,
			})
			if err != nil {
				t.Fatal(err)
			}
			// A really signed KB-JWT whose payload is the given bytes: the
			// payload is the only thing wrong with it.
			kb, err := SignCompactJWS(header, []byte(payload), holderKey.private)
			if err != nil {
				t.Fatal(err)
			}
			_, err = VerifyMandate(compact+kb, DefaultMerchantAudience, VerifyMandateOptions{
				JWKS: jwks, ExpectedIssuer: DefaultASIssuer, ExpectedNonce: "n",
			})
			var ve *VerifyError
			if !errors.As(err, &ve) || ve.Code != "kb_jwt_payload_invalid" {
				t.Fatalf("want kb_jwt_payload_invalid, got %v", err)
			}
		})
	}
}

func TestParity_NullJWTHeaderIsInvalidMandateFormat(t *testing.T) {
	segment := base64.RawURLEncoding.EncodeToString([]byte("null"))
	if _, err := decodeJWTHeader(segment + ".e30.sig"); err == nil {
		t.Fatal("a null header must be refused")
	} else if ve := new(VerifyError); !errors.As(err, &ve) || ve.Code != "invalid_mandate_format" {
		t.Fatalf("want invalid_mandate_format, got %v", err)
	}
	if _, err := decodeJWTPayload("e30." + segment + ".sig"); err == nil {
		t.Fatal("a null payload must be refused")
	} else if ve := new(VerifyError); !errors.As(err, &ve) || ve.Code != "invalid_mandate_format" {
		t.Fatalf("want invalid_mandate_format, got %v", err)
	}
}

func TestParity_TrustedIssuerLoopbackHTTPIsAValidURL(t *testing.T) {
	for _, raw := range []string{"http://127.0.0.1:9/jwks.json", "http://localhost/jwks.json", "http://[::1]:9/jwks.json"} {
		_, err := resolveTrustedIssuers(VerifyMandateOptions{
			ExpectedIssuer: DefaultASIssuer,
			TrustedIssuers: []TrustedIssuer{{Issuer: "https://issuer.example", JWKSURL: raw}},
		})
		if err != nil {
			t.Errorf("%s must be accepted: %v", raw, err)
		}
	}
	_, err := resolveTrustedIssuers(VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		TrustedIssuers: []TrustedIssuer{{Issuer: "https://issuer.example", JWKSURL: "http://issuer.example/jwks.json"}},
	})
	var ve *VerifyError
	if !errors.As(err, &ve) || ve.Code != "issuer_config_invalid" {
		t.Fatalf("want issuer_config_invalid, got %v", err)
	}
}
