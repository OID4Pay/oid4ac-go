package oid4ac

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func canonicalDigestLocal(t *testing.T, body interface{}) string {
	c, err := canonicalJSON(body)
	if err != nil {
		t.Fatalf("canonical json: %v", err)
	}
	d := sha256.Sum256(c)
	return base64.RawURLEncoding.EncodeToString(d[:])
}

func TestVerifyMandate_HappyPath(t *testing.T) {
	asKey := makeMLKey(t, "as-test-kid")
	holderKey := makeMLKey(t, "holder-test-kid")
	offerDigest := canonicalDigestLocal(t, defaultOfferBody())
	nonce := "happy-nonce-1"
	presentation, mandateID := buildPresentation(t, buildPresentationOptions{
		asKey:       asKey,
		holderKey:   holderKey,
		nonce:       nonce,
		offerDigest: &offerDigest,
	})
	jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}
	res, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		JWKS:                jwks,
		ExpectedIssuer:      DefaultASIssuer,
		ExpectedNonce:       nonce,
		ExpectedOfferDigest: offerDigest,
	})
	if err != nil {
		t.Fatalf("verify happy path failed: %v", err)
	}
	if res.MandateID != mandateID {
		t.Fatalf("MandateID mismatch: %q vs %q", res.MandateID, mandateID)
	}
	if res.AgentClientID != DefaultAgentClientID {
		t.Fatalf("AgentClientID mismatch: %q", res.AgentClientID)
	}
	if res.PrincipalID != DefaultPrincipalID {
		t.Fatalf("PrincipalID mismatch: %q", res.PrincipalID)
	}
	if res.AudienceResolved != DefaultMerchantAudience {
		t.Fatalf("Audience mismatch: %q", res.AudienceResolved)
	}
	if res.OfferDigest == nil || *res.OfferDigest != offerDigest {
		t.Fatalf("OfferDigest mismatch")
	}
	if res.AmountMinor == nil || *res.AmountMinor != 2599 {
		t.Fatalf("AmountMinor mismatch")
	}
	if res.Currency == nil || *res.Currency != "EUR" {
		t.Fatalf("Currency mismatch")
	}
	if !strings.HasSuffix(res.VerifiedAt, "Z") {
		t.Fatalf("VerifiedAt should end in Z, got %q", res.VerifiedAt)
	}
	if len(res.LineItems) != 1 {
		t.Fatalf("LineItems length mismatch: got %d", len(res.LineItems))
	}
}

func TestVerifyMandate_TamperedIssuerJWTRejected(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	offerDigest := canonicalDigestLocal(t, defaultOfferBody())
	nonce := "tamper-nonce"
	presentation, _ := buildPresentation(t, buildPresentationOptions{
		asKey:       asKey,
		holderKey:   holderKey,
		nonce:       nonce,
		offerDigest: &offerDigest,
	})
	// Flip a byte in the payload segment of the issuer JWT.
	tildeIdx := strings.Index(presentation, "~")
	issuerJWT := presentation[:tildeIdx]
	rest := presentation[tildeIdx:]
	dots := strings.Split(issuerJWT, ".")
	if len(dots) != 3 {
		t.Fatalf("expected 3-part JWT")
	}
	pBytes := []byte(dots[1])
	swapped := false
	for i, ch := range pBytes {
		if ch == 'A' {
			pBytes[i] = 'B'
			swapped = true
			break
		}
		if ch == 'e' {
			pBytes[i] = 'f'
			swapped = true
			break
		}
	}
	if !swapped {
		t.Fatalf("no swappable byte found in payload")
	}
	tampered := dots[0] + "." + string(pBytes) + "." + dots[2] + rest
	jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}
	_, err := VerifyMandate(tampered, DefaultMerchantAudience, VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		JWKS:           jwks,
		ExpectedNonce:  nonce,
	})
	if err == nil {
		t.Fatalf("tampered presentation should be rejected")
	}
	ve, ok := err.(*VerifyError)
	if !ok {
		t.Fatalf("expected *VerifyError, got %T", err)
	}
	switch ve.Code {
	case "invalid_mandate_signature", "invalid_mandate_claims", "invalid_mandate_format":
		// expected
	default:
		t.Fatalf("unexpected error code: %s", ve.Code)
	}
}

func TestVerifyMandate_WrongKeyRejected(t *testing.T) {
	asKey := makeMLKey(t, "")
	foreignAS := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	offerDigest := canonicalDigestLocal(t, defaultOfferBody())
	nonce := "wrong-key-nonce"
	presentation, _ := buildPresentation(t, buildPresentationOptions{
		asKey:       foreignAS,
		holderKey:   holderKey,
		nonce:       nonce,
		offerDigest: &offerDigest,
	})
	jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}
	_, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		JWKS:           jwks,
		ExpectedNonce:  nonce,
	})
	if err == nil {
		t.Fatalf("foreign-key mandate should be rejected")
	}
	ve, _ := err.(*VerifyError)
	if ve == nil || ve.Code != "invalid_mandate_signature" {
		t.Fatalf("expected invalid_mandate_signature, got %v", err)
	}
}

func TestVerifyMandate_AudienceMismatchRejected(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	offerDigest := canonicalDigestLocal(t, defaultOfferBody())
	nonce := "audience-nonce"
	presentation, _ := buildPresentation(t, buildPresentationOptions{
		asKey:            asKey,
		holderKey:        holderKey,
		nonce:            nonce,
		offerDigest:      &offerDigest,
		merchantAudience: "https://shop.example.com",
	})
	jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}
	_, err := VerifyMandate(presentation, "https://store.example.com", VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		JWKS:           jwks,
		ExpectedNonce:  nonce,
	})
	if err == nil {
		t.Fatalf("audience mismatch should be rejected")
	}
	ve, _ := err.(*VerifyError)
	if ve == nil || ve.Code != "audience_mismatch" {
		t.Fatalf("expected audience_mismatch, got %v", err)
	}
}

func TestVerifyMandate_MultiAudienceMatchAccepted(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	offerDigest := canonicalDigestLocal(t, defaultOfferBody())
	nonce := "multi-aud-nonce"
	compact, _, _ := issueMandateFixture(t, issueOptions{
		asKey:     asKey,
		holderKey: holderKey,
		merchantAudience: []interface{}{
			"https://shop.example.com",
			"https://store.example.com",
		},
		offerDigest: &offerDigest,
	})
	kb := mintKBJWT(t, kbOptions{
		sdJwtCompactWithoutKB: compact,
		aud:                   "https://store.example.com",
		nonce:                 nonce,
		holderKey:             holderKey,
	})
	presentation := compact + kb
	jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}
	res, err := VerifyMandate(presentation, "https://store.example.com", VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		JWKS:           jwks,
		ExpectedNonce:  nonce,
	})
	if err != nil {
		t.Fatalf("multi-aud verify failed: %v", err)
	}
	if res.AudienceResolved != "https://store.example.com" {
		t.Fatalf("unexpected resolved audience: %q", res.AudienceResolved)
	}
}

func TestVerifyMandate_KBReplayRejected(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	offerDigest := canonicalDigestLocal(t, defaultOfferBody())
	oldNonce := "old-replay-nonce"
	freshNonce := "fresh-nonce-pinned"
	presentation, _ := buildPresentation(t, buildPresentationOptions{
		asKey:       asKey,
		holderKey:   holderKey,
		nonce:       oldNonce,
		offerDigest: &offerDigest,
	})
	jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}
	_, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		JWKS:           jwks,
		ExpectedNonce:  freshNonce,
	})
	if err == nil {
		t.Fatalf("replayed KB-JWT should be rejected")
	}
	ve, _ := err.(*VerifyError)
	if ve == nil || ve.Code != "kb_jwt_nonce_mismatch" {
		t.Fatalf("expected kb_jwt_nonce_mismatch, got %v", err)
	}
}

func TestVerifyMandate_KBJktMismatchRejected(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	foreignHolder := makeMLKey(t, "")
	offerDigest := canonicalDigestLocal(t, defaultOfferBody())
	compact, _, _ := issueMandateFixture(t, issueOptions{
		asKey:       asKey,
		holderKey:   holderKey,
		offerDigest: &offerDigest,
	})
	kb := mintKBJWT(t, kbOptions{
		sdJwtCompactWithoutKB: compact,
		aud:                   DefaultMerchantAudience,
		nonce:                 "swap-nonce",
		holderKey:             foreignHolder,
	})
	presentation := compact + kb
	jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}
	_, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		JWKS:           jwks,
		ExpectedNonce:  "swap-nonce",
	})
	if err == nil {
		t.Fatalf("foreign-holder KB-JWT should be rejected")
	}
	ve, _ := err.(*VerifyError)
	if ve == nil || ve.Code != "kb_jwt_jkt_mismatch" {
		t.Fatalf("expected kb_jwt_jkt_mismatch, got %v", err)
	}
}

func TestVerifyMandate_OfferDigestMismatchRejected(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	expectedDigest := canonicalDigestLocal(t, defaultOfferBody())
	wrong := "OTHER-DIGEST"
	presentation, _ := buildPresentation(t, buildPresentationOptions{
		asKey:       asKey,
		holderKey:   holderKey,
		nonce:       "offer-digest-nonce",
		offerDigest: &wrong,
	})
	jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}
	_, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		ExpectedIssuer:      DefaultASIssuer,
		JWKS:                jwks,
		ExpectedNonce:       "offer-digest-nonce",
		ExpectedOfferDigest: expectedDigest,
	})
	if err == nil {
		t.Fatalf("offer_digest mismatch should be rejected")
	}
	ve, _ := err.(*VerifyError)
	if ve == nil || ve.Code != "offer_digest_mismatch" {
		t.Fatalf("expected offer_digest_mismatch, got %v", err)
	}
}

func TestVerifyMandate_ExpiredRejected(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	offerDigest := canonicalDigestLocal(t, defaultOfferBody())
	past := time.Now().Add(-1 * time.Hour).Unix()
	presentation, _ := buildPresentation(t, buildPresentationOptions{
		asKey:       asKey,
		holderKey:   holderKey,
		nonce:       "expired-nonce",
		offerDigest: &offerDigest,
		issuedAt:    past,
		expiresAt:   past + 60,
	})
	jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}
	_, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		JWKS:           jwks,
		ExpectedNonce:  "expired-nonce",
	})
	if err == nil {
		t.Fatalf("expired mandate should be rejected")
	}
	ve, _ := err.(*VerifyError)
	if ve == nil || ve.Code != "invalid_mandate_claims" {
		t.Fatalf("expected invalid_mandate_claims, got %v", err)
	}
}

// TestVerifyMandate_AlgNoneRejected exercises the algorithm
// whitelist regression: a hand-built alg=none JWT header MUST be
// refused at the header check before any signature verification runs.
func TestVerifyMandate_AlgNoneRejected(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	offerDigest := canonicalDigestLocal(t, defaultOfferBody())
	nonce := "alg-none-nonce"
	presentation, _ := buildPresentation(t, buildPresentationOptions{
		asKey:       asKey,
		holderKey:   holderKey,
		nonce:       nonce,
		offerDigest: &offerDigest,
	})
	// Forge alg=none header and replace the issuer JWT segment.
	tildeIdx := strings.Index(presentation, "~")
	issuerJWT := presentation[:tildeIdx]
	rest := presentation[tildeIdx:]
	parts := strings.Split(issuerJWT, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3-part issuer JWT")
	}
	noneHeader := base64.RawURLEncoding.EncodeToString(
		[]byte(`{"alg":"none","typ":"vc+sd-jwt"}`),
	)
	// RFC 7515 alg=none has empty signature; leave a single byte so
	// the 3-part split still works at the verifier.
	forged := noneHeader + "." + parts[1] + ".x" + rest
	jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}
	_, err := VerifyMandate(forged, DefaultMerchantAudience, VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		JWKS:           jwks,
		ExpectedNonce:  nonce,
	})
	if err == nil {
		t.Fatalf("alg=none should be rejected")
	}
	ve, _ := err.(*VerifyError)
	if ve == nil || ve.Code != "invalid_mandate_signature" {
		t.Fatalf("expected invalid_mandate_signature, got %v", err)
	}
}

// TestVerifyMandate_HappyPathWithoutOfferDigestWhenNotPinned checks
// that the offer-digest disclosure is optional: the SDK accepts a
// mandate that omits it when the caller does not pin
// ExpectedOfferDigest.
func TestVerifyMandate_HappyPathWithoutOfferDigestWhenNotPinned(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	nonce := "no-offer-digest-nonce"
	presentation, _ := buildPresentation(t, buildPresentationOptions{
		asKey:     asKey,
		holderKey: holderKey,
		nonce:     nonce,
	})
	jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}
	res, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		JWKS:           jwks,
		ExpectedNonce:  nonce,
	})
	if err != nil {
		t.Fatalf("happy path without offer_digest should succeed: %v", err)
	}
	if res.OfferDigest != nil {
		t.Fatalf("expected OfferDigest to be nil, got %v", *res.OfferDigest)
	}
}

// TestVerifyMandate_ConstantTimeNonceCompare checks the constant-time
// nonce comparison. The verifier MUST surface
// kb_jwt_nonce_mismatch for both same-length and different-length
// wrong nonces; the constant-time wrapper short-circuits on length
// rather than crashing inside subtle.ConstantTimeCompare.
func TestVerifyMandate_ConstantTimeNonceCompare(t *testing.T) {
	t.Run("same-length wrong nonce", func(t *testing.T) {
		asKey := makeMLKey(t, "")
		holderKey := makeMLKey(t, "")
		offerDigest := canonicalDigestLocal(t, defaultOfferBody())
		presentation, _ := buildPresentation(t, buildPresentationOptions{
			asKey:       asKey,
			holderKey:   holderKey,
			nonce:       "aaaaaaaaaaaaaaaa",
			offerDigest: &offerDigest,
		})
		jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}
		_, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
			ExpectedIssuer:      DefaultASIssuer,
			JWKS:                jwks,
			ExpectedNonce:       "bbbbbbbbbbbbbbbb",
			ExpectedOfferDigest: offerDigest,
		})
		if err == nil {
			t.Fatalf("same-length wrong nonce should be rejected")
		}
		ve, _ := err.(*VerifyError)
		if ve == nil || ve.Code != "kb_jwt_nonce_mismatch" {
			t.Fatalf("expected kb_jwt_nonce_mismatch, got %v", err)
		}
	})

	t.Run("different-length wrong nonce", func(t *testing.T) {
		asKey := makeMLKey(t, "")
		holderKey := makeMLKey(t, "")
		offerDigest := canonicalDigestLocal(t, defaultOfferBody())
		presentation, _ := buildPresentation(t, buildPresentationOptions{
			asKey:       asKey,
			holderKey:   holderKey,
			nonce:       "short",
			offerDigest: &offerDigest,
		})
		jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}
		_, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
			ExpectedIssuer:      DefaultASIssuer,
			JWKS:                jwks,
			ExpectedNonce:       "much-longer-expected-nonce-value",
			ExpectedOfferDigest: offerDigest,
		})
		if err == nil {
			t.Fatalf("different-length wrong nonce should be rejected")
		}
		ve, _ := err.(*VerifyError)
		if ve == nil || ve.Code != "kb_jwt_nonce_mismatch" {
			t.Fatalf("expected kb_jwt_nonce_mismatch, got %v", err)
		}
	})
}

// TestVerifyMandate_NbfInFutureRejected covers nbf enforcement. A
// mandate whose nbf is well outside the iat skew window MUST
// be refused at the canonical-claims layer per RFC 7519 sec 4.1.5.
func TestVerifyMandate_NbfInFutureRejected(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	offerDigest := canonicalDigestLocal(t, defaultOfferBody())
	nonce := "nbf-future-nonce"
	future := time.Now().Unix() + 600
	presentation, _ := buildPresentation(t, buildPresentationOptions{
		asKey:       asKey,
		holderKey:   holderKey,
		nonce:       nonce,
		offerDigest: &offerDigest,
		nbf:         &future,
	})
	jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}
	_, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		JWKS:           jwks,
		ExpectedNonce:  nonce,
	})
	if err == nil {
		t.Fatalf("future-dated nbf should be rejected")
	}
	ve, _ := err.(*VerifyError)
	if ve == nil || ve.Code != "invalid_mandate_claims" {
		t.Fatalf("expected invalid_mandate_claims, got %v", err)
	}
	if !strings.Contains(ve.Message, "not yet valid") {
		t.Fatalf("expected message to mention 'not yet valid', got %q", ve.Message)
	}
}

// TestVerifyMandate_NbfInPastAccepted covers nbf enforcement. A
// mandate whose nbf is in the past is currently-valid and MUST be
// accepted.
func TestVerifyMandate_NbfInPastAccepted(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	offerDigest := canonicalDigestLocal(t, defaultOfferBody())
	nonce := "nbf-past-nonce"
	past := time.Now().Unix() - 600
	presentation, mandateID := buildPresentation(t, buildPresentationOptions{
		asKey:       asKey,
		holderKey:   holderKey,
		nonce:       nonce,
		offerDigest: &offerDigest,
		nbf:         &past,
	})
	jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}
	res, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		JWKS:           jwks,
		ExpectedNonce:  nonce,
	})
	if err != nil {
		t.Fatalf("past-dated nbf should be accepted, got %v", err)
	}
	if res.MandateID != mandateID {
		t.Fatalf("MandateID mismatch: %q vs %q", res.MandateID, mandateID)
	}
}

// TestVerifyMandate_NbfWithinToleranceAccepted covers nbf enforcement.
// A mandate whose nbf is slightly in the future but within
// DefaultIATToleranceSeconds (60s) MUST be accepted (the skew window
// matches iat).
func TestVerifyMandate_NbfWithinToleranceAccepted(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	offerDigest := canonicalDigestLocal(t, defaultOfferBody())
	nonce := "nbf-tolerance-nonce"
	near := time.Now().Unix() + 30
	presentation, mandateID := buildPresentation(t, buildPresentationOptions{
		asKey:       asKey,
		holderKey:   holderKey,
		nonce:       nonce,
		offerDigest: &offerDigest,
		nbf:         &near,
	})
	jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}
	res, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		JWKS:           jwks,
		ExpectedNonce:  nonce,
	})
	if err != nil {
		t.Fatalf("nbf within tolerance should be accepted, got %v", err)
	}
	if res.MandateID != mandateID {
		t.Fatalf("MandateID mismatch: %q vs %q", res.MandateID, mandateID)
	}
}

// TestVerifyMandate_NbfNonIntegerRejected covers nbf enforcement. A
// mandate whose nbf is a string (or any non-integer JSON value) MUST
// be refused with invalid_mandate_claims when the claim is present.
func TestVerifyMandate_NbfNonIntegerRejected(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	offerDigest := canonicalDigestLocal(t, defaultOfferBody())
	nonce := "nbf-nonint-nonce"
	presentation, _ := buildPresentation(t, buildPresentationOptions{
		asKey:       asKey,
		holderKey:   holderKey,
		nonce:       nonce,
		offerDigest: &offerDigest,
		nbfRaw:      "not-an-integer",
	})
	jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}
	_, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		JWKS:           jwks,
		ExpectedNonce:  nonce,
	})
	if err == nil {
		t.Fatalf("non-integer nbf should be rejected")
	}
	ve, _ := err.(*VerifyError)
	if ve == nil || ve.Code != "invalid_mandate_claims" {
		t.Fatalf("expected invalid_mandate_claims, got %v", err)
	}
	if !strings.Contains(ve.Message, "must be integer when present") {
		t.Fatalf("expected message to mention 'must be integer when present', got %q", ve.Message)
	}
}

// TestVerifyMandate_NbfNullAccepted covers nbf enforcement. A mandate
// that carries an explicit nbf=null literal MUST be treated as if the
// claim were absent (the verifier branch is `present && nbfRaw != nil`).
//
// The nbfNull sentinel on buildPresentationOptions expresses the explicit
// null once, so the test builds a single presentation.
func TestVerifyMandate_NbfNullAccepted(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	offerDigest := canonicalDigestLocal(t, defaultOfferBody())
	nonce := "nbf-null-nonce"
	presentation, mandateID := buildPresentation(t, buildPresentationOptions{
		asKey:       asKey,
		holderKey:   holderKey,
		nonce:       nonce,
		offerDigest: &offerDigest,
		nbfNull:     true,
	})
	jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}
	res, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		JWKS:           jwks,
		ExpectedNonce:  nonce,
	})
	if err != nil {
		t.Fatalf("nbf=null literal should be accepted, got %v", err)
	}
	if res.MandateID != mandateID {
		t.Fatalf("MandateID mismatch: %q vs %q", res.MandateID, mandateID)
	}
}

// TestVerifyMandate_NbfAtExactToleranceBoundaryAccepted covers the nbf
// tolerance boundary case (RFC 7519 sec 4.1.5). The
// validator branch is `nbf > now + tolerance`; therefore
// `nbf == now + tolerance` MUST be accepted (boundary inclusive). The
// strict `>` comparison is the correct shape but was previously
// unverified at the exact-equality boundary; this is the regression
// gate against a `>` vs `>=` misread on any future refactor.
func TestVerifyMandate_NbfAtExactToleranceBoundaryAccepted(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	offerDigest := canonicalDigestLocal(t, defaultOfferBody())
	nonce := "nbf-boundary-exact-nonce"
	// The validator computes `now` at the moment of the comparison; to
	// hit the exact boundary the fixture pre-computes `now + tolerance`
	// at the same wall-clock second the validator will read. A single
	// extra second of test latency before the validator's time.Now call
	// would push the boundary into the past and the test would still
	// pass; what would FAIL the test is a `>=` misread, because then
	// the validator would reject the value as not-yet-valid.
	boundary := time.Now().Unix() + int64(DefaultIATToleranceSeconds)
	presentation, mandateID := buildPresentation(t, buildPresentationOptions{
		asKey:       asKey,
		holderKey:   holderKey,
		nonce:       nonce,
		offerDigest: &offerDigest,
		nbf:         &boundary,
	})
	jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}
	res, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		JWKS:           jwks,
		ExpectedNonce:  nonce,
	})
	if err != nil {
		t.Fatalf("nbf == now + tolerance should be accepted (boundary inclusive), got %v", err)
	}
	if res.MandateID != mandateID {
		t.Fatalf("MandateID mismatch: %q vs %q", res.MandateID, mandateID)
	}
}

// TestVerifyMandate_NbfOneSecondPastToleranceRejected covers the nbf
// tolerance boundary case from the negative side. With the validator
// comparing `nbf > now + tolerance`, a value of `now + tolerance + 1`
// MUST be rejected with invalid_mandate_claims. Pair with
// TestVerifyMandate_NbfAtExactToleranceBoundaryAccepted to pin the
// exact strict-greater-than boundary shape.
func TestVerifyMandate_NbfOneSecondPastToleranceRejected(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	offerDigest := canonicalDigestLocal(t, defaultOfferBody())
	nonce := "nbf-boundary-past-nonce"
	pastBoundary := time.Now().Unix() + int64(DefaultIATToleranceSeconds) + 1
	presentation, _ := buildPresentation(t, buildPresentationOptions{
		asKey:       asKey,
		holderKey:   holderKey,
		nonce:       nonce,
		offerDigest: &offerDigest,
		nbf:         &pastBoundary,
	})
	jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}
	_, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		JWKS:           jwks,
		ExpectedNonce:  nonce,
	})
	if err == nil {
		t.Fatalf("nbf == now + tolerance + 1 should be rejected")
	}
	ve, _ := err.(*VerifyError)
	if ve == nil || ve.Code != "invalid_mandate_claims" {
		t.Fatalf("expected invalid_mandate_claims, got %v", err)
	}
	if !strings.Contains(ve.Message, "not yet valid") {
		t.Fatalf("expected message to mention 'not yet valid', got %q", ve.Message)
	}
}

// -------------------------------------------------------------------------
// Media-type transition: an OID4Pay EdDSA mandate carrying typ
// dc+sd-jwt verifies exactly like the vc+sd-jwt one; any other typ is
// still refused.
// -------------------------------------------------------------------------

func TestVerifyMandate_DCSDJWTVariantAccepted(t *testing.T) {
	asKey := makeMLKey(t, "as-dc-kid")
	holderKey := makeMLKey(t, "")
	offerDigest := canonicalDigestLocal(t, defaultOfferBody())
	presentation, mandateID := buildPresentation(t, buildPresentationOptions{
		asKey:       asKey,
		holderKey:   holderKey,
		nonce:       "dc-sd-jwt-nonce",
		offerDigest: &offerDigest,
		typ:         MandateTypDC,
	})
	res, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		JWKS:                &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}},
		ExpectedIssuer:      DefaultASIssuer,
		ExpectedNonce:       "dc-sd-jwt-nonce",
		ExpectedOfferDigest: offerDigest,
	})
	if err != nil {
		t.Fatalf("dc+sd-jwt mandate should verify: %v", err)
	}
	if res.MandateID != mandateID || res.Profile != ProfileOID4AC || res.Issuer != DefaultASIssuer || res.VCT != DefaultVCT {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.CnfJKT != thumbprintOf(t, holderKey.publicJWK) {
		t.Fatalf("CnfJKT mismatch")
	}
}

func TestVerifyMandate_OtherTypRejected(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	presentation, _ := buildPresentation(t, buildPresentationOptions{
		asKey: asKey, holderKey: holderKey, nonce: "typ-nonce", typ: "JWT",
	})
	_, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		JWKS:           &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}},
		ExpectedNonce:  "typ-nonce",
	})
	expectCode(t, err, "invalid_mandate_claims", "typ")
}

// -------------------------------------------------------------------------
// The mandate, its KB-JWT and the holder key are ML-DSA-65 only. A mandate
// signed with EdDSA, an ES256 or EdDSA KB-JWT and an OKP or
// EC holder key are refused, each where it enters.
// -------------------------------------------------------------------------

func TestVerifyMandate_ClassicalSignaturesAndKeysRefused(t *testing.T) {
	asKey := makeMLKey(t, "as-kid")
	holder := makeMLKey(t, "")
	opts := VerifyMandateOptions{ExpectedIssuer: DefaultASIssuer, JWKS: &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}, ExpectedNonce: "classical-nonce"}
	verify := func(compact, kb string) error {
		_, err := VerifyMandate(compact+kb, DefaultMerchantAudience, opts)
		return err
	}
	kbFor := func(compact string, o kbOptions) string {
		o.sdJwtCompactWithoutKB, o.aud, o.nonce = compact, DefaultMerchantAudience, "classical-nonce"
		return mintKBJWT(t, o)
	}

	// The control: ML-DSA-65 end to end verifies.
	compact, _, mandateID := issueMandateFixture(t, issueOptions{asKey: asKey, holderKey: holder})
	res, err := VerifyMandate(compact+kbFor(compact, kbOptions{holderKey: holder}), DefaultMerchantAudience, opts)
	if err != nil || res.MandateID != mandateID || res.CnfJKT != thumbprintOf(t, holder.publicJWK) {
		t.Fatalf("an ML-DSA-65 mandate must verify: %v %+v", err, res)
	}

	// A mandate the AS signed with EdDSA: refused at the
	// header, whatever the JWKS holds (here the Ed25519 key that signed it).
	edAS := makeEdKey(t, "as-kid")
	edMandate, _, _ := issueMandateFixture(t, issueOptions{edASKey: edAS, holderKey: holder})
	_, err = VerifyMandate(edMandate+kbFor(edMandate, kbOptions{holderKey: holder}), DefaultMerchantAudience,
		VerifyMandateOptions{ExpectedIssuer: DefaultASIssuer, JWKS: &JWKSet{Keys: []JSONWebKey{edAS.publicJWK, asKey.publicJWK}}, ExpectedNonce: "classical-nonce"})
	expectCode(t, err, "invalid_mandate_signature", "ML-DSA-65 only")

	// An ML-DSA-65 mandate whose kid names an Ed25519 key in the AS JWKS.
	_, err = VerifyMandate(compact+kbFor(compact, kbOptions{holderKey: holder}), DefaultMerchantAudience,
		VerifyMandateOptions{ExpectedIssuer: DefaultASIssuer, JWKS: &JWKSet{Keys: []JSONWebKey{edAS.publicJWK}}, ExpectedNonce: "classical-nonce"})
	expectCode(t, err, "invalid_mandate_signature", "no usable ML-DSA-65")

	// KB-JWTs signed ES256 or EdDSA: refused at the header.
	p256 := makeP256Key(t, "holder-p256")
	expectCode(t, verify(compact, kbFor(compact, kbOptions{p256Holder: p256})), "kb_jwt_alg_rejected", "")
	expectCode(t, verify(compact, kbFor(compact, kbOptions{edHolder: makeEdKey(t, "")})), "kb_jwt_alg_rejected", "")

	// A credential binding a P-256 holder key (cnf.jkt of it, or cnf.jwk).
	p256Bound, _, _ := issueMandateFixture(t, issueOptions{asKey: asKey, holderJWK: p256.publicJWK})
	expectCode(t, verify(p256Bound, kbFor(p256Bound, kbOptions{p256Holder: p256})), "kb_jwt_alg_rejected", "")
	cnfP256, _, _ := issueMandateFixture(t, issueOptions{asKey: asKey, cnf: map[string]interface{}{"jwk": publicMembers(p256.publicJWK)}})
	expectCode(t, verify(cnfP256, kbFor(cnfP256, kbOptions{holderKey: holder})), "invalid_mandate_claims", "AKP ML-DSA-65")
}

// An ML-DSA-65 KB-JWT whose header jwk is an OKP or EC key: the key type
// check fires before any thumbprint or import.
func TestVerifyMandate_KBHeaderJWKNotAKPRejected(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	compact, _, _ := issueMandateFixture(t, issueOptions{asKey: asKey, holderKey: holderKey})
	digest := sha256.Sum256([]byte(compact))
	payload := map[string]interface{}{
		"iat": time.Now().Unix(), "aud": DefaultMerchantAudience, "nonce": "mismatch-nonce",
		"sd_hash": base64.RawURLEncoding.EncodeToString(digest[:]),
	}
	for name, jwk := range map[string]JSONWebKey{
		"an OKP key":                makeEdKey(t, "").publicJWK,
		"an EC key":                 makeP256Key(t, "").publicJWK,
		"an AKP key of another alg": {"kty": AKP, "alg": "ML-DSA-44", "pub": holderKey.publicJWK["pub"]},
	} {
		header := map[string]interface{}{"typ": KBJWTTyp, "alg": MLDSA65, "jwk": jwk}
		kb := signMLDSAJWT(t, header, payload, holderKey.private)
		_, err := VerifyMandate(compact+kb, DefaultMerchantAudience, VerifyMandateOptions{
			ExpectedIssuer: DefaultASIssuer,
			JWKS:           &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}},
			ExpectedNonce:  "mismatch-nonce",
		})
		if ve, ok := err.(*VerifyError); !ok || ve.Code != "kb_jwt_jwk_kty_rejected" {
			t.Fatalf("%s in the KB-JWT header: want kb_jwt_jwk_kty_rejected, got %v", name, err)
		}
	}
}

// -------------------------------------------------------------------------
// Holder binding through cnf.jwk.
// -------------------------------------------------------------------------

func TestVerifyMandate_CnfJWKBindingWithoutHeaderJWKAccepted(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	compact, _, _ := issueMandateFixture(t, issueOptions{
		asKey: asKey, holderKey: holderKey,
		cnf: map[string]interface{}{"jwk": publicMembers(holderKey.publicJWK)},
	})
	kb := mintKBJWT(t, kbOptions{
		sdJwtCompactWithoutKB: compact, aud: DefaultMerchantAudience, nonce: "cnf-jwk-nonce",
		holderKey: holderKey, omitHeaderJWK: true,
	})
	res, err := VerifyMandate(compact+kb, DefaultMerchantAudience, VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		JWKS:           &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}},
		ExpectedNonce:  "cnf-jwk-nonce",
	})
	if err != nil {
		t.Fatalf("cnf.jwk binding should verify: %v", err)
	}
	if res.CnfJKT != thumbprintOf(t, holderKey.publicJWK) {
		t.Fatalf("CnfJKT mismatch")
	}
}

func TestVerifyMandate_KBByAnotherKeyUnderCnfJWKRejected(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	other := makeMLKey(t, "")
	compact, _, _ := issueMandateFixture(t, issueOptions{
		asKey: asKey, holderKey: holderKey,
		cnf: map[string]interface{}{"jwk": publicMembers(holderKey.publicJWK)},
	})
	kb := mintKBJWT(t, kbOptions{
		sdJwtCompactWithoutKB: compact, aud: DefaultMerchantAudience, nonce: "cnf-jwk-other-nonce",
		holderKey: other, omitHeaderJWK: true,
	})
	_, err := VerifyMandate(compact+kb, DefaultMerchantAudience, VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		JWKS:           &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}},
		ExpectedNonce:  "cnf-jwk-other-nonce",
	})
	expectCode(t, err, "kb_jwt_signature_invalid", "")
}

func TestVerifyMandate_CnfJKTAndJWKDisagreeRejected(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	other := makeMLKey(t, "")
	compact, _, _ := issueMandateFixture(t, issueOptions{
		asKey: asKey, holderKey: holderKey,
		cnf: map[string]interface{}{
			"jkt": thumbprintOf(t, other.publicJWK),
			"jwk": publicMembers(holderKey.publicJWK),
		},
	})
	kb := mintKBJWT(t, kbOptions{
		sdJwtCompactWithoutKB: compact, aud: DefaultMerchantAudience, nonce: "cnf-conflict-nonce", holderKey: holderKey,
	})
	_, err := VerifyMandate(compact+kb, DefaultMerchantAudience, VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		JWKS:           &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}},
		ExpectedNonce:  "cnf-conflict-nonce",
	})
	expectCode(t, err, "holder_binding_mismatch", "")
}

func TestVerifyMandate_CnfJWKPrivateMaterialRejected(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	private := publicMembers(holderKey.publicJWK)
	private["priv"] = base64.RawURLEncoding.EncodeToString(holderKey.private.Bytes())
	compact, _, _ := issueMandateFixture(t, issueOptions{
		asKey: asKey, holderKey: holderKey, cnf: map[string]interface{}{"jwk": private},
	})
	kb := mintKBJWT(t, kbOptions{
		sdJwtCompactWithoutKB: compact, aud: DefaultMerchantAudience, nonce: "cnf-private-nonce", holderKey: holderKey,
	})
	_, err := VerifyMandate(compact+kb, DefaultMerchantAudience, VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		JWKS:           &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}},
		ExpectedNonce:  "cnf-private-nonce",
	})
	expectCode(t, err, "invalid_mandate_claims", "public parameters only")
}

// An AKP holder key whose pub is not 1952 bytes is refused before any
// signature is checked: in cnf.jwk at the binding, in the KB-JWT header at
// its thumbprint.
func TestVerifyMandate_MalformedMLDSAHolderKeyRefused(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	bad := publicMembers(holderKey.publicJWK)
	bad["pub"] = base64.RawURLEncoding.EncodeToString(make([]byte, MLDSA65PublicKeySize-1))
	compact, _, _ := issueMandateFixture(t, issueOptions{
		asKey: asKey, holderKey: holderKey, cnf: map[string]interface{}{"jwk": bad},
	})
	kb := mintKBJWT(t, kbOptions{
		sdJwtCompactWithoutKB: compact, aud: DefaultMerchantAudience, nonce: "bad-key-nonce",
		holderKey: holderKey, omitHeaderJWK: true,
	})
	opts := VerifyMandateOptions{ExpectedIssuer: DefaultASIssuer, JWKS: &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}, ExpectedNonce: "bad-key-nonce"}
	_, err := VerifyMandate(compact+kb, DefaultMerchantAudience, opts)
	expectCode(t, err, "invalid_mandate_claims", "thumbprint")

	good, _, _ := issueMandateFixture(t, issueOptions{asKey: asKey, holderKey: holderKey})
	digest := sha256.Sum256([]byte(good))
	header := map[string]interface{}{"typ": KBJWTTyp, "alg": MLDSA65, "jwk": bad}
	payload := map[string]interface{}{
		"iat": time.Now().Unix(), "aud": DefaultMerchantAudience, "nonce": "bad-key-nonce",
		"sd_hash": base64.RawURLEncoding.EncodeToString(digest[:]),
	}
	_, err = VerifyMandate(good+signMLDSAJWT(t, header, payload, holderKey.private), DefaultMerchantAudience, opts)
	expectCode(t, err, "kb_jwt_thumbprint_failed", "")
}

// -------------------------------------------------------------------------
// Transaction pins.
// -------------------------------------------------------------------------

func TestVerifyMandate_PinsAcceptedWhenEqual(t *testing.T) {
	asKey := makeMLKey(t, "")
	holderKey := makeMLKey(t, "")
	presentation, _ := buildPresentation(t, buildPresentationOptions{asKey: asKey, holderKey: holderKey, nonce: "pins-nonce"})
	amount := int64(2599)
	res, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		ExpectedIssuer:      DefaultASIssuer,
		JWKS:                &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}},
		ExpectedNonce:       "pins-nonce",
		ExpectedAmountMinor: &amount,
		ExpectedCurrency:    "EUR",
		ExpectedPayee:       "https://shop.example.com",
	})
	if err != nil {
		t.Fatalf("equal pins should verify: %v", err)
	}
	if *res.AmountMinor != 2599 {
		t.Fatalf("AmountMinor %d", *res.AmountMinor)
	}
}

func TestVerifyMandate_PinsThatDifferRejected(t *testing.T) {
	other := int64(2600)
	cases := []struct {
		name string
		pin  func(*VerifyMandateOptions)
		code string
	}{
		{"amount", func(o *VerifyMandateOptions) { o.ExpectedAmountMinor = &other }, "amount_mismatch"},
		{"currency", func(o *VerifyMandateOptions) { o.ExpectedCurrency = "USD" }, "currency_mismatch"},
		{"payee", func(o *VerifyMandateOptions) { o.ExpectedPayee = "https://other.example.com" }, "payee_mismatch"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			asKey := makeMLKey(t, "")
			holderKey := makeMLKey(t, "")
			presentation, _ := buildPresentation(t, buildPresentationOptions{asKey: asKey, holderKey: holderKey, nonce: "pin-nonce"})
			opts := VerifyMandateOptions{ExpectedIssuer: DefaultASIssuer, JWKS: &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}, ExpectedNonce: "pin-nonce"}
			tc.pin(&opts)
			_, err := VerifyMandate(presentation, DefaultMerchantAudience, opts)
			expectCode(t, err, tc.code, "")
		})
	}
}
