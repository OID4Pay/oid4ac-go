package oid4ac

import (
	"testing"
	"time"
)

func TestVerifyOffer_HappyPath(t *testing.T) {
	merchantKey := makeMLKey(t, "merchant-test-kid")
	jwks := &JWKSet{Keys: []JSONWebKey{merchantKey.publicJWK}}
	bundle := signMLDSAOffer(t, merchantKey, defaultOfferBody(), signOfferOptions{})
	headers := OfferSignatureHeaders{
		SignatureInput: bundle.SignatureInput,
		Signature:      bundle.Signature,
		ContentDigest:  bundle.ContentDigest,
		ContentType:    bundle.ContentType,
		Method:         bundle.Method,
		TargetURI:      bundle.TargetURI,
	}
	res, err := VerifyOffer(defaultOfferBody(), headers, jwks, VerifyOfferOptions{ExpectedTargetURI: headers.TargetURI})
	if err != nil {
		t.Fatalf("happy offer verify failed: %v", err)
	}
	if res.KeyID != merchantKey.kid {
		t.Fatalf("keyid mismatch: %q vs %q", res.KeyID, merchantKey.kid)
	}
	if res.Alg != MLDSA65HTTPSigAlg {
		t.Fatalf("alg mismatch: %s", res.Alg)
	}
	if res.Authority != "shop.example.com" {
		t.Fatalf("authority mismatch: %s", res.Authority)
	}
}

// An offer signed ecdsa-p256-sha256 is refused at the signature input even
// when its key is in the JWKS.
func TestVerifyOffer_P256Refused(t *testing.T) {
	merchantKey := makeP256Key(t, "merchant-p256-kid")
	jwks := &JWKSet{Keys: []JSONWebKey{merchantKey.publicJWK}}
	bundle := signP256Offer(t, merchantKey, defaultOfferBody(), signOfferOptions{})
	headers := OfferSignatureHeaders{
		SignatureInput: bundle.SignatureInput,
		Signature:      bundle.Signature,
		ContentDigest:  bundle.ContentDigest,
		ContentType:    bundle.ContentType,
		Method:         bundle.Method,
		TargetURI:      bundle.TargetURI,
	}
	_, err := VerifyOffer(defaultOfferBody(), headers, jwks, VerifyOfferOptions{ExpectedTargetURI: headers.TargetURI})
	if ve, ok := err.(*VerifyError); !ok || ve.Code != "offer_alg_rejected" {
		t.Fatalf("want offer_alg_rejected, got %v", err)
	}
}

func TestVerifyOffer_BodyTamperedRejected(t *testing.T) {
	merchantKey := makeMLKey(t, "")
	jwks := &JWKSet{Keys: []JSONWebKey{merchantKey.publicJWK}}
	bundle := signMLDSAOffer(t, merchantKey, defaultOfferBody(), signOfferOptions{})
	tampered := defaultOfferBody()
	tampered["price"] = "999.99"
	headers := OfferSignatureHeaders{
		SignatureInput: bundle.SignatureInput,
		Signature:      bundle.Signature,
		ContentDigest:  bundle.ContentDigest,
		ContentType:    bundle.ContentType,
		Method:         bundle.Method,
		TargetURI:      bundle.TargetURI,
	}
	_, err := VerifyOffer(tampered, headers, jwks, VerifyOfferOptions{ExpectedTargetURI: headers.TargetURI})
	if err == nil {
		t.Fatalf("tampered body should be rejected")
	}
	ve, _ := err.(*VerifyError)
	if ve == nil || ve.Code != "offer_body_digest_mismatch" {
		t.Fatalf("expected offer_body_digest_mismatch, got %v", err)
	}
}

func TestVerifyOffer_ExpiredRejected(t *testing.T) {
	merchantKey := makeMLKey(t, "")
	jwks := &JWKSet{Keys: []JSONWebKey{merchantKey.publicJWK}}
	now := time.Now().Unix()
	bundle := signMLDSAOffer(t, merchantKey, defaultOfferBody(), signOfferOptions{
		created: now - 600,
		expires: now - 300,
	})
	headers := OfferSignatureHeaders{
		SignatureInput: bundle.SignatureInput,
		Signature:      bundle.Signature,
		ContentDigest:  bundle.ContentDigest,
		ContentType:    bundle.ContentType,
		Method:         bundle.Method,
		TargetURI:      bundle.TargetURI,
	}
	_, err := VerifyOffer(defaultOfferBody(), headers, jwks, VerifyOfferOptions{ExpectedTargetURI: headers.TargetURI})
	if err == nil {
		t.Fatalf("expired offer should be rejected")
	}
	ve, _ := err.(*VerifyError)
	if ve == nil || ve.Code != "offer_signature_expired" {
		t.Fatalf("expected offer_signature_expired, got %v", err)
	}
}

func TestVerifyOffer_UnknownKeyIDRejected(t *testing.T) {
	merchantKey := makeMLKey(t, "known-kid")
	foreignKey := makeMLKey(t, "foreign-kid")
	jwks := &JWKSet{Keys: []JSONWebKey{merchantKey.publicJWK}}
	bundle := signMLDSAOffer(t, foreignKey, defaultOfferBody(), signOfferOptions{})
	headers := OfferSignatureHeaders{
		SignatureInput: bundle.SignatureInput,
		Signature:      bundle.Signature,
		ContentDigest:  bundle.ContentDigest,
		ContentType:    bundle.ContentType,
		Method:         bundle.Method,
		TargetURI:      bundle.TargetURI,
	}
	_, err := VerifyOffer(defaultOfferBody(), headers, jwks, VerifyOfferOptions{ExpectedTargetURI: headers.TargetURI})
	if err == nil {
		t.Fatalf("unknown keyid should be rejected")
	}
	ve, _ := err.(*VerifyError)
	if ve == nil || ve.Code != "offer_keyid_unknown" {
		t.Fatalf("expected offer_keyid_unknown, got %v", err)
	}
}

func TestVerifyOffer_AlgHmacRejected(t *testing.T) {
	merchantKey := makeMLKey(t, "")
	jwks := &JWKSet{Keys: []JSONWebKey{merchantKey.publicJWK}}
	bundle := signMLDSAOffer(t, merchantKey, defaultOfferBody(), signOfferOptions{})
	// Substitute alg="ml-dsa-65" with alg="hmac-sha256" in the input.
	hmacInput := bundle.SignatureInput
	old := `alg="ml-dsa-65"`
	if idx := stringIndex(hmacInput, old); idx >= 0 {
		hmacInput = hmacInput[:idx] + `alg="hmac-sha256"` + hmacInput[idx+len(old):]
	} else {
		t.Fatalf("could not patch alg in signature input")
	}
	headers := OfferSignatureHeaders{
		SignatureInput: hmacInput,
		Signature:      bundle.Signature,
		ContentDigest:  bundle.ContentDigest,
		ContentType:    bundle.ContentType,
		Method:         bundle.Method,
		TargetURI:      bundle.TargetURI,
	}
	_, err := VerifyOffer(defaultOfferBody(), headers, jwks, VerifyOfferOptions{ExpectedTargetURI: headers.TargetURI})
	if err == nil {
		t.Fatalf("hmac alg should be rejected")
	}
	ve, _ := err.(*VerifyError)
	if ve == nil || ve.Code != "offer_alg_rejected" {
		t.Fatalf("expected offer_alg_rejected, got %v", err)
	}
}

func stringIndex(s, substr string) int {
	for i := 0; i+len(substr) <= len(s); i++ {
		if s[i:i+len(substr)] == substr {
			return i
		}
	}
	return -1
}

// TestVerifyOffer_TargetURIPinEnforced exercises offer URL pinning.
// When the caller pins ExpectedTargetURI, a mismatch MUST raise
// offer_target_uri_mismatch.
func TestVerifyOffer_TargetURIPinEnforced(t *testing.T) {
	merchantKey := makeMLKey(t, "")
	jwks := &JWKSet{Keys: []JSONWebKey{merchantKey.publicJWK}}
	bundle := signMLDSAOffer(t, merchantKey, defaultOfferBody(), signOfferOptions{
		targetURI: "https://shop.example.com/oid4ac/offer/demo-tote",
	})
	headers := OfferSignatureHeaders{
		SignatureInput: bundle.SignatureInput,
		Signature:      bundle.Signature,
		ContentDigest:  bundle.ContentDigest,
		ContentType:    bundle.ContentType,
		Method:         bundle.Method,
		TargetURI:      bundle.TargetURI,
	}
	_, err := VerifyOffer(defaultOfferBody(), headers, jwks, VerifyOfferOptions{
		ExpectedTargetURI: "https://shop.example.com/oid4ac/offer/DIFFERENT",
	})
	if err == nil {
		t.Fatalf("target URI pin mismatch should be rejected")
	}
	ve, _ := err.(*VerifyError)
	if ve == nil || ve.Code != "offer_target_uri_mismatch" {
		t.Fatalf("expected offer_target_uri_mismatch, got %v", err)
	}
}

// TestVerifyOffer_SignatureByteFlippedRejected exercises offer
// signature-byte tamper detection: flipping a byte of the signature
// MUST cause verification to fail.
func TestVerifyOffer_SignatureByteFlippedRejected(t *testing.T) {
	merchantKey := makeMLKey(t, "")
	jwks := &JWKSet{Keys: []JSONWebKey{merchantKey.publicJWK}}
	bundle := signMLDSAOffer(t, merchantKey, defaultOfferBody(), signOfferOptions{})
	// Swap the first base64 byte of the signature.
	sig := bundle.Signature
	eq := stringIndex(sig, "=:")
	if eq < 0 || sig[len(sig)-1] != ':' {
		t.Fatalf("signature header has unexpected shape: %q", sig)
	}
	label := sig[:eq]
	blob := sig[eq+2 : len(sig)-1]
	if len(blob) == 0 {
		t.Fatalf("signature payload is empty")
	}
	var swap byte = 'A'
	if blob[0] == 'A' {
		swap = 'B'
	}
	tampered := label + "=:" + string(swap) + blob[1:] + ":"
	headers := OfferSignatureHeaders{
		SignatureInput: bundle.SignatureInput,
		Signature:      tampered,
		ContentDigest:  bundle.ContentDigest,
		ContentType:    bundle.ContentType,
		Method:         bundle.Method,
		TargetURI:      bundle.TargetURI,
	}
	_, err := VerifyOffer(defaultOfferBody(), headers, jwks, VerifyOfferOptions{ExpectedTargetURI: headers.TargetURI})
	if err == nil {
		t.Fatalf("flipped signature byte should be rejected")
	}
	ve, _ := err.(*VerifyError)
	if ve == nil || ve.Code != "offer_signature_invalid" {
		t.Fatalf("expected offer_signature_invalid, got %v", err)
	}
}
