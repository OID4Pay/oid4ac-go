package oid4ac

import (
	"crypto/mldsa"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

const perOrderOfferTarget = "https://shop.example.com/agent/store-1/oid4ac/offer/ORD-1001"

func perOrderOfferBody() []byte {
	return []byte(`{
		"valid_until": "2026-10-04T12:05:00Z",
		"offer_id": "ORD-1001",
		"merchant": "https://shop.example.com",
		"total_minor": 4995,
		"currency": "EUR",
		"line_items": [
			{"sku": "MUG-1", "title": "Salt & Pepper <mug>", "quantity": 2, "unit_minor": 1500},
			{"sku": "TOTE-1", "title": "Tote", "quantity": 1, "unit_minor": 1995}
		]
	}`)
}

func signTestOffer(t *testing.T, key *mlKey, now time.Time, ttl time.Duration) ([]byte, OfferSignatureHeaders) {
	t.Helper()
	body, headers, err := SignOffer(perOrderOfferBody(), SignOfferOptions{
		Method:      "GET",
		TargetURI:   perOrderOfferTarget,
		ContentType: "application/json",
		KeyID:       key.kid,
		SigningKey:  key.private,
		Now:         now,
		TTL:         ttl,
	})
	if err != nil {
		t.Fatalf("SignOffer: %v", err)
	}
	return body, headers
}

func decodeJSON(t *testing.T, raw []byte) interface{} {
	t.Helper()
	var v interface{}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("canonical body is not JSON: %v", err)
	}
	return v
}

func TestSignOffer_RoundTrip(t *testing.T) {
	key := makeMLKey(t, "merchant-kid")
	jwks := &JWKSet{Keys: []JSONWebKey{key.publicJWK}} // alg "ML-DSA-65" (JOSE name)
	body, headers := signTestOffer(t, key, time.Time{}, 0)

	res, err := VerifyOffer(decodeJSON(t, body), headers, jwks, VerifyOfferOptions{
		ExpectedTargetURI: perOrderOfferTarget,
	})
	if err != nil {
		t.Fatalf("VerifyOffer rejected a SignOffer output: %v", err)
	}
	if res.KeyID != "merchant-kid" || res.Alg != MLDSA65HTTPSigAlg {
		t.Fatalf("unexpected result %+v", res)
	}
	if res.Expires-res.Created != 300 {
		t.Fatalf("default TTL must be 300s, got %d", res.Expires-res.Created)
	}
	if res.Authority != "shop.example.com" {
		t.Fatalf("authority %q", res.Authority)
	}
	// The returned bytes are the canonical form: sorted keys, compact.
	if !strings.HasPrefix(string(body), `{"currency":"EUR","line_items":[`) {
		t.Fatalf("body not canonical: %s", body)
	}
	// The digest the verifier computed is the offer_digest contract.
	want, err := CanonicalOfferDigest(decodeJSON(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if res.BodyDigest != want {
		t.Fatalf("digest %q != canonical digest %q", res.BodyDigest, want)
	}
}

func TestSignOffer_HeaderShapeMatchesKAT(t *testing.T) {
	key := makeMLKey(t, "k1")
	_, headers := signTestOffer(t, key, time.Time{}, 0)

	var katFile struct {
		Vectors []struct {
			ID         string   `json:"id"`
			Components []string `json:"expected_covered_components"`
			Parameters []string `json:"expected_parameters"`
			Algs       []string `json:"expected_alg_values_allowed"`
		} `json:"kat_vectors"`
	}
	raw, err := os.ReadFile("testdata/offer-vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	if err := json.Unmarshal(raw, &katFile); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	var found bool
	for _, v := range katFile.Vectors {
		if v.ID != "kat_rfc9421_signature_input_components" {
			continue
		}
		found = true
		parsed, err := parseSignatureInput(headers.SignatureInput)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(parsed.Components, " ") != strings.Join(v.Components, " ") {
			t.Fatalf("components %v, KAT wants %v", parsed.Components, v.Components)
		}
		for _, p := range v.Parameters {
			if _, ok := parsed.Params[p]; !ok {
				t.Fatalf("Signature-Input is missing parameter %s: %s", p, headers.SignatureInput)
			}
		}
		// The vectors allow ml-dsa-65 alone, and the SDK signs it and nothing else.
		if strings.Join(v.Algs, " ") != MLDSA65HTTPSigAlg {
			t.Fatalf("KAT allows %v, want only %q", v.Algs, MLDSA65HTTPSigAlg)
		}
		if parsed.Params["alg"] != MLDSA65HTTPSigAlg {
			t.Fatalf("alg %q, want %q", parsed.Params["alg"], MLDSA65HTTPSigAlg)
		}
	}
	if !found {
		t.Fatalf("KAT kat_rfc9421_signature_input_components missing from the vectors file")
	}
	if !strings.HasPrefix(headers.ContentDigest, "sha-256=:") || !strings.HasSuffix(headers.ContentDigest, ":") {
		t.Fatalf("Content-Digest shape: %s", headers.ContentDigest)
	}
	if !strings.HasPrefix(headers.Signature, "sig1=:") {
		t.Fatalf("Signature shape: %s", headers.Signature)
	}
}

func TestSignOffer_ExpiredRejected_KAT(t *testing.T) {
	// An offer whose expires is at or before now is refused.
	key := makeMLKey(t, "k1")
	jwks := &JWKSet{Keys: []JSONWebKey{key.publicJWK}}
	signedAt := time.Now().Add(-10 * time.Minute)
	body, headers := signTestOffer(t, key, signedAt, 60*time.Second)
	_, err := VerifyOffer(decodeJSON(t, body), headers, jwks, VerifyOfferOptions{ExpectedTargetURI: headers.TargetURI})
	ve, _ := err.(*VerifyError)
	if ve == nil || ve.Code != "offer_signature_expired" {
		t.Fatalf("expected offer_signature_expired, got %v", err)
	}
	// And exactly one second after expiry at the boundary (expires == now).
	created := time.Unix(1_800_000_000, 0)
	body, headers = signTestOffer(t, key, created, 60*time.Second)
	_, err = VerifyOffer(decodeJSON(t, body), headers, jwks, VerifyOfferOptions{ExpectedTargetURI: headers.TargetURI, Now: created.Add(60 * time.Second)})
	if ve, _ := err.(*VerifyError); ve == nil || ve.Code != "offer_signature_expired" {
		t.Fatalf("expires == now must be expired, got %v", err)
	}
	if _, err = VerifyOffer(decodeJSON(t, body), headers, jwks, VerifyOfferOptions{ExpectedTargetURI: headers.TargetURI, Now: created.Add(59 * time.Second)}); err != nil {
		t.Fatalf("one second before expiry must verify: %v", err)
	}
}

func TestSignOffer_TamperedBodyRejected(t *testing.T) {
	key := makeMLKey(t, "k1")
	jwks := &JWKSet{Keys: []JSONWebKey{key.publicJWK}}
	body, headers := signTestOffer(t, key, time.Time{}, 0)
	doc := decodeJSON(t, body).(map[string]interface{})
	doc["total_minor"] = float64(1)
	_, err := VerifyOffer(doc, headers, jwks, VerifyOfferOptions{ExpectedTargetURI: headers.TargetURI})
	if ve, _ := err.(*VerifyError); ve == nil || ve.Code != "offer_body_digest_mismatch" {
		t.Fatalf("expected offer_body_digest_mismatch, got %v", err)
	}
}

func TestSignOffer_WrongTargetURIRejected(t *testing.T) {
	key := makeMLKey(t, "k1")
	jwks := &JWKSet{Keys: []JSONWebKey{key.publicJWK}}
	body, headers := signTestOffer(t, key, time.Time{}, 0)

	// The verifier pins the URL it fetched.
	_, err := VerifyOffer(decodeJSON(t, body), headers, jwks, VerifyOfferOptions{
		ExpectedTargetURI: "https://shop.example.com/agent/store-1/oid4ac/offer/ORD-9999",
	})
	if ve, _ := err.(*VerifyError); ve == nil || ve.Code != "offer_target_uri_mismatch" {
		t.Fatalf("expected offer_target_uri_mismatch, got %v", err)
	}
	// A replayed response claiming another URL breaks the signature.
	headers.TargetURI = "https://shop.example.com/agent/store-1/oid4ac/offer/ORD-9999"
	_, err = VerifyOffer(decodeJSON(t, body), headers, jwks, VerifyOfferOptions{ExpectedTargetURI: headers.TargetURI})
	if ve, _ := err.(*VerifyError); ve == nil || ve.Code != "offer_signature_invalid" {
		t.Fatalf("expected offer_signature_invalid, got %v", err)
	}
}

func TestSignOffer_RejectsBadOptions(t *testing.T) {
	key := makeMLKey(t, "k1")
	base := SignOfferOptions{TargetURI: perOrderOfferTarget, KeyID: key.kid, SigningKey: key.private}

	tooLong := base
	tooLong.TTL = 301 * time.Second
	if _, _, err := SignOffer(perOrderOfferBody(), tooLong); err == nil {
		t.Fatal("TTL above 300s must be refused")
	}
	tooShort := base
	tooShort.TTL = 500 * time.Millisecond
	if _, _, err := SignOffer(perOrderOfferBody(), tooShort); err == nil {
		t.Fatal("TTL below one second must be refused")
	}
	small, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	for name, k := range map[string]*mldsa.PrivateKey{"no key": nil, "an ML-DSA-44 key": small} {
		badKey := base
		badKey.SigningKey = k
		if _, _, err := SignOffer(perOrderOfferBody(), badKey); err == nil {
			t.Fatalf("%s must be refused; only ML-DSA-65 signs", name)
		}
	}
	noKid := base
	noKid.KeyID = ""
	if _, _, err := SignOffer(perOrderOfferBody(), noKid); err == nil {
		t.Fatal("empty KeyID must be refused")
	}
	noURI := base
	noURI.TargetURI = ""
	if _, _, err := SignOffer(perOrderOfferBody(), noURI); err == nil {
		t.Fatal("empty TargetURI must be refused")
	}
	relURI := base
	relURI.TargetURI = "/agent/x"
	if _, _, err := SignOffer(perOrderOfferBody(), relURI); err == nil {
		t.Fatal("relative TargetURI must be refused")
	}
	if _, _, err := SignOffer([]byte(`{"a":`), base); err == nil {
		t.Fatal("invalid JSON must be refused")
	}
	if _, _, err := SignOffer([]byte(`{} {}`), base); err == nil {
		t.Fatal("two JSON values must be refused")
	}
	okTTL := base
	okTTL.TTL = 300 * time.Second
	if _, _, err := SignOffer(perOrderOfferBody(), okTTL); err != nil {
		t.Fatalf("300s TTL must be accepted: %v", err)
	}
}

func TestSignOffer_NonceIsFresh(t *testing.T) {
	key := makeMLKey(t, "k1")
	_, a := signTestOffer(t, key, time.Time{}, 0)
	_, b := signTestOffer(t, key, time.Time{}, 0)
	pa, _ := parseSignatureInput(a.SignatureInput)
	pb, _ := parseSignatureInput(b.SignatureInput)
	if pa.Params["nonce"] == pb.Params["nonce"] {
		t.Fatal("two signatures must carry different nonces")
	}
	raw, err := b64URLDecode(pa.Params["nonce"])
	if err != nil || len(raw) != 16 {
		t.Fatalf("nonce must be 16 bytes of base64url, got %q (%v)", pa.Params["nonce"], err)
	}
}

func TestCanonicalJSON_KeepsHTMLUnsafeAndLineSeparatorsRaw(t *testing.T) {
	// Go's encoding/json escapes <, >, & and U+2028/9 by default; the
	// canonical form keeps them raw, so without this the offer_digest of a
	// title such as "Salt & Pepper" would differ from the signer's.
	got, err := canonicalJSON(map[string]interface{}{
		"a&b":  "x<y>&z" + string(rune(0x2028)) + string(rune(0x2029)),
		"back": "\\" + "u2028",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "{\"a&b\":\"x<y>&z" + string(rune(0x2028)) + string(rune(0x2029)) + "\",\"back\":\"\\\\u2028\"}"
	if string(got) != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}

func TestVerifyOffer_RequiresNonceAndBoundsLifetime(t *testing.T) {
	key := makeMLKey(t, "k1")
	jwks := &JWKSet{Keys: []JSONWebKey{key.publicJWK}}
	body := decodeJSON(t, perOrderOfferBody())
	now := time.Now().Unix()

	// A long-lived signature (301s) is refused.
	long := signMLDSAOffer(t, key, body, signOfferOptions{
		targetURI: perOrderOfferTarget, created: now, expires: now + 301,
	})
	_, err := VerifyOffer(body, OfferSignatureHeaders{
		SignatureInput: long.SignatureInput, Signature: long.Signature, ContentDigest: long.ContentDigest,
		ContentType: long.ContentType, Method: long.Method, TargetURI: long.TargetURI,
	}, jwks, VerifyOfferOptions{ExpectedTargetURI: long.TargetURI})
	if ve, _ := err.(*VerifyError); ve == nil || ve.Code != "offer_signature_lifetime_exceeded" {
		t.Fatalf("expected offer_signature_lifetime_exceeded, got %v", err)
	}
	// A catalog-sized ceiling can be passed explicitly.
	if _, err = VerifyOffer(body, OfferSignatureHeaders{
		SignatureInput: long.SignatureInput, Signature: long.Signature, ContentDigest: long.ContentDigest,
		ContentType: long.ContentType, Method: long.Method, TargetURI: long.TargetURI,
	}, jwks, VerifyOfferOptions{ExpectedTargetURI: long.TargetURI, maxLifetimeSeconds: 600}); err != nil {
		t.Fatalf("explicit ceiling must be honoured: %v", err)
	}

	// A signature without a nonce is refused: strip nonce, re-sign by hand.
	noNonce := long
	noNonce.SignatureInput = strings.Replace(
		signMLDSAOffer(t, key, body, signOfferOptions{targetURI: perOrderOfferTarget}).SignatureInput,
		";nonce=", ";nonce_x=", 1)
	_, err = VerifyOffer(body, OfferSignatureHeaders{
		SignatureInput: noNonce.SignatureInput, Signature: long.Signature, ContentDigest: long.ContentDigest,
		ContentType: long.ContentType, Method: long.Method, TargetURI: long.TargetURI,
	}, jwks, VerifyOfferOptions{ExpectedTargetURI: long.TargetURI})
	if ve, _ := err.(*VerifyError); ve == nil || ve.Code != "offer_signature_malformed" || !strings.Contains(ve.Message, "nonce") {
		t.Fatalf("expected offer_signature_malformed naming nonce, got %v", err)
	}
}

// The keyid must name an AKP key whose JOSE alg is ML-DSA-65: the RFC 9421
// spelling in the JWK, an OKP or EC key under the kid, and a classical
// signature are each refused before any signature is checked.
func TestVerifyOffer_OnlyMLDSA65KeysAndSignatures(t *testing.T) {
	key := makeMLKey(t, "k1")
	body, headers := signTestOffer(t, key, time.Time{}, 0)
	doc := decodeJSON(t, body)
	code := func(jwks *JWKSet, h OfferSignatureHeaders, b interface{}) string {
		_, err := VerifyOffer(b, h, jwks, VerifyOfferOptions{ExpectedTargetURI: headers.TargetURI})
		if ve, ok := err.(*VerifyError); ok {
			return ve.Code
		}
		if err != nil {
			return err.Error()
		}
		return ""
	}
	if c := code(&JWKSet{Keys: []JSONWebKey{key.publicJWK}}, headers, doc); c != "" {
		t.Fatalf("an ML-DSA-65 offer must verify, got %s", c)
	}
	rfcSpelling := JSONWebKey{}
	for k, v := range key.publicJWK {
		rfcSpelling[k] = v
	}
	rfcSpelling["alg"] = MLDSA65HTTPSigAlg
	if c := code(&JWKSet{Keys: []JSONWebKey{rfcSpelling}}, headers, doc); c != "offer_alg_mismatch" {
		t.Fatalf("a JWK that says %q: want offer_alg_mismatch, got %q", MLDSA65HTTPSigAlg, c)
	}
	ed := makeEdKey(t, "k1")
	if c := code(&JWKSet{Keys: []JSONWebKey{ed.publicJWK}}, headers, doc); c != "offer_alg_mismatch" {
		t.Fatalf("an OKP key under the kid: want offer_alg_mismatch, got %q", c)
	}
	// Other keys in the set (an encryption key, a key for another kid) are
	// passed over; only the key the keyid names is judged.
	enc := JSONWebKey{"kty": "OKP", "crv": "X25519", "x": "AAAA", "kid": "k1", "use": "enc"}
	if c := code(&JWKSet{Keys: []JSONWebKey{enc, ed.publicJWK, key.publicJWK}}, headers, doc); c != "" {
		t.Fatalf("an AKP key beside other members must verify, got %q", c)
	}
	if c := code(&JWKSet{Keys: []JSONWebKey{enc}}, headers, doc); c != "offer_keyid_unknown" {
		t.Fatalf("only an encryption key under the kid: want offer_keyid_unknown, got %q", c)
	}
	offerBody := defaultOfferBody()
	edOffer := signEd25519Offer(t, ed, offerBody, signOfferOptions{})
	p256 := makeP256Key(t, "k2")
	p256Offer := signP256Offer(t, p256, offerBody, signOfferOptions{})
	for name, b := range map[string]signedOfferBundle{"ed25519": edOffer, "ecdsa-p256-sha256": p256Offer} {
		jwks := &JWKSet{Keys: []JSONWebKey{ed.publicJWK, p256.publicJWK}}
		h := OfferSignatureHeaders{
			SignatureInput: b.SignatureInput, Signature: b.Signature, ContentDigest: b.ContentDigest,
			ContentType: b.ContentType, Method: b.Method, TargetURI: b.TargetURI,
		}
		if c := code(jwks, h, b.Body); c != "offer_alg_rejected" {
			t.Fatalf("an offer signed %s: want offer_alg_rejected, got %q", name, c)
		}
	}
}

func TestOrderOfferDigest_KAT_ExcludesValidUntil(t *testing.T) {
	raw, err := os.ReadFile("testdata/offer-vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var file struct {
		Vectors []struct {
			ID                       string                 `json:"id"`
			Body                     map[string]interface{} `json:"input_offer_body"`
			Later                    string                 `json:"input_later_valid_until"`
			ExpectedCanonicalNoValid string                 `json:"expected_canonical_json_without_valid_until"`
			ExpectedDigest           string                 `json:"expected_offer_digest"`
		} `json:"kat_vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, v := range file.Vectors {
		if v.ID != "kat_order_offer_digest_excludes_valid_until" {
			continue
		}
		found = true
		strip := func(m map[string]interface{}) map[string]interface{} {
			out := map[string]interface{}{}
			for k, val := range m {
				if k != "valid_until" {
					out[k] = val
				}
			}
			return out
		}
		canon, err := canonicalJSON(strip(v.Body))
		if err != nil {
			t.Fatal(err)
		}
		if string(canon) != v.ExpectedCanonicalNoValid {
			t.Fatalf("canonical bytes differ:\n got %s\nwant %s", canon, v.ExpectedCanonicalNoValid)
		}
		got, _ := CanonicalOfferDigest(strip(v.Body))
		if got != v.ExpectedDigest {
			t.Fatalf("digest %q want %q", got, v.ExpectedDigest)
		}
		later := map[string]interface{}{}
		for k, val := range v.Body {
			later[k] = val
		}
		later["valid_until"] = v.Later
		got2, _ := CanonicalOfferDigest(strip(later))
		if got2 != v.ExpectedDigest {
			t.Fatal("a later valid_until must not change the offer_digest")
		}
		// The signed Content-Digest covers the whole body, so it does change.
		whole1, _ := CanonicalOfferDigest(v.Body)
		whole2, _ := CanonicalOfferDigest(later)
		if whole1 == whole2 {
			t.Fatal("the whole-body digest must cover valid_until")
		}
	}
	if !found {
		t.Fatal("KAT kat_order_offer_digest_excludes_valid_until missing")
	}
}
