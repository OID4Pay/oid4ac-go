package oid4ac

import (
	"bytes"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The RFC 9964 Appendix A vector: pub and kid from the seed of 32 zero
// bytes, and the vector's JWS verifies.
func TestMLDSA65_RFC9964Vector(t *testing.T) {
	raw, err := os.ReadFile("testdata/rfc9964-mldsa65.json")
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v struct {
		SeedHex   string     `json:"seed_hex"`
		JWK       JSONWebKey `json:"jwk"`
		JWS       string     `json:"jws"`
		RawTBSHex string     `json:"raw_to_be_signed_hex"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	seed, _ := hex.DecodeString(v.SeedHex)
	key, err := MLDSA65KeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	jwk := MLDSA65PublicJWK(key.PublicKey(), "", "")
	if jwk["pub"] != v.JWK["pub"] || jwk["kid"] != v.JWK["kid"] {
		t.Fatalf("seed gives pub/kid %v/%v, the vector says %v/%v", jwk["pub"] == v.JWK["pub"], jwk["kid"], true, v.JWK["kid"])
	}
	if tp, err := MLDSA65Thumbprint(v.JWK); err != nil || tp != v.JWK["kid"] {
		t.Fatalf("thumbprint %q %v", tp, err)
	}
	pub, err := MLDSA65PublicKeyFromJWK(v.JWK)
	if err != nil {
		t.Fatal(err)
	}
	tbs, _ := hex.DecodeString(v.RawTBSHex)
	parts := strings.Split(v.JWS, ".")
	if !bytes.Equal(tbs, []byte(parts[0]+"."+parts[1])) {
		t.Fatal("the vector's signing input is not its JWS's first two segments")
	}
	if _, err := VerifyCompactJWS(v.JWS, func(map[string]interface{}) (*mldsa.PublicKey, error) { return pub, nil }); err != nil {
		t.Fatalf("the RFC 9964 JWS does not verify: %v", err)
	}
	// Our own signature with the vector's key verifies, and a private JWK
	// round-trips to the same key.
	jws, err := SignCompactJWS([]byte(`{"kid":"x"}`), []byte(`{"a":1}`), key)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(jws, b64URLEncode([]byte(`{"alg":"ML-DSA-65","kid":"x"}`))+".") {
		t.Fatal("a header without alg must get alg written first")
	}
	back, kid, err := MLDSA65KeyFromPrivateJWK(MLDSA65PrivateJWK(key, ""))
	if err != nil || kid != v.JWK["kid"] || !back.PublicKey().Equal(key.PublicKey()) {
		t.Fatalf("private JWK round trip: %v %q", err, kid)
	}
	if _, err := VerifyCompactJWS(jws, func(map[string]interface{}) (*mldsa.PublicKey, error) { return pub, nil }); err != nil {
		t.Fatal(err)
	}
}

// Every way a key or a JWS can be other than ML-DSA-65 is refused, and the
// alg gate runs before the key resolver is called.
func TestMLDSA65_Refusals(t *testing.T) {
	key, _ := GenerateMLDSA65Key()
	jwk := MLDSA65PublicJWK(key.PublicKey(), "k", "sig")
	with := func(k, v string) JSONWebKey {
		out := JSONWebKey{}
		for a, b := range jwk {
			out[a] = b
		}
		out[k] = v
		return out
	}
	for name, bad := range map[string]JSONWebKey{
		"OKP":          {"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
		"EC":           {"kty": "EC", "crv": "P-256", "x": "a", "y": "b"},
		"ML-DSA-44":    with("alg", "ML-DSA-44"),
		"short pub":    with("pub", b64URLEncode(make([]byte, 100))),
		"padded pub":   with("pub", jwk["pub"].(string)+"="),
		"with priv":    with("priv", b64URLEncode(key.Bytes())),
		"RFC 9421 alg": with("alg", MLDSA65HTTPSigAlg),
	} {
		if _, err := MLDSA65PublicKeyFromJWK(bad); err == nil {
			t.Errorf("%s: a public key was read", name)
		}
	}
	other, _ := GenerateMLDSA65Key()
	mismatched := MLDSA65PrivateJWK(key, "")
	mismatched["pub"] = MLDSA65PublicJWK(other.PublicKey(), "", "")["pub"]
	if _, _, err := MLDSA65KeyFromPrivateJWK(mismatched); err == nil {
		t.Error("a private JWK whose pub is another key's was read")
	}
	if _, err := SignCompactJWS([]byte(`{"alg":"EdDSA"}`), []byte(`{}`), key); err == nil {
		t.Error("a header asking for EdDSA was signed")
	}
	good, _ := SignCompactJWS([]byte(`{}`), []byte(`{"a":1}`), key)
	parts := strings.Split(good, ".")
	pub := key.PublicKey()
	called := false
	resolve := func(map[string]interface{}) (*mldsa.PublicKey, error) { called = true; return pub, nil }
	for name, tc := range map[string]struct{ jws, code string }{
		"EdDSA header": {b64URLEncode([]byte(`{"alg":"EdDSA"}`)) + "." + parts[1] + "." + parts[2], JWSAlgorithmDisallowed},
		"none":         {b64URLEncode([]byte(`{"alg":"none"}`)) + "." + parts[1] + ".", JWSAlgorithmDisallowed},
		"crit":         {b64URLEncode([]byte(`{"alg":"ML-DSA-65","crit":["x"]}`)) + "." + parts[1] + "." + parts[2], JWSMalformed},
		"two segments": {parts[0] + "." + parts[1], JWSMalformed},
		"padded":       {parts[0] + "." + parts[1] + "." + parts[2] + "=", JWSMalformed},
		"payload swap": {parts[0] + "." + b64URLEncode([]byte(`{"a":2}`)) + "." + parts[2], JWSSignatureInvalid},
	} {
		called = false
		_, err := VerifyCompactJWS(tc.jws, resolve)
		ve, ok := err.(*VerifyError)
		if !ok || ve.Code != tc.code {
			t.Errorf("%s: want %s, got %v", name, tc.code, err)
		}
		if tc.code != JWSSignatureInvalid && called {
			t.Errorf("%s: the key resolver ran before the refusal", name)
		}
	}
}
