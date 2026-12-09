package oid4ac

// ML-DSA-65 keys and compact JWS for OID4AC (RFC 9964, FIPS 204).
//
// OID4AC signs with one algorithm at every end: ML-DSA-65. The wire
// contract:
//   - A JWS header names alg "ML-DSA-65"; a verifier accepts exactly this
//     value, and checks it before any key is resolved.
//   - A public JWK is {"kty":"AKP","alg":"ML-DSA-65","pub":<b64url of 1952
//     bytes>} plus kid (and use in a JWKS). A private JWK adds "priv": the
//     b64url 32-byte seed. The seed IS the private key.
//   - The signature is pure ML-DSA-65 with an EMPTY context over
//     ASCII(b64url(header) "." b64url(payload)): 3309 bytes. Signing is
//     hedged, so two signatures of one message differ.
//   - The RFC 7638 thumbprint covers {"alg","kty","pub"} in that order.
//   - An RFC 9421 signature names alg="ml-dsa-65".
//
// kty OKP (Ed25519) and EC (P-256) keys are refused wherever a key enters.
// Test vector: testdata/rfc9964-mldsa65.json (RFC 9964 Appendix A).

import (
	"bytes"
	"crypto/mldsa"
	"encoding/json"
	"fmt"
	"strings"
)

const (
	// MLDSA65 is the JOSE algorithm name (RFC 9964).
	MLDSA65 = "ML-DSA-65"
	// AKP is the JWK key type of an ML-DSA key (RFC 9964).
	AKP = "AKP"
	// MLDSA65HTTPSigAlg is the RFC 9421 algorithm name an offer or catalog
	// signature carries.
	MLDSA65HTTPSigAlg = "ml-dsa-65"
	// MLDSA65SeedSize is the size of a private key: its seed.
	MLDSA65SeedSize = mldsa.PrivateKeySize
	// MLDSA65PublicKeySize is the size of an ML-DSA-65 public key.
	MLDSA65PublicKeySize = 1952
	// MLDSA65SignatureSize is the size of an ML-DSA-65 signature.
	MLDSA65SignatureSize = 3309
)

// MLDSAKeyError reports a key that is not an ML-DSA-65 key the SDK can use:
// an OKP or EC JWK, another alg, a member of the wrong size, a public JWK
// that carries its seed.
type MLDSAKeyError struct {
	// Message says what is wrong with the key.
	Message string
}

// Error returns the message, which says what is wrong with the key.
func (e *MLDSAKeyError) Error() string { return e.Message }

func keyErr(format string, args ...interface{}) error {
	return &MLDSAKeyError{Message: fmt.Sprintf(format, args...)}
}

// GenerateMLDSA65Key makes a new ML-DSA-65 signing key. Keep its seed
// (PrivateKey.Bytes, or the "priv" member of MLDSA65PrivateJWK) secret.
func GenerateMLDSA65Key() (*mldsa.PrivateKey, error) {
	return mldsa.GenerateKey(mldsa.MLDSA65())
}

// MLDSA65KeyFromSeed rebuilds an ML-DSA-65 signing key from its 32-byte seed.
func MLDSA65KeyFromSeed(seed []byte) (*mldsa.PrivateKey, error) {
	if len(seed) != MLDSA65SeedSize {
		return nil, keyErr("an ML-DSA-65 seed is %d bytes; got %d", MLDSA65SeedSize, len(seed))
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
}

func isMLDSA65(priv *mldsa.PrivateKey) bool {
	return priv != nil && len(priv.PublicKey().Bytes()) == MLDSA65PublicKeySize
}

func thumbprintOfPub(pub []byte) string {
	return sha256B64Url([]byte(fmt.Sprintf(`{"alg":%q,"kty":%q,"pub":%q}`, MLDSA65, AKP, b64URLEncode(pub))))
}

// MLDSA65PublicJWK is the public JWK of key: kty AKP, alg ML-DSA-65, pub,
// kid (the RFC 7638 thumbprint when kid is empty) and use when given.
func MLDSA65PublicJWK(key *mldsa.PublicKey, kid, use string) JSONWebKey {
	pub := key.Bytes()
	if kid == "" {
		kid = thumbprintOfPub(pub)
	}
	jwk := JSONWebKey{"kty": AKP, "alg": MLDSA65, "pub": b64URLEncode(pub), "kid": kid}
	if use != "" {
		jwk["use"] = use
	}
	return jwk
}

// MLDSA65PrivateJWK is the private JWK of key: its public JWK plus "priv",
// the seed. It is a secret.
func MLDSA65PrivateJWK(key *mldsa.PrivateKey, kid string) JSONWebKey {
	jwk := MLDSA65PublicJWK(key.PublicKey(), kid, "")
	jwk["priv"] = b64URLEncode(key.Bytes())
	return jwk
}

func refuseNonAKP(jwk JSONWebKey) error {
	if jwk == nil {
		return keyErr("no JWK")
	}
	if jwk["kty"] != AKP {
		return keyErr("JWK kty %v is refused; OID4AC keys are kty=AKP alg=ML-DSA-65", jsonish(jwk["kty"]))
	}
	if jwk["alg"] != MLDSA65 {
		return keyErr("AKP JWK alg %v is refused; only %s", jsonish(jwk["alg"]), MLDSA65)
	}
	return nil
}

func decodeMember(jwk JSONWebKey, name string, size int) ([]byte, error) {
	s, ok := jwk[name].(string)
	if !ok {
		return nil, keyErr("AKP JWK member %s must be a string", name)
	}
	raw, err := strictB64URLDecode(s)
	if err != nil {
		return nil, keyErr("AKP JWK member %s is not unpadded base64url", name)
	}
	if len(raw) != size {
		return nil, keyErr("AKP JWK member %s must decode to %d bytes; got %d", name, size, len(raw))
	}
	return raw, nil
}

// MLDSA65PublicKeyFromJWK reads the ML-DSA-65 public key of an AKP JWK. An
// OKP or EC JWK, another alg, a pub of the wrong size and a JWK that carries
// priv are refused.
func MLDSA65PublicKeyFromJWK(jwk JSONWebKey) (*mldsa.PublicKey, error) {
	if err := refuseNonAKP(jwk); err != nil {
		return nil, err
	}
	if _, ok := jwk["priv"]; ok {
		return nil, keyErr("AKP JWK carries priv; a public JWK must not hold the seed")
	}
	raw, err := decodeMember(jwk, "pub", MLDSA65PublicKeySize)
	if err != nil {
		return nil, err
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
	if err != nil {
		return nil, keyErr("AKP JWK pub is not an ML-DSA-65 public key: %v", err)
	}
	return pub, nil
}

// MLDSA65KeyFromPrivateJWK reads a private AKP JWK: the signing key and its
// kid (the thumbprint when the JWK names none). A pub that is not the seed's
// own is refused.
func MLDSA65KeyFromPrivateJWK(jwk JSONWebKey) (*mldsa.PrivateKey, string, error) {
	if err := refuseNonAKP(jwk); err != nil {
		return nil, "", err
	}
	seed, err := decodeMember(jwk, "priv", MLDSA65SeedSize)
	if err != nil {
		return nil, "", err
	}
	key, err := MLDSA65KeyFromSeed(seed)
	if err != nil {
		return nil, "", err
	}
	if b64URLEncode(key.PublicKey().Bytes()) != jwk["pub"] {
		return nil, "", keyErr("AKP JWK pub does not match the public key of its priv seed")
	}
	kid, _ := jwk["kid"].(string)
	if kid == "" {
		kid = thumbprintOfPub(key.PublicKey().Bytes())
	}
	return key, kid, nil
}

// MLDSA65Thumbprint is the RFC 7638 thumbprint of an AKP ML-DSA-65 JWK.
func MLDSA65Thumbprint(jwk JSONWebKey) (string, error) {
	if err := refuseNonAKP(jwk); err != nil {
		return "", err
	}
	raw, err := decodeMember(jwk, "pub", MLDSA65PublicKeySize)
	if err != nil {
		return "", err
	}
	return thumbprintOfPub(raw), nil
}

// signMLDSA65 signs message with pure ML-DSA-65 and the empty context.
func signMLDSA65(key *mldsa.PrivateKey, message []byte) ([]byte, error) {
	if !isMLDSA65(key) {
		return nil, keyErr("the signing key is not an ML-DSA-65 key")
	}
	return key.Sign(nil, message, &mldsa.Options{})
}

// verifyMLDSA65 is true only for a valid ML-DSA-65 signature; a signature or
// key of the wrong size is false, never an error.
func verifyMLDSA65(pub *mldsa.PublicKey, message, signature []byte) bool {
	if pub == nil || len(pub.Bytes()) != MLDSA65PublicKeySize || len(signature) != MLDSA65SignatureSize {
		return false
	}
	return mldsa.Verify(pub, message, signature, &mldsa.Options{}) == nil
}

// SignCompactJWS makes a compact JWS signed with key. header is the JOSE
// header as JSON: it must name "alg":"ML-DSA-65" or no alg at all, in which
// case alg is written first. A header's own member order is kept, so a header
// with a pinned byte form (a mandate's, a KB-JWT's, a DPoP proof's) signs as
// written.
func SignCompactJWS(header []byte, payload []byte, key *mldsa.PrivateKey) (string, error) {
	var h map[string]interface{}
	if err := json.Unmarshal(header, &h); err != nil || h == nil {
		return "", fmt.Errorf("the JOSE header is not a JSON object")
	}
	if alg, ok := h["alg"]; ok {
		if alg != MLDSA65 {
			return "", fmt.Errorf("OID4AC signs with %s only; the header asks for %v", MLDSA65, jsonish(alg))
		}
	} else {
		trimmed := bytes.TrimSpace(header)
		rest := bytes.TrimSpace(trimmed[1:])
		if len(rest) > 0 && rest[0] == '}' {
			header = []byte(`{"alg":"` + MLDSA65 + `"}`)
		} else {
			header = append([]byte(`{"alg":"`+MLDSA65+`",`), rest...)
		}
	}
	signingInput := b64URLEncode(header) + "." + b64URLEncode(payload)
	sig, err := signMLDSA65(key, []byte(signingInput))
	if err != nil {
		return "", err
	}
	return signingInput + "." + b64URLEncode(sig), nil
}

// VerifiedJWS is a compact JWS that verified: its JOSE header and payload.
type VerifiedJWS struct {
	Header  map[string]interface{}
	Payload []byte
}

// JWS verification failure codes (VerifyError.Code).
const (
	JWSMalformed           = "malformed"
	JWSAlgorithmDisallowed = "algorithm_disallowed"
	JWSSignatureInvalid    = "signature_invalid"
	JWSKidUnresolved       = "kid_unresolved"
)

// VerifyCompactJWS verifies a compact JWS signed with ML-DSA-65. The alg
// gate runs first: anything but "ML-DSA-65" (none, HS*, EdDSA, ES256, RS256)
// fails with JWSAlgorithmDisallowed and resolveKey is never called. A header
// naming crit is refused as malformed: OID4AC defines no critical extension.
func VerifyCompactJWS(jws string, resolveKey func(header map[string]interface{}) (*mldsa.PublicKey, error)) (*VerifiedJWS, error) {
	parts := strings.Split(jws, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return nil, newError(JWSMalformed, "a compact JWS has three segments")
	}
	rawHeader, errH := strictB64URLDecode(parts[0])
	payload, errP := strictB64URLDecode(parts[1])
	signature, errS := strictB64URLDecode(parts[2])
	if errH != nil || errP != nil || errS != nil {
		return nil, newError(JWSMalformed, "a JWS segment is not unpadded base64url")
	}
	var header map[string]interface{}
	if err := json.Unmarshal(rawHeader, &header); err != nil || header == nil {
		return nil, newError(JWSMalformed, "the JOSE header is not a JSON object")
	}
	if header["alg"] != MLDSA65 {
		return nil, newError(JWSAlgorithmDisallowed,
			fmt.Sprintf("alg %v is refused; OID4AC accepts %s only", jsonish(header["alg"]), MLDSA65))
	}
	if _, ok := header["crit"]; ok {
		return nil, newError(JWSMalformed, "the JOSE header names crit; OID4AC defines no critical extension")
	}
	pub, err := resolveKey(header)
	if err != nil {
		return nil, newError(JWSKidUnresolved, fmt.Sprintf("key resolution failed: %v", err))
	}
	if !verifyMLDSA65(pub, []byte(parts[0]+"."+parts[1]), signature) {
		return nil, newError(JWSSignatureInvalid, MLDSA65+" signature verification failed")
	}
	return &VerifiedJWS{Header: header, Payload: payload}, nil
}

// strictB64URLDecode decodes unpadded base64url and nothing else.
func strictB64URLDecode(s string) ([]byte, error) {
	if strings.ContainsAny(s, "=+/ \t\r\n") {
		return nil, fmt.Errorf("not unpadded base64url")
	}
	return b64URLDecode(s)
}

// jsonish renders a JSON value the way an error message quotes it.
func jsonish(v interface{}) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	return string(b)
}
