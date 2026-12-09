package oid4ac

import (
	"crypto/sha256"
	"encoding/base64"
)

// JSONWebKey is a permissive JWK representation matching the wire
// shape every JWKS-aware SDK consumes. Only the fields the verifier
// reads are typed; everything else is preserved through the Extra
// map so a JWKS round-trip stays lossless.
type JSONWebKey map[string]interface{}

// JWKSet is the JSON-encoded `{"keys": [...]}` document the AS
// publishes at `/oauth/jwks.json`.
type JWKSet struct {
	Keys []JSONWebKey `json:"keys"`
}

// b64URLEncode encodes data as unpadded base64url (RFC 7515 section 2).
func b64URLEncode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

// b64URLDecode decodes unpadded base64url; tolerates padded form too.
func b64URLDecode(segment string) ([]byte, error) {
	// strip any trailing padding the caller produced
	stripped := segment
	for len(stripped) > 0 && stripped[len(stripped)-1] == '=' {
		stripped = stripped[:len(stripped)-1]
	}
	return base64.RawURLEncoding.DecodeString(stripped)
}

// sha256B64Url returns base64url(SHA-256(data)) (no padding).
func sha256B64Url(data []byte) string {
	digest := sha256.Sum256(data)
	return b64URLEncode(digest[:])
}
