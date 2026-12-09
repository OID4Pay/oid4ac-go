package oid4ac

import (
	"crypto/mldsa"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"
)

// constantTimeStringEq is a crypto/subtle.ConstantTimeCompare wrapper for
// the post-signature attacker-controlled claim equality checks. Returns
// false on type mismatch so callers can pass unknown claim shapes
// without a guard.
func constantTimeStringEq(a interface{}, b string) bool {
	s, ok := a.(string)
	if !ok {
		return false
	}
	if len(s) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(s), []byte(b)) == 1
}

const (
	// MandateTyp is the SD-JWT VC issuer-JWT header `typ` value used before
	// the media type moved to MandateTypDC.
	MandateTyp = "vc+sd-jwt"
	// MandateTypDC is the renamed SD-JWT VC media type. The verifier
	// accepts both MandateTypDC and MandateTyp.
	MandateTypDC = "dc+sd-jwt"
	// KBJWTTyp is the Key-Binding JWT header `typ` value.
	KBJWTTyp = "kb+jwt"
	// MandateAlg is the only signature algorithm the SDK accepts on a
	// mandate issued by the OID4Pay AS and on its KB-JWT: ML-DSA-65.
	MandateAlg = MLDSA65
	// ArrayDisclosureDigestKey is the placeholder key SD-JWT uses
	// for array-element disclosures (draft section 4.2.4).
	ArrayDisclosureDigestKey = "..."
	// DefaultIATToleranceSeconds is the acceptable skew window for
	// the mandate and KB-JWT iat claims.
	DefaultIATToleranceSeconds = 60
)

// isAcceptedMandateTyp reports whether typ is one of the issuer JWT
// media types accepted during the vc+sd-jwt to dc+sd-jwt transition.
func isAcceptedMandateTyp(typ interface{}) bool {
	s, ok := typ.(string)
	return ok && (s == MandateTypDC || s == MandateTyp)
}

// parsedPresentation is the result of splitting a compact SD-JWT VC
// presentation: “<issuer-jws>~<d1>~...~<kb-jwt>“.
type parsedPresentation struct {
	IssuerJWS   string
	Disclosures []string
	KBJWT       string
}

func parsePresentation(compact string) (*parsedPresentation, error) {
	if compact == "" || !strings.Contains(compact, "~") {
		return nil, newError(
			"invalid_mandate_format",
			"not a '~'-separated SD-JWT VC compact form",
		)
	}
	parts := strings.Split(compact, "~")
	if len(parts) < 2 {
		return nil, newError(
			"invalid_mandate_format",
			"SD-JWT VC must contain at least one tilde",
		)
	}
	if parts[len(parts)-1] == "" {
		return nil, newError(
			"invalid_mandate_format",
			"presentation is missing the KB-JWT",
		)
	}
	if strings.Count(parts[0], ".") != 2 {
		return nil, newError(
			"invalid_mandate_format",
			"first SD-JWT VC segment must be a 3-part compact JWS",
		)
	}
	kb := parts[len(parts)-1]
	if strings.Count(kb, ".") != 2 {
		return nil, newError(
			"invalid_mandate_format",
			"KB-JWT segment must be a 3-part compact JWS",
		)
	}
	disclosures := make([]string, 0, len(parts)-2)
	for _, d := range parts[1 : len(parts)-1] {
		if d != "" {
			disclosures = append(disclosures, d)
		}
	}
	return &parsedPresentation{
		IssuerJWS:   parts[0],
		Disclosures: disclosures,
		KBJWT:       kb,
	}, nil
}

func splitCompactWithoutKB(compact string) (string, error) {
	idx := strings.LastIndex(compact, "~")
	if idx == -1 {
		return "", newError(
			"invalid_mandate_format",
			"compact form has no tilde; not an SD-JWT VC",
		)
	}
	return compact[:idx+1], nil
}

// decodeJWTHeader returns the header dict from a 3-part compact JWS.
func decodeJWTHeader(jwtCompact string) (map[string]interface{}, error) {
	parts := strings.Split(jwtCompact, ".")
	if len(parts) != 3 {
		return nil, newError(
			"invalid_mandate_format",
			"JWT must be a 3-part compact JWS",
		)
	}
	raw, err := b64URLDecode(parts[0])
	if err != nil {
		return nil, newError(
			"invalid_mandate_format",
			fmt.Sprintf("JWT header decode failed: %v", err),
		)
	}
	var header map[string]interface{}
	if err := json.Unmarshal(raw, &header); err != nil {
		return nil, newError(
			"invalid_mandate_format",
			fmt.Sprintf("JWT header decode failed: %v", err),
		)
	}
	if header == nil {
		// JSON null decodes into a nil map without an error.
		return nil, newError("invalid_mandate_format", "JWT header is not a JSON object")
	}
	return header, nil
}

// decodeJWTPayload returns the payload dict from a 3-part compact JWS
// WITHOUT verifying the signature.
func decodeJWTPayload(jwtCompact string) (map[string]interface{}, error) {
	parts := strings.Split(jwtCompact, ".")
	if len(parts) != 3 {
		return nil, newError(
			"invalid_mandate_format",
			"JWT must be a 3-part compact JWS",
		)
	}
	raw, err := b64URLDecode(parts[1])
	if err != nil {
		return nil, newError(
			"invalid_mandate_format",
			fmt.Sprintf("JWT payload decode failed: %v", err),
		)
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, newError(
			"invalid_mandate_format",
			fmt.Sprintf("JWT payload decode failed: %v", err),
		)
	}
	if payload == nil {
		// JSON null decodes into a nil map without an error.
		return nil, newError("invalid_mandate_format", "JWT payload is not a JSON object")
	}
	return payload, nil
}

// decodeKBJWTPayload returns the claim set of a KB-JWT whose signature has
// verified. A payload that is not a JSON object (null, an array, a scalar,
// or not JSON at all) is kb_jwt_payload_invalid.
func decodeKBJWTPayload(kbCompact string) (map[string]interface{}, error) {
	parts := strings.Split(kbCompact, ".")
	if len(parts) != 3 {
		return nil, newError("invalid_mandate_format", "JWT must be a 3-part compact JWS")
	}
	raw, err := b64URLDecode(parts[1])
	if err != nil {
		return nil, newError(
			"kb_jwt_payload_invalid",
			fmt.Sprintf("KB-JWT payload is not valid base64url: %v", err),
		)
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, newError(
			"kb_jwt_payload_invalid",
			fmt.Sprintf("KB-JWT payload is not a JSON object: %v", err),
		)
	}
	if payload == nil {
		return nil, newError("kb_jwt_payload_invalid", "KB-JWT payload is not a JSON object")
	}
	return payload, nil
}

// -------------------------------------------------------------------------
// Disclosure unfolding: decode each disclosure and fold its claims
// back into the issuer-signed payload.
// -------------------------------------------------------------------------

func decodeDisclosure(disclosureB64 string) ([]interface{}, error) {
	raw, err := b64URLDecode(disclosureB64)
	if err != nil {
		return nil, newError(
			"invalid_mandate_format",
			fmt.Sprintf("disclosure decode failed: %v", err),
		)
	}
	var decoded []interface{}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, newError(
			"invalid_mandate_format",
			fmt.Sprintf("disclosure decode failed: %v", err),
		)
	}
	if len(decoded) != 2 && len(decoded) != 3 {
		return nil, newError(
			"invalid_mandate_format",
			"disclosure must be a 2- or 3-element JSON array",
		)
	}
	return decoded, nil
}

// containsDisclosureStructure reports whether the value holds a
// selective-disclosure structure: an object with an `_sd` key, or an
// array element object with a `...` key. Only top-level disclosures
// are supported, so such a structure inside a claim value (nested or
// recursive disclosure) is refused rather than left in place as an
// unresolved claim. Iterative, so a deeply nested value cannot exhaust
// the stack.
func containsDisclosureStructure(root interface{}) bool {
	pending := []interface{}{root}
	for len(pending) > 0 {
		last := len(pending) - 1
		value := pending[last]
		pending = pending[:last]
		switch v := value.(type) {
		case []interface{}:
			for _, element := range v {
				if obj, ok := element.(map[string]interface{}); ok {
					if _, has := obj[ArrayDisclosureDigestKey]; has {
						return true
					}
				}
				pending = append(pending, element)
			}
		case map[string]interface{}:
			if _, has := v["_sd"]; has {
				return true
			}
			for _, member := range v {
				pending = append(pending, member)
			}
		}
	}
	return false
}

func nestedDisclosureError(where string) *VerifyError {
	return newError(
		"invalid_mandate_format",
		where+` carries a nested selective disclosure (an _sd key or a "..." array element below the top level); only top-level disclosures are supported`,
	)
}

// unfoldDisclosures re-folds the disclosed claims into a flat map.
// Object-property disclosures must match the top-level `_sd` digests;
// array-element disclosures must match `{"...": digest}` placeholders
// in top-level arrays, and undisclosed placeholders become nil.
//
// Refused with invalid_mandate_format: an unmatched or repeated
// disclosure, a disclosure named `_sd` or `...` or like a claim already
// at the top level (including `_sd_alg`), a digest embedded more than
// once in the issuer payload, a malformed `_sd` or array element
// digest, and nested or recursive selective disclosure.
func unfoldDisclosures(
	issuerClaims map[string]interface{},
	disclosures []string,
) (map[string]interface{}, error) {
	// Every digest embedded in the issuer payload may appear only once.
	embedded := make(map[string]struct{})
	registerDigest := func(digest string) error {
		if _, dup := embedded[digest]; dup {
			return newError(
				"invalid_mandate_format",
				fmt.Sprintf("digest %q appears more than once in the issuer payload", digest),
			)
		}
		embedded[digest] = struct{}{}
		return nil
	}

	sdDigests := make(map[string]struct{})
	if sdRaw, present := issuerClaims["_sd"]; present {
		list, ok := sdRaw.([]interface{})
		if !ok {
			return nil, newError(
				"invalid_mandate_format",
				"issuer _sd must be an array of digest strings",
			)
		}
		for _, item := range list {
			digest, isString := item.(string)
			if !isString {
				return nil, newError(
					"invalid_mandate_format",
					"issuer _sd must be an array of digest strings",
				)
			}
			if err := registerDigest(digest); err != nil {
				return nil, err
			}
			sdDigests[digest] = struct{}{}
		}
	}

	arrayIndex := make(map[string]map[string]int)
	for claimName, value := range issuerClaims {
		if claimName == "_sd" || claimName == "_sd_alg" {
			continue
		}
		arr, isArray := value.([]interface{})
		if !isArray || strings.HasPrefix(claimName, "_") || claimName == "cnf" {
			if containsDisclosureStructure(value) {
				return nil, nestedDisclosureError(fmt.Sprintf("claim %q", claimName))
			}
			continue
		}
		slots := make(map[string]int)
		for idx, element := range arr {
			obj, isObject := element.(map[string]interface{})
			if isObject {
				if raw, has := obj[ArrayDisclosureDigestKey]; has {
					digest, isString := raw.(string)
					if !isString || len(obj) != 1 {
						return nil, newError(
							"invalid_mandate_format",
							fmt.Sprintf(
								`claim %q has a malformed array element digest; expected {"...": "<digest>"}`,
								claimName,
							),
						)
					}
					if err := registerDigest(digest); err != nil {
						return nil, err
					}
					slots[digest] = idx
					continue
				}
			}
			if containsDisclosureStructure(element) {
				return nil, nestedDisclosureError(fmt.Sprintf("claim %q", claimName))
			}
		}
		if len(slots) > 0 {
			arrayIndex[claimName] = slots
		}
	}

	disclosed := make(map[string]interface{}, len(issuerClaims))
	for k, v := range issuerClaims {
		if k == "_sd" || k == "_sd_alg" {
			continue
		}
		disclosed[k] = v
	}
	for name := range arrayIndex {
		arr := disclosed[name].([]interface{})
		cloned := make([]interface{}, len(arr))
		copy(cloned, arr)
		disclosed[name] = cloned
	}

	consumed := make(map[string]struct{})
	for _, disclosure := range disclosures {
		decoded, err := decodeDisclosure(disclosure)
		if err != nil {
			return nil, err
		}
		digest := sha256B64Url([]byte(disclosure))
		if _, dup := consumed[digest]; dup {
			return nil, newError(
				"invalid_mandate_format",
				fmt.Sprintf("duplicate disclosure digest %q", digest),
			)
		}
		consumed[digest] = struct{}{}

		switch len(decoded) {
		case 3:
			if _, ok := sdDigests[digest]; !ok {
				return nil, newError(
					"invalid_mandate_format",
					fmt.Sprintf("disclosure digest %q not present in issuer _sd", digest),
				)
			}
			key, ok := decoded[1].(string)
			if !ok {
				return nil, newError(
					"invalid_mandate_format",
					"disclosure key must be a string",
				)
			}
			if key == "_sd" || key == ArrayDisclosureDigestKey {
				return nil, newError(
					"invalid_mandate_format",
					fmt.Sprintf("disclosure claim name %q is reserved", key),
				)
			}
			_, inDisclosed := disclosed[key]
			_, inIssuer := issuerClaims[key]
			if inDisclosed || inIssuer {
				return nil, newError(
					"invalid_mandate_format",
					fmt.Sprintf("disclosure collides with existing claim %s", key),
				)
			}
			if containsDisclosureStructure(decoded[2]) {
				return nil, nestedDisclosureError(fmt.Sprintf("disclosure for %q", key))
			}
			disclosed[key] = decoded[2]
		case 2:
			placed := false
			for name, slots := range arrayIndex {
				idx, ok := slots[digest]
				if !ok {
					continue
				}
				// The value takes the place of an array element, so it
				// is checked as one: a placeholder-shaped value is
				// nested too.
				if containsDisclosureStructure([]interface{}{decoded[1]}) {
					return nil, nestedDisclosureError(
						fmt.Sprintf("array element disclosure for %q", name),
					)
				}
				disclosed[name].([]interface{})[idx] = decoded[1]
				placed = true
				break
			}
			if !placed {
				return nil, newError(
					"invalid_mandate_format",
					fmt.Sprintf(
						"array-element disclosure digest %q not found in any issuer payload array",
						digest,
					),
				)
			}
		}
	}

	for name := range arrayIndex {
		arr := disclosed[name].([]interface{})
		cleaned := make([]interface{}, len(arr))
		for i, element := range arr {
			if obj, isObj := element.(map[string]interface{}); isObj {
				if _, hasPlaceholder := obj[ArrayDisclosureDigestKey]; hasPlaceholder {
					cleaned[i] = nil
					continue
				}
			}
			cleaned[i] = element
		}
		disclosed[name] = cleaned
	}
	return disclosed, nil
}

// -------------------------------------------------------------------------
// KB-JWT verification: check the holder's key-binding JWT against the
// expected audience, nonce, and presentation digest.
// -------------------------------------------------------------------------

type kbJWTContext struct {
	ExpectedAud   string
	ExpectedNonce string
	ExpectNonce   bool
	// HolderJKT is the RFC 7638 thumbprint of the holder key the
	// credential binds.
	HolderJKT string
	// HolderJWK is the holder public key from the credential's cnf.jwk,
	// when it carries one. It verifies a KB-JWT whose header has no jwk.
	HolderJWK           map[string]interface{}
	SDHashInput         string
	IATToleranceSeconds int
}

// resolveKBJWTKey selects the KB-JWT key of an OID4Pay mandate. A header
// jwk is accepted only when it is an AKP ML-DSA-65 public key whose
// thumbprint equals the credential's holder thumbprint; without one, the
// issuer-signed cnf.jwk is the key.
func resolveKBJWTKey(header map[string]interface{}, ctx kbJWTContext) (*mldsa.PublicKey, error) {
	raw, present := header["jwk"]
	if !present || raw == nil {
		if ctx.HolderJWK == nil {
			return nil, newError("kb_jwt_jwk_missing", "KB-JWT header missing jwk")
		}
		// The holder binding already refused a cnf.jwk that is not AKP
		// ML-DSA-65; the import still checks the key bytes.
		return importHolderKey(ctx.HolderJWK)
	}
	jwk, ok := raw.(map[string]interface{})
	if !ok {
		return nil, newError("kb_jwt_jwk_missing", "KB-JWT header missing jwk")
	}
	for _, private := range []string{"priv", "d", "k"} {
		if _, has := jwk[private]; has {
			return nil, newError(
				"kb_jwt_jwk_has_private_material",
				"KB-JWT embedded JWK must carry public parameters only",
			)
		}
	}
	if jwk["kty"] != AKP || jwk["alg"] != MLDSA65 {
		return nil, newError(
			"kb_jwt_jwk_kty_rejected",
			fmt.Sprintf(
				"KB-JWT header jwk must be an %s %s key, got kty=%s alg=%s",
				AKP, MLDSA65, jsonish(jwk["kty"]), jsonish(jwk["alg"]),
			),
		)
	}
	embeddedJKT, err := MLDSA65Thumbprint(jwk)
	if err != nil {
		return nil, newError(
			"kb_jwt_thumbprint_failed",
			fmt.Sprintf("could not compute JWK thumbprint: %v", err),
		)
	}
	if !constantTimeStringEq(embeddedJKT, ctx.HolderJKT) {
		return nil, newError(
			"kb_jwt_jkt_mismatch",
			"embedded JWK thumbprint does not match the SD-JWT VC holder binding",
		)
	}
	return importHolderKey(jwk)
}

func importHolderKey(jwk map[string]interface{}) (*mldsa.PublicKey, error) {
	key, err := MLDSA65PublicKeyFromJWK(jwk)
	if err != nil {
		return nil, newError(
			"kb_jwt_jwk_import_failed",
			fmt.Sprintf("KB-JWT JWK import failed: %v", err),
		)
	}
	return key, nil
}

// verifyKBJWT verifies the KB-JWT of an OID4Pay mandate: ML-DSA-65 only.
// The alg gate runs before the holder key is looked at, so a KB-JWT signed
// with EdDSA, ES256, an HMAC or none is refused with kb_jwt_alg_rejected
// whatever key it carries.
func verifyKBJWT(kbCompact string, ctx kbJWTContext) error {
	header, err := decodeJWTHeader(kbCompact)
	if err != nil {
		return err
	}
	if header["typ"] != KBJWTTyp {
		return newError(
			"kb_jwt_typ_mismatch",
			fmt.Sprintf("expected typ=%s, got %v", KBJWTTyp, header["typ"]),
		)
	}
	if header["alg"] != MandateAlg {
		return newError(
			"kb_jwt_alg_rejected",
			fmt.Sprintf("only %s accepted, got %s", MandateAlg, jsonish(header["alg"])),
		)
	}
	// RFC 7515 section 4.1.11: no critical header extension is supported.
	if _, hasCrit := header["crit"]; hasCrit {
		return newError(
			"kb_jwt_signature_invalid",
			"KB-JWT carries crit; no critical header extension is supported",
		)
	}
	holderKey, err := resolveKBJWTKey(header, ctx)
	if err != nil {
		return err
	}
	// The signature only, so the iat window below keeps its own
	// kb_jwt_iat_* codes rather than a signature failure.
	if _, err := VerifyCompactJWS(kbCompact, func(map[string]interface{}) (*mldsa.PublicKey, error) {
		return holderKey, nil
	}); err != nil {
		return newError(
			"kb_jwt_signature_invalid",
			fmt.Sprintf("KB-JWT signature failed verification: %v", err),
		)
	}
	payload, err := decodeKBJWTPayload(kbCompact)
	if err != nil {
		return err
	}
	return checkKBJWTClaims(payload, ctx)
}

// checkKBJWTClaims runs the KB-JWT claim checks every profile shares once
// the signature has verified: the iat window, aud, nonce when pinned, and
// sd_hash over the presented SD-JWT VC.
func checkKBJWTClaims(payload map[string]interface{}, ctx kbJWTContext) error {
	iatRaw, ok := payload["iat"]
	if !ok {
		return newError(
			"kb_jwt_iat_missing_or_non_integer",
			"KB-JWT iat missing or non-integer",
		)
	}
	iat, ok := numberToInt64(iatRaw)
	if !ok {
		return newError(
			"kb_jwt_iat_missing_or_non_integer",
			"KB-JWT iat missing or non-integer",
		)
	}
	tolerance := ctx.IATToleranceSeconds
	if tolerance == 0 {
		tolerance = DefaultIATToleranceSeconds
	}
	now := time.Now().Unix()
	if iat > now+int64(tolerance) {
		return newError(
			"kb_jwt_iat_in_future",
			fmt.Sprintf("iat=%d > now=%d+%ds", iat, now, tolerance),
		)
	}
	if iat < now-int64(tolerance) {
		return newError(
			"kb_jwt_iat_stale",
			fmt.Sprintf("iat=%d < now=%d-%ds", iat, now, tolerance),
		)
	}

	// Constant-time compares on the post-signature attacker-controlled
	// claim equality checks.
	if !constantTimeStringEq(payload["aud"], ctx.ExpectedAud) {
		return newError(
			"kb_jwt_aud_mismatch",
			fmt.Sprintf(
				"expected aud=%q, got %v", ctx.ExpectedAud, payload["aud"],
			),
		)
	}

	if ctx.ExpectNonce {
		if !constantTimeStringEq(payload["nonce"], ctx.ExpectedNonce) {
			return newError(
				"kb_jwt_nonce_mismatch",
				fmt.Sprintf(
					"expected nonce=%q, got %v",
					ctx.ExpectedNonce, payload["nonce"],
				),
			)
		}
	}

	expectedSDHash := sha256B64Url([]byte(ctx.SDHashInput))
	if !constantTimeStringEq(payload["sd_hash"], expectedSDHash) {
		return newError(
			"kb_jwt_sd_hash_mismatch",
			"KB-JWT was not minted against this SD-JWT VC presentation",
		)
	}
	return nil
}

// numberToInt64 coerces a JSON-decoded number-like value into int64.
// JSON decoders may surface integers as float64; the SDK accepts both.
// A float64 that is not integral, or that lies outside the int64 range
// (2^63 and above, or below -2^63), is refused, as is NaN.
//
// RFC 8259 does not distinguish the JSON literals `1700000000` and
// `1700000000.0`; encoding/json surfaces both as the same float64, so a
// `.0`-suffixed temporal claim decodes to the same integer here. The issuer
// signature gate runs before any claim is read.
func numberToInt64(v interface{}) (int64, bool) {
	switch n := v.(type) {
	case float64:
		// 2^63 is exactly representable; every float64 below it that is
		// integral converts exactly.
		if n != math.Trunc(n) || n < -(1<<63) || n >= 1<<63 {
			return 0, false
		}
		return int64(n), true
	case int:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		i, err := n.Int64()
		if err != nil {
			return 0, false
		}
		return i, true
	default:
		return 0, false
	}
}
