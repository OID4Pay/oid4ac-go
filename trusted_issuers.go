package oid4ac

// Trusted third-party issuers: the one place this SDK
// verifies a classical (EdDSA or ES256) signature.
//
// OID4Pay signs with ML-DSA-65 only, and every mandate its Authorization
// Server issues, with its KB-JWT, is verified under that rule in mandate.go
// and sdjwt.go. A credential from another party's issuer (an AP2-shaped
// dc+sd-jwt with an ES256 issuer key and a cnf.jwk holder key) is signed
// under that party's protocol, so its algorithms are theirs. This file
// accepts such a credential only when its iss is in the verifier's explicit
// TrustedIssuers list and is not the OID4Pay issuer; an OID4Pay mandate type
// (vct) is never accepted from it.
//
// Everything the path needs lives here so it can be removed in one step:
// delete this file and trusted_issuers_test.go, the TrustedIssuers option
// and its branch in VerifyMandateContext, and the jwx dependency, which no
// other file imports.

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
)

const (
	// AlgEdDSA is the Ed25519 algorithm a trusted issuer, and its
	// holders' KB-JWTs, may sign with.
	AlgEdDSA = "EdDSA"
	// AlgES256 is the ECDSA P-256 algorithm a trusted issuer, and its
	// holders' KB-JWTs, may sign with. none, HMAC and RSA are never
	// accepted.
	AlgES256 = "ES256"
)

// thirdPartyHolderKeys binds a trusted issuer's holder: an OKP Ed25519 or
// EC P-256 cnf.jwk.
var thirdPartyHolderKeys = holderKeyRule{
	refuse: func(jwk map[string]interface{}) string {
		if jwkMatchesAlgorithm(jwk, AlgEdDSA) || jwkMatchesAlgorithm(jwk, AlgES256) {
			return ""
		}
		return fmt.Sprintf(
			"mandate cnf.jwk must be an OKP/Ed25519 or EC/P-256 key, got kty=%v crv=%v",
			jwk["kty"], jwk["crv"],
		)
	},
	thumbprint: func(jwk map[string]interface{}) (string, error) { return jktThumbprint(jwk) },
}

// TrustedIssuerAlgorithms returns the algorithms a trusted issuer may
// sign with: EdDSA and ES256. A TrustedIssuer may narrow this list but
// never widen it; `none`, HMAC and RSA are refused.
func TrustedIssuerAlgorithms() []string {
	return []string{AlgEdDSA, AlgES256}
}

// TrustedIssuer is an issuer other than the OID4Pay AS whose SD-JWT VC
// credentials are accepted.
type TrustedIssuer struct {
	// Issuer is the exact `iss` value (compared case-sensitively) this
	// entry accepts.
	Issuer string
	// JWKS is the pre-fetched issuer JWKS. Set exactly one of JWKS and
	// JWKSURL.
	JWKS *JWKSet
	// JWKSURL is the issuer JWKS URL. Must be https; http is accepted only
	// for localhost, 127.0.0.1 and ::1.
	JWKSURL string
	// JWKSCache caches JWKSURL. Defaults to VerifyMandateOptions.JWKSCache.
	JWKSCache *JWKSCache
	// Algorithms narrows the accepted algorithms. Nil accepts EdDSA and
	// ES256; a non-nil list must be a non-empty subset of them.
	Algorithms []string
	// VCT lists the accepted `vct` values. Nil accepts any `vct` the
	// issuer signs; a non-nil list must be non-empty.
	VCT []string
}

type resolvedTrustedIssuer struct {
	issuer     string
	jwks       *JWKSet
	jwksURL    string
	jwksCache  *JWKSCache
	algorithms []string
	vcts       []string
}

// -------------------------------------------------------------------------
// Trusted issuers
// -------------------------------------------------------------------------

func issuerConfigError(message string) *VerifyError {
	return newError("issuer_config_invalid", message)
}

func asJWKSConfigured(options VerifyMandateOptions) bool {
	return options.JWKS != nil || options.JWKSURL != ""
}

func isTrustedIssuerAlgorithm(alg string) bool {
	return alg == AlgEdDSA || alg == AlgES256
}

// isRoutableAlgorithm reports whether an issuer JWT may be routed at all:
// ML-DSA-65 (the OID4Pay AS) or a trusted issuer's algorithm. The route
// then pins the algorithm its issuer signs with.
func isRoutableAlgorithm(alg string) bool {
	return alg == MandateAlg || isTrustedIssuerAlgorithm(alg)
}

// resolveTrustedIssuers validates the trusted-issuer configuration
// before any input is read.
func resolveTrustedIssuers(options VerifyMandateOptions) (map[string]*resolvedTrustedIssuer, error) {
	asConfigured := asJWKSConfigured(options)
	resolved := make(map[string]*resolvedTrustedIssuer, len(options.TrustedIssuers))
	for _, entry := range options.TrustedIssuers {
		if entry.Issuer == "" {
			return nil, issuerConfigError("each trusted issuer needs a non-empty Issuer")
		}
		label := fmt.Sprintf("%q", entry.Issuer)
		if _, dup := resolved[entry.Issuer]; dup {
			return nil, issuerConfigError(fmt.Sprintf("trusted issuer %s is listed twice", label))
		}
		if entry.Issuer == options.ExpectedIssuer {
			return nil, issuerConfigError(fmt.Sprintf(
				"trusted issuer %s is the OID4Pay issuer; its mandates always verify under the OID4Pay profile",
				label,
			))
		}
		if (entry.JWKS == nil) == (entry.JWKSURL == "") {
			return nil, issuerConfigError(fmt.Sprintf(
				"trusted issuer %s needs exactly one of JWKS and JWKSURL", label,
			))
		}
		if entry.JWKSURL != "" {
			if _, problem := jwksURLProblem(entry.JWKSURL); problem != "" {
				return nil, issuerConfigError(fmt.Sprintf(
					"trusted issuer %s JWKSURL: %s", label, problem,
				))
			}
		}
		algorithms := entry.Algorithms
		if algorithms == nil {
			algorithms = TrustedIssuerAlgorithms()
		}
		valid := len(algorithms) > 0
		for _, alg := range algorithms {
			if !isTrustedIssuerAlgorithm(alg) {
				valid = false
			}
		}
		if !valid {
			return nil, issuerConfigError(fmt.Sprintf(
				"trusted issuer %s Algorithms must be a non-empty subset of EdDSA, ES256", label,
			))
		}
		var vcts []string
		if entry.VCT != nil {
			valid := len(entry.VCT) > 0
			for _, v := range entry.VCT {
				if v == "" {
					valid = false
				}
			}
			if !valid {
				return nil, issuerConfigError(fmt.Sprintf(
					"trusted issuer %s VCT must be a non-empty list of non-empty values", label,
				))
			}
			vcts = append([]string(nil), entry.VCT...)
		}
		cache := entry.JWKSCache
		if cache == nil {
			cache = options.JWKSCache
		}
		resolved[entry.Issuer] = &resolvedTrustedIssuer{
			issuer:     entry.Issuer,
			jwks:       entry.JWKS,
			jwksURL:    entry.JWKSURL,
			jwksCache:  cache,
			algorithms: append([]string(nil), algorithms...),
			vcts:       vcts,
		}
	}
	if len(resolved) == 0 && !asConfigured {
		return nil, newError(
			"jwks_missing",
			"VerifyMandate requires the AS JWKS or at least one trusted issuer",
		)
	}
	return resolved, nil
}

// readUnverifiedIssuer reads `iss` from the issuer JWT payload to
// select the key set. Nothing else is read before the signature
// verifies.
func readUnverifiedIssuer(issuerJWS string) (string, error) {
	payload, err := decodeJWTPayload(issuerJWS)
	if err != nil {
		return "", err
	}
	if payload == nil {
		return "", newError(
			"invalid_mandate_format",
			"issuer JWT payload is not a JSON object",
		)
	}
	iss, ok := payload["iss"].(string)
	if !ok || iss == "" {
		return "", newError(
			"invalid_mandate_claims",
			"mandate iss missing or empty",
		)
	}
	return iss, nil
}

func resolveTrustedJWKS(
	ctx context.Context,
	entry *resolvedTrustedIssuer,
	forceRefresh bool,
	client *http.Client,
	observer Observer,
) (*JWKSet, error) {
	if entry.jwks != nil {
		return entry.jwks, nil
	}
	var doc *JWKSet
	var err error
	if entry.jwksCache != nil {
		doc, err = entry.jwksCache.Get(ctx, entry.jwksURL, forceRefresh)
	} else {
		doc, err = FetchJWKS(ctx, entry.jwksURL, FetchJWKSOptions{Client: client, Observer: observer})
	}
	if err != nil {
		return nil, newErrorWithCause("jwks_fetch_failed", err.Error(), err)
	}
	return doc, nil
}

func permitsVerify(keyOps interface{}) bool {
	switch ops := keyOps.(type) {
	case []interface{}:
		for _, op := range ops {
			if op == "verify" {
				return true
			}
		}
		return false
	case []string:
		for _, op := range ops {
			if op == "verify" {
				return true
			}
		}
		return false
	default:
		return true
	}
}

// isUsableIssuerKey reports whether a JWKS member may verify this JWS:
// its key type matches the algorithm, it carries no private material,
// and any kid, alg, use or key_ops it declares permits the operation.
func isUsableIssuerKey(key JSONWebKey, alg, kid string) bool {
	if key == nil {
		return false
	}
	if kid != "" && key["kid"] != kid {
		return false
	}
	if !jwkMatchesAlgorithm(key, alg) {
		return false
	}
	if _, hasD := key["d"]; hasD {
		return false
	}
	if keyAlg, ok := key["alg"].(string); ok && keyAlg != alg {
		return false
	}
	if use, ok := key["use"].(string); ok && use != "sig" {
		return false
	}
	return permitsVerify(key["key_ops"])
}

func verifyTrustedIssuerJWT(
	ctx context.Context,
	issuerJWS string,
	header map[string]interface{},
	alg string,
	entry *resolvedTrustedIssuer,
	client *http.Client,
	observer Observer,
) (map[string]interface{}, error) {
	configured := false
	for _, a := range entry.algorithms {
		if a == alg {
			configured = true
		}
	}
	if !configured {
		return nil, newError(
			"invalid_mandate_signature",
			fmt.Sprintf("issuer %q is not configured for alg %s", entry.issuer, alg),
		)
	}
	kid, _ := header["kid"].(string)
	doc, err := resolveTrustedJWKS(ctx, entry, false, client, observer)
	if err != nil {
		return nil, err
	}
	if kid != "" && entry.jwksURL != "" && entry.jwksCache != nil && !containsKid(doc, kid) {
		doc, err = resolveTrustedJWKS(ctx, entry, true, client, observer)
		if err != nil {
			return nil, err
		}
	}
	var candidates []JSONWebKey
	for _, key := range doc.Keys {
		if isUsableIssuerKey(key, alg, kid) {
			candidates = append(candidates, key)
		}
	}
	if len(candidates) == 0 {
		withKid := ""
		if kid != "" {
			withKid = fmt.Sprintf(" with kid %q", kid)
		}
		return nil, newError(
			"invalid_mandate_signature",
			fmt.Sprintf("JWKS of issuer %q has no usable %s key%s", entry.issuer, alg, withKid),
		)
	}
	if _, hasCrit := header["crit"]; hasCrit {
		// No JWS extension is understood here, so a critical one cannot
		// be honoured and the JWS is refused.
		return nil, newError(
			"invalid_mandate_signature",
			"issuer JWT signature failed verification: critical header parameters are not supported",
		)
	}

	lastErr := "no candidate key verified the signature"
	for _, candidate := range candidates {
		pub, err := importPublicKey(candidate, alg)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		payload, err := jws.Verify([]byte(issuerJWS), jws.WithKey(signatureAlgorithm(alg), pub))
		if err != nil {
			lastErr = err.Error()
			continue
		}
		var claims map[string]interface{}
		if err := json.Unmarshal(payload, &claims); err != nil {
			return nil, newError(
				"invalid_mandate_format",
				fmt.Sprintf("issuer JWT payload is not JSON: %v", err),
			)
		}
		if claims == nil {
			return nil, newError(
				"invalid_mandate_format",
				"issuer JWT payload is not a JSON object",
			)
		}
		return claims, nil
	}
	return nil, newError(
		"invalid_mandate_signature",
		fmt.Sprintf("issuer JWT signature failed verification: %s", lastErr),
	)
}

// verifyRoutedIssuerJWT selects the issuer profile from the unverified
// `iss`, then verifies the signature with that issuer's keys only. The
// `iss` of the verified payload must equal the routed one. The returned
// entry is nil for the OID4Pay AS.
func verifyRoutedIssuerJWT(
	ctx context.Context,
	issuerJWS string,
	options VerifyMandateOptions,
	trusted map[string]*resolvedTrustedIssuer,
) (map[string]interface{}, *resolvedTrustedIssuer, error) {
	header, err := decodeJWTHeader(issuerJWS)
	if err != nil {
		return nil, nil, err
	}
	alg, _ := header["alg"].(string)
	if !isRoutableAlgorithm(alg) {
		return nil, nil, newError(
			"invalid_mandate_signature",
			fmt.Sprintf("issuer JWT alg %v is not in the credential algorithm whitelist", header["alg"]),
		)
	}
	if !isAcceptedMandateTyp(header["typ"]) {
		return nil, nil, newError(
			"invalid_mandate_claims",
			fmt.Sprintf("issuer JWT typ %v is not one of %s, %s", header["typ"], MandateTypDC, MandateTyp),
		)
	}
	if _, hasB64 := header["b64"]; hasB64 {
		return nil, nil, newError(
			"invalid_mandate_format",
			"issuer JWT must not carry the b64 header parameter",
		)
	}
	iss, err := readUnverifiedIssuer(issuerJWS)
	if err != nil {
		return nil, nil, err
	}
	if asJWKSConfigured(options) && iss == options.ExpectedIssuer {
		claims, err := verifyIssuerJWT(ctx, issuerJWS, options)
		return claims, nil, err
	}
	entry, ok := trusted[iss]
	if !ok {
		return nil, nil, newError(
			"untrusted_issuer",
			fmt.Sprintf("issuer %q is not in the configured trusted-issuer list", iss),
		)
	}
	claims, err := verifyTrustedIssuerJWT(ctx, issuerJWS, header, alg, entry, options.HTTPClient, options.Observer)
	if err != nil {
		return nil, nil, err
	}
	if verifiedIss, _ := claims["iss"].(string); verifiedIss != iss {
		return nil, nil, newError(
			"invalid_mandate_signature",
			"verified issuer JWT iss differs from the routed issuer",
		)
	}
	return claims, entry, nil
}

func validateTrustedIssuerClaims(
	claims map[string]interface{},
	entry *resolvedTrustedIssuer,
	options VerifyMandateOptions,
) (holderBinding, error) {
	vct, ok := claims["vct"].(string)
	if !ok || vct == "" {
		return holderBinding{}, newError(
			"invalid_mandate_claims",
			"credential vct missing or empty",
		)
	}
	if vct == expectedVCT(options) || strings.HasPrefix(vct, oid4payMandateVCTPrefix) {
		return holderBinding{}, newError(
			"invalid_mandate_claims",
			fmt.Sprintf(
				"vct %q is an OID4Pay mandate type and is accepted only from the OID4Pay issuer",
				vct,
			),
		)
	}
	if entry.vcts != nil {
		accepted := false
		for _, v := range entry.vcts {
			if v == vct {
				accepted = true
			}
		}
		if !accepted {
			return holderBinding{}, newError(
				"invalid_mandate_claims",
				fmt.Sprintf("vct %q is not accepted from issuer %q", vct, entry.issuer),
			)
		}
	}
	if err := checkSDAlg(claims); err != nil {
		return holderBinding{}, err
	}
	if err := validateTemporalClaims(claims, iatTolerance(options)); err != nil {
		return holderBinding{}, err
	}
	return resolveHolderBinding(claims, thirdPartyHolderKeys)
}

// checkCredentialAudience applies RFC 7519 section 4.1.3: an `aud`
// that is present must name this merchant.
func checkCredentialAudience(claims map[string]interface{}, merchantAudience string) (string, error) {
	if _, present := claims["aud"]; !present {
		return merchantAudience, nil
	}
	return checkAudience(claims, merchantAudience)
}

// safeNonNegativeInt reads a non-negative integer that a JSON number
// carries exactly in an IEEE 754 double.
func safeNonNegativeInt(v interface{}) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if n < 0 || n > maxSafeInteger || n != math.Trunc(n) {
			return 0, false
		}
		return int64(n), true
	case json.Number, int, int64:
		i, ok := numberToInt64(n)
		if !ok || i < 0 || i > maxSafeInteger {
			return 0, false
		}
		return i, true
	default:
		return 0, false
	}
}

func isCurrencyCode(s string) bool {
	if len(s) != 3 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return true
}

// validateTransactionClaims requires amount, currency and payee claims
// from a trusted issuer to be well formed when present, so a malformed
// value can never read as absent.
func validateTransactionClaims(disclosed map[string]interface{}) error {
	if v, present := disclosed["amount_minor"]; present {
		if _, ok := safeNonNegativeInt(v); !ok {
			return newError(
				"invalid_mandate_claims",
				"amount_minor must be a non-negative integer when present",
			)
		}
	}
	if v, present := disclosed["currency"]; present {
		if s, ok := v.(string); !ok || !isCurrencyCode(s) {
			return newError(
				"invalid_mandate_claims",
				"currency must be a three-letter upper-case code when present",
			)
		}
	}
	if v, present := disclosed["merchant"]; present {
		if s, ok := v.(string); !ok || s == "" {
			return newError(
				"invalid_mandate_claims",
				"merchant must be a non-empty string when present",
			)
		}
	}
	return nil
}

// signatureAlgorithm maps an accepted JOSE algorithm name to jwa.
func signatureAlgorithm(alg string) jwa.SignatureAlgorithm {
	if alg == AlgES256 {
		return jwa.ES256
	}
	return jwa.EdDSA
}

// jwkMatchesAlgorithm reports whether the JWK is the key type the
// algorithm requires: EdDSA needs an OKP Ed25519 key, ES256 an EC
// P-256 key. Checked before any key import so a key can never be used
// with an algorithm of another family.
func jwkMatchesAlgorithm(key map[string]interface{}, alg string) bool {
	switch alg {
	case AlgEdDSA:
		return key["kty"] == "OKP" && key["crv"] == "Ed25519"
	case AlgES256:
		return key["kty"] == "EC" && key["crv"] == "P-256"
	default:
		return false
	}
}

// publicKeyMembers copies only the public key members of an OKP or EC
// JWK, so the key import never sees private material or usage
// metadata.
func publicKeyMembers(key map[string]interface{}) map[string]interface{} {
	if key["kty"] == "EC" {
		return map[string]interface{}{
			"kty": "EC",
			"crv": key["crv"],
			"x":   key["x"],
			"y":   key["y"],
		}
	}
	return map[string]interface{}{"kty": key["kty"], "crv": key["crv"], "x": key["x"]}
}

// importPublicKey imports the public members of key for alg. The
// caller has already checked jwkMatchesAlgorithm. An Ed25519 key of
// the wrong length is refused here because ed25519.Verify panics on
// one.
func importPublicKey(key map[string]interface{}, alg string) (crypto.PublicKey, error) {
	pub, err := jwkToPublicKey(publicKeyMembers(key))
	if err != nil {
		return nil, err
	}
	switch k := pub.(type) {
	case ed25519.PublicKey:
		if alg != AlgEdDSA || len(k) != ed25519.PublicKeySize {
			return nil, errors.New("not a 32-byte Ed25519 public key")
		}
	case *ecdsa.PublicKey:
		if alg != AlgES256 || k.Curve != elliptic.P256() {
			return nil, errors.New("not a P-256 public key")
		}
	default:
		return nil, fmt.Errorf("unsupported public key type %T", pub)
	}
	return pub, nil
}

// resolveThirdPartyKBJWTKey selects a trusted issuer's KB-JWT key. A header jwk is
// accepted only when its thumbprint equals the credential's holder
// thumbprint; without one, the issuer-signed cnf.jwk is the key.
func resolveThirdPartyKBJWTKey(
	header map[string]interface{},
	alg string,
	ctx kbJWTContext,
) (map[string]interface{}, error) {
	raw, present := header["jwk"]
	if !present || raw == nil {
		if ctx.HolderJWK == nil {
			return nil, newError("kb_jwt_jwk_missing", "KB-JWT header missing jwk")
		}
		if !jwkMatchesAlgorithm(ctx.HolderJWK, alg) {
			return nil, newError(
				"kb_jwt_jwk_kty_or_crv_rejected",
				fmt.Sprintf(
					"KB-JWT alg %s does not match the cnf.jwk key type kty=%v crv=%v",
					alg, ctx.HolderJWK["kty"], ctx.HolderJWK["crv"],
				),
			)
		}
		return ctx.HolderJWK, nil
	}
	jwkRaw, ok := raw.(map[string]interface{})
	if !ok {
		return nil, newError("kb_jwt_jwk_missing", "KB-JWT header missing jwk")
	}
	if _, has := jwkRaw["d"]; has {
		return nil, newError(
			"kb_jwt_jwk_has_private_material",
			"KB-JWT embedded JWK must carry public parameters only",
		)
	}
	if _, has := jwkRaw["k"]; has {
		return nil, newError(
			"kb_jwt_jwk_has_private_material",
			"KB-JWT embedded JWK must carry public parameters only",
		)
	}
	if !jwkMatchesAlgorithm(jwkRaw, alg) {
		expected := "OKP/Ed25519"
		if alg == AlgES256 {
			expected = "EC/P-256"
		}
		return nil, newError(
			"kb_jwt_jwk_kty_or_crv_rejected",
			fmt.Sprintf(
				"KB-JWT alg %s requires %s, got kty=%v crv=%v",
				alg, expected, jwkRaw["kty"], jwkRaw["crv"],
			),
		)
	}
	embeddedJKT, err := jktThumbprint(jwkRaw)
	if err != nil {
		return nil, newError(
			"kb_jwt_thumbprint_failed",
			fmt.Sprintf("could not compute JWK thumbprint: %v", err),
		)
	}
	if embeddedJKT != ctx.HolderJKT {
		return nil, newError(
			"kb_jwt_jkt_mismatch",
			"embedded JWK thumbprint does not match the SD-JWT VC holder binding",
		)
	}
	return jwkRaw, nil
}

// verifyThirdPartyKBJWT verifies the KB-JWT of a trusted issuer's
// credential: EdDSA or ES256, the holder's algorithm under that protocol.
func verifyThirdPartyKBJWT(kbCompact string, ctx kbJWTContext) error {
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
	alg, _ := header["alg"].(string)
	if !isTrustedIssuerAlgorithm(alg) {
		return newError(
			"kb_jwt_alg_rejected",
			fmt.Sprintf("only %s or %s accepted, got %v", AlgEdDSA, AlgES256, header["alg"]),
		)
	}
	keyJWK, err := resolveThirdPartyKBJWTKey(header, alg, ctx)
	if err != nil {
		return err
	}

	holderKey, err := importPublicKey(keyJWK, alg)
	if err != nil {
		return newError(
			"kb_jwt_jwk_import_failed",
			fmt.Sprintf("KB-JWT JWK import failed: %v", err),
		)
	}

	if _, err := jws.Verify(
		[]byte(kbCompact),
		jws.WithKey(signatureAlgorithm(alg), holderKey),
	); err != nil {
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

// jwkToPublicKey parses an OKP or EC public JWK map and returns the
// public key suitable for jws.Verify.
func jwkToPublicKey(jwkMap map[string]interface{}) (crypto.PublicKey, error) {
	raw, err := json.Marshal(jwkMap)
	if err != nil {
		return nil, err
	}
	key, err := jwk.ParseKey(raw)
	if err != nil {
		return nil, err
	}
	var pub crypto.PublicKey
	if err := key.Raw(&pub); err != nil {
		return nil, err
	}
	return pub, nil
}

// jktThumbprint computes the RFC 7638 thumbprint of a public JWK.
//
// Supports kty=OKP (Ed25519) and kty=EC (P-256). The canonical form
// per RFC 7638 section 3 sorts the required member names lexically
// and emits compact-form JSON with no whitespace; the SHA-256 hash
// of that byte sequence is the thumbprint, encoded as unpadded
// base64url.
func jktThumbprint(jwk JSONWebKey) (string, error) {
	kty, _ := jwk["kty"].(string)
	switch kty {
	case "OKP":
		crv, ok1 := jwk["crv"].(string)
		x, ok2 := jwk["x"].(string)
		if !ok1 || !ok2 {
			return "", errors.New("OKP JWK requires 'crv' and 'x' string members")
		}
		// Sort: crv, kty, x.
		canonical := fmt.Sprintf(`{"crv":%q,"kty":"OKP","x":%q}`, crv, x)
		return sha256B64Url([]byte(canonical)), nil
	case "EC":
		crv, ok1 := jwk["crv"].(string)
		x, ok2 := jwk["x"].(string)
		y, ok3 := jwk["y"].(string)
		if !ok1 || !ok2 || !ok3 {
			return "", errors.New("EC JWK requires 'crv', 'x', and 'y' string members")
		}
		// Sort: crv, kty, x, y.
		canonical := fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, crv, x, y)
		return sha256B64Url([]byte(canonical)), nil
	default:
		return "", fmt.Errorf("unsupported kty=%q; expected 'OKP' or 'EC'", kty)
	}
}
