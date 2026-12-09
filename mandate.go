package oid4ac

import (
	"context"
	"crypto/mldsa"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	// DefaultVCT is the SD-JWT VC `vct` value the AS publishes on
	// every mandate.
	DefaultVCT = "https://schema.oid4pay.com/oid4ac/mandate/v1"
	// DefaultOID4ACVersion is the `oid4ac_version` claim value the AS
	// stamps onto every mandate.
	DefaultOID4ACVersion = "1.0"
	// ProfileOID4AC is the result profile of a mandate issued by the
	// OID4Pay AS.
	ProfileOID4AC = "oid4ac"
	// ProfileTrustedIssuer is the result profile of a credential from a
	// configured trusted issuer.
	ProfileTrustedIssuer = "trusted_issuer"

	// oid4payMandateVCTPrefix is the prefix of every OID4Pay mandate
	// type version.
	oid4payMandateVCTPrefix = "https://schema.oid4pay.com/oid4ac/mandate/"
	// maxSafeInteger is the largest integer a JSON number carries exactly
	// in an IEEE 754 double (2^53 - 1).
	maxSafeInteger = 9007199254740991
)

// VerifyMandateOptions configures a single VerifyMandate call.
type VerifyMandateOptions struct {
	// JWKS is a pre-fetched AS JWKS document. Mutually exclusive
	// with JWKSURL: setting both fails with invalid_options.
	JWKS *JWKSet
	// JWKSURL is the AS JWKS URL. The SDK fetches the document via
	// net/http (or via the JWKSCache when supplied). The URL must be
	// https; http is accepted only for localhost, 127.0.0.1 and ::1.
	JWKSURL string
	// JWKSCache, when set together with JWKSURL, memoises repeated
	// verifications against the same AS.
	JWKSCache *JWKSCache
	// HTTPClient is the optional client used for one-off fetches.
	HTTPClient *http.Client
	// ExpectedIssuer pins the mandate's `iss` claim byte-for-byte. It is
	// required: an empty value fails with invalid_options before any
	// network or cryptographic work. The one exception is a call that
	// configures only TrustedIssuers (no JWKS and no JWKSURL), where the
	// trusted-issuer list is the list of accepted issuers.
	ExpectedIssuer string
	// ExpectedVCT overrides the default schema URL.
	ExpectedVCT string
	// ExpectedOID4ACVersion overrides the default "1.0".
	ExpectedOID4ACVersion string
	// ExpectedNonce pins the KB-JWT nonce. It is required: an empty value
	// fails with invalid_options before any network or cryptographic work.
	ExpectedNonce string
	// ExpectedOfferDigest, when non-empty, pins the disclosed
	// offer_digest.
	ExpectedOfferDigest string
	// IATToleranceSeconds overrides the default 60s clock skew window.
	IATToleranceSeconds int
	// TrustedIssuers lists issuers other than the OID4Pay AS whose
	// credentials are accepted. A non-nil slice (even an empty one)
	// turns on issuer routing: the credential `iss` must equal
	// ExpectedIssuer (verified against the AS JWKS under the OID4Pay
	// profile) or the Issuer of one entry; any other `iss` fails with
	// untrusted_issuer. ExpectedIssuer is required when the AS JWKS is
	// configured too. Nil keeps the OID4Pay-only behaviour.
	TrustedIssuers []TrustedIssuer
	// ExpectedAmountMinor, when non-nil, requires an equal integer
	// `amount_minor` claim (plain or disclosed).
	ExpectedAmountMinor *int64
	// ExpectedCurrency, when non-empty, requires an equal `currency`
	// claim.
	ExpectedCurrency string
	// ExpectedPayee, when non-empty, requires an equal `merchant` claim.
	ExpectedPayee string
	// Observer, when set, receives the verification hooks of this call and
	// the JWKS fetch hooks of the fetches it makes without a JWKSCache.
	Observer Observer
}

// VerifiedMandate is the success result of VerifyMandate.
//
// Profile tells an OID4Pay mandate (ProfileOID4AC) from a credential of
// a configured trusted issuer (ProfileTrustedIssuer). The OID4AC-only
// claims are not required of a trusted-issuer credential, so MandateID,
// AgentClientID and PrincipalID are empty when it does not carry them.
// CnfJKT is the RFC 7638 thumbprint of the holder key (cnf.jkt, or
// computed from cnf.jwk).
type VerifiedMandate struct {
	MandateID        string                 `json:"mandate_id"`
	AgentClientID    string                 `json:"agent_client_id"`
	PrincipalID      string                 `json:"principal_id"`
	AmountMinor      *int64                 `json:"amount_minor"`
	Currency         *string                `json:"currency"`
	Merchant         *string                `json:"merchant"`
	LineItems        []interface{}          `json:"line_items"`
	CnfJKT           string                 `json:"cnf_jkt"`
	AudienceResolved string                 `json:"audience_resolved"`
	OfferDigest      *string                `json:"offer_digest"`
	IssuedAt         int64                  `json:"issued_at"`
	ExpiresAt        int64                  `json:"expires_at"`
	VerifiedAt       string                 `json:"verified_at"`
	IssuerClaims     map[string]interface{} `json:"issuer_claims"`
	DisclosedClaims  map[string]interface{} `json:"disclosed_claims"`
	Profile          string                 `json:"profile"`
	Issuer           string                 `json:"issuer"`
	VCT              string                 `json:"vct"`
}

type holderBinding struct {
	jkt string
	jwk map[string]interface{}
}

func resolveJWKS(
	ctx context.Context,
	options VerifyMandateOptions,
	forceRefresh bool,
) (*JWKSet, error) {
	if options.JWKS != nil {
		return options.JWKS, nil
	}
	if options.JWKSURL != "" && options.JWKSCache != nil {
		doc, err := options.JWKSCache.Get(ctx, options.JWKSURL, forceRefresh)
		if err != nil {
			return nil, newErrorWithCause("jwks_fetch_failed", err.Error(), err)
		}
		return doc, nil
	}
	if options.JWKSURL != "" {
		doc, err := FetchJWKS(ctx, options.JWKSURL, FetchJWKSOptions{
			Client:   options.HTTPClient,
			Observer: options.Observer,
		})
		if err != nil {
			return nil, newErrorWithCause("jwks_fetch_failed", err.Error(), err)
		}
		return doc, nil
	}
	return nil, newError(
		"jwks_missing",
		"VerifyMandate requires one of JWKS, JWKSURL, or JWKSCache+JWKSURL",
	)
}

// verifyIssuerJWT verifies the issuer JWT of an OID4Pay mandate: ML-DSA-65
// only. The alg gate runs on the decoded header before the AS JWKS is
// fetched or a key is looked at, so a mandate signed with EdDSA, ES256, an
// HMAC or none is refused with invalid_mandate_signature whatever keys
// the JWKS holds. A JWKS is parsed
// by skipping: members that are not AKP ML-DSA-65 signing keys (the AS's
// X25519 use "enc" key) are passed over.
func verifyIssuerJWT(
	ctx context.Context,
	issuerJWS string,
	options VerifyMandateOptions,
) (map[string]interface{}, error) {
	header, err := decodeJWTHeader(issuerJWS)
	if err != nil {
		return nil, err
	}
	if header["alg"] != MandateAlg {
		return nil, newError(
			"invalid_mandate_signature",
			fmt.Sprintf(
				"issuer JWT alg %s is not in the mandate algorithm whitelist; OID4Pay mandates are signed with %s only",
				jsonish(header["alg"]), MandateAlg,
			),
		)
	}
	if !isAcceptedMandateTyp(header["typ"]) {
		return nil, newError(
			"invalid_mandate_claims",
			fmt.Sprintf("issuer JWT typ %v is not one of %s, %s", header["typ"], MandateTypDC, MandateTyp),
		)
	}
	// RFC 7515 section 4.1.11: a critical extension this verifier does not
	// implement must fail the JWS. None is implemented, so any crit does.
	if _, hasCrit := header["crit"]; hasCrit {
		return nil, newError(
			"invalid_mandate_signature",
			"issuer JWT carries crit; no critical header extension is supported",
		)
	}

	doc, err := resolveJWKS(ctx, options, false)
	if err != nil {
		return nil, err
	}
	kid, _ := header["kid"].(string)
	if kid != "" {
		if !containsKid(doc, kid) {
			if options.JWKSCache != nil && options.JWKSURL != "" {
				doc, err = resolveJWKS(ctx, options, true)
				if err != nil {
					return nil, err
				}
			}
			if !containsKid(doc, kid) {
				return nil, newError(
					"invalid_mandate_signature",
					fmt.Sprintf("issuer JWT kid %q is not in the AS JWKS", kid),
				)
			}
		}
	}

	var members []JSONWebKey
	for _, k := range doc.Keys {
		if kid == "" || k["kid"] == kid {
			members = append(members, k)
		}
	}
	var keys []*mldsa.PublicKey
	for _, member := range members {
		if key := mandateVerificationKey(member); key != nil {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		where := "the AS JWKS"
		if kid != "" {
			where = fmt.Sprintf("AS JWKS kid %q", kid)
		}
		found := describeKeyTypes(members)
		if found == "" {
			found = "no keys"
		}
		return nil, newError(
			"invalid_mandate_signature",
			fmt.Sprintf(
				"%s holds no usable %s signing key (found %s); OID4AC keys are kty=%s alg=%s, and Ed25519 or P-256 keys are refused",
				where, MLDSA65, found, AKP, MLDSA65,
			),
		)
	}

	lastErr := "no candidate key verified the signature"
	for _, key := range keys {
		// The signature only: validateIssuerClaims owns exp, nbf and iat,
		// so an expired mandate is invalid_mandate_claims, not a signature
		// failure.
		if _, err := VerifyCompactJWS(issuerJWS, func(map[string]interface{}) (*mldsa.PublicKey, error) {
			return key, nil
		}); err != nil {
			lastErr = err.Error()
			continue
		}
		return decodeJWTPayload(issuerJWS)
	}
	return nil, newError(
		"invalid_mandate_signature",
		fmt.Sprintf("issuer JWT signature failed verification: %s", lastErr),
	)
}

// mandateVerificationKey is the ML-DSA-65 public key of an AS JWKS member,
// or nil when the member is not an AKP ML-DSA-65 signing key.
func mandateVerificationKey(member JSONWebKey) *mldsa.PublicKey {
	if !isSigningMember(member) {
		return nil
	}
	key, err := MLDSA65PublicKeyFromJWK(member)
	if err != nil {
		return nil
	}
	return key
}

// describeKeyTypes names the kinds of key a JWKS offered, for the error
// that says none of them can verify a mandate.
func describeKeyTypes(members []JSONWebKey) string {
	seen := map[string]bool{}
	var kinds []string
	for _, member := range members {
		kind := fmt.Sprintf("kty=%s alg=%s use=%s", jsonish(member["kty"]), jsonish(member["alg"]), jsonish(member["use"]))
		if !seen[kind] {
			seen[kind] = true
			kinds = append(kinds, kind)
		}
	}
	return strings.Join(kinds, "; ")
}

func containsKid(doc *JWKSet, kid string) bool {
	if doc == nil {
		return false
	}
	for _, k := range doc.Keys {
		if k["kid"] == kid {
			return true
		}
	}
	return false
}

// validateTemporalClaims checks iat and exp (both required) and nbf
// (optional).
func validateTemporalClaims(claims map[string]interface{}, tolerance int) error {
	now := time.Now().Unix()
	iat, ok := numberToInt64(claims["iat"])
	if !ok {
		return newError(
			"invalid_mandate_claims",
			"mandate iat missing or non-integer",
		)
	}
	if iat > now+int64(tolerance) {
		return newError(
			"invalid_mandate_claims",
			fmt.Sprintf(
				"mandate iat %d is in the future (now=%d, tolerance=%ds)",
				iat, now, tolerance,
			),
		)
	}
	exp, ok := numberToInt64(claims["exp"])
	if !ok {
		return newError(
			"invalid_mandate_claims",
			"mandate exp missing or non-integer",
		)
	}
	if exp <= now {
		return newError(
			"invalid_mandate_claims",
			fmt.Sprintf("mandate has expired (exp=%d, now=%d)", exp, now),
		)
	}
	// nbf is an optional claim (RFC 7519 sec 4.1.5). When present and
	// non-nil, the mandate is not yet valid until now >= nbf (within the
	// iat skew window); RFC 7519 sec 4.1.5 requires verifiers to honour
	// `nbf` when present. The AS issuer stamps `nbf == iat` on every
	// mandate today, so this gate is defence-in-depth in case a future
	// revision introduces a delayed-nbf use case (eg subscription-style
	// scheduled-payment mandates).
	if nbfRaw, present := claims["nbf"]; present && nbfRaw != nil {
		nbf, ok := numberToInt64(nbfRaw)
		if !ok {
			return newError(
				"invalid_mandate_claims",
				fmt.Sprintf(
					"mandate nbf must be integer when present; got %T",
					nbfRaw,
				),
			)
		}
		if nbf > now+int64(tolerance) {
			return newError(
				"invalid_mandate_claims",
				fmt.Sprintf(
					"mandate not yet valid (nbf=%d, now=%d, tolerance=%ds)",
					nbf, now, tolerance,
				),
			)
		}
	}
	return nil
}

// holderKeyRule is how a profile reads a cnf.jwk: refuse says why a key
// cannot bind a holder ("" when it can), and thumbprint computes its RFC
// 7638 thumbprint. An OID4Pay mandate binds an AKP ML-DSA-65 key
// (oid4payHolderKeys); a trusted issuer's credential binds its own kind
// (thirdPartyHolderKeys, trusted_issuers.go).
type holderKeyRule struct {
	refuse     func(jwk map[string]interface{}) string
	thumbprint func(jwk map[string]interface{}) (string, error)
}

var oid4payHolderKeys = holderKeyRule{
	refuse: func(jwk map[string]interface{}) string {
		if jwk["kty"] != AKP || jwk["alg"] != MLDSA65 {
			return fmt.Sprintf(
				"mandate cnf.jwk must be an %s %s key, got kty=%s alg=%s",
				AKP, MLDSA65, jsonish(jwk["kty"]), jsonish(jwk["alg"]),
			)
		}
		return ""
	},
	thumbprint: func(jwk map[string]interface{}) (string, error) { return MLDSA65Thumbprint(jwk) },
}

// resolveHolderBinding reads the holder key binding from cnf. cnf.jkt
// (RFC 9449) names the key by its RFC 7638 thumbprint; cnf.jwk (RFC
// 7800) carries the public key, whose thumbprint is computed here under
// the profile's key rule. A credential that carries both must have them
// agree.
func resolveHolderBinding(claims map[string]interface{}, rule holderKeyRule) (holderBinding, error) {
	cnf, ok := claims["cnf"].(map[string]interface{})
	if !ok {
		return holderBinding{}, newError(
			"invalid_mandate_claims",
			"mandate cnf missing; the KB-JWT cannot be bound to a holder without cnf.jkt or cnf.jwk",
		)
	}
	rawJKT, hasJKT := cnf["jkt"]
	jkt, jktIsString := rawJKT.(string)
	if hasJKT && !jktIsString {
		return holderBinding{}, newError(
			"invalid_mandate_claims",
			"mandate cnf.jkt must be a string",
		)
	}
	rawJWK, hasJWK := cnf["jwk"]
	if !hasJWK {
		if !hasJKT {
			return holderBinding{}, newError(
				"invalid_mandate_claims",
				"mandate cnf.jkt missing; the KB-JWT cannot be bound to a holder without it",
			)
		}
		return holderBinding{jkt: jkt}, nil
	}
	holderJWK, ok := rawJWK.(map[string]interface{})
	if !ok || holderJWK == nil {
		return holderBinding{}, newError(
			"invalid_mandate_claims",
			"mandate cnf.jwk must be a JSON object",
		)
	}
	_, hasD := holderJWK["d"]
	_, hasK := holderJWK["k"]
	_, hasPriv := holderJWK["priv"]
	if hasD || hasK || hasPriv {
		return holderBinding{}, newError(
			"invalid_mandate_claims",
			"mandate cnf.jwk must carry public parameters only",
		)
	}
	if refusal := rule.refuse(holderJWK); refusal != "" {
		return holderBinding{}, newError("invalid_mandate_claims", refusal)
	}
	thumbprint, err := rule.thumbprint(holderJWK)
	if err != nil {
		return holderBinding{}, newError(
			"invalid_mandate_claims",
			fmt.Sprintf("mandate cnf.jwk thumbprint failed: %v", err),
		)
	}
	if hasJKT && jkt != thumbprint {
		return holderBinding{}, newError(
			"holder_binding_mismatch",
			"mandate cnf.jkt does not match the RFC 7638 thumbprint of cnf.jwk",
		)
	}
	return holderBinding{jkt: thumbprint, jwk: holderJWK}, nil
}

// checkSDAlg refuses an _sd_alg other than sha-256, the only digest
// algorithm the disclosure handling computes. Absent means sha-256.
func checkSDAlg(claims map[string]interface{}) error {
	if sdAlg, present := claims["_sd_alg"]; present && sdAlg != "sha-256" {
		return newError(
			"invalid_mandate_claims",
			fmt.Sprintf("_sd_alg %v is not supported; only sha-256 is", sdAlg),
		)
	}
	return nil
}

// validateOptions checks the options that must be set before any input is
// read, so a missing pin fails before network or cryptographic work.
func validateOptions(options VerifyMandateOptions) error {
	if options.ExpectedNonce == "" {
		return newOptionError(
			"ExpectedNonce is required: pass the nonce the merchant minted for this presentation",
		)
	}
	if options.ExpectedIssuer == "" {
		if len(options.TrustedIssuers) == 0 {
			return newOptionError(
				"ExpectedIssuer is required (or a non-empty TrustedIssuers list): a verifier accepts only configured issuers",
			)
		}
		if asJWKSConfigured(options) {
			return newOptionError(
				"ExpectedIssuer is required with TrustedIssuers when the AS JWKS is configured, so OID4Pay mandates route to the AS JWKS",
			)
		}
	}
	if options.JWKS != nil && options.JWKSURL != "" {
		return newOptionError("JWKS and JWKSURL are mutually exclusive: set one of them")
	}
	return nil
}

func iatTolerance(options VerifyMandateOptions) int {
	if options.IATToleranceSeconds == 0 {
		return DefaultIATToleranceSeconds
	}
	return options.IATToleranceSeconds
}

func expectedVCT(options VerifyMandateOptions) string {
	if options.ExpectedVCT == "" {
		return DefaultVCT
	}
	return options.ExpectedVCT
}

func validateIssuerClaims(
	claims map[string]interface{},
	options VerifyMandateOptions,
) (holderBinding, error) {
	expectedVersion := options.ExpectedOID4ACVersion
	if expectedVersion == "" {
		expectedVersion = DefaultOID4ACVersion
	}

	iss, ok := claims["iss"].(string)
	if !ok || iss == "" {
		return holderBinding{}, newError(
			"invalid_mandate_claims",
			"mandate iss missing or empty",
		)
	}
	if iss != options.ExpectedIssuer {
		return holderBinding{}, newError(
			"invalid_mandate_claims",
			fmt.Sprintf("mandate iss %q does not match expected %q", iss, options.ExpectedIssuer),
		)
	}
	if err := checkSDAlg(claims); err != nil {
		return holderBinding{}, err
	}
	if claims["vct"] != expectedVCT(options) {
		return holderBinding{}, newError(
			"invalid_mandate_claims",
			fmt.Sprintf("mandate vct %v does not match %s", claims["vct"], expectedVCT(options)),
		)
	}
	if claims["oid4ac_version"] != expectedVersion {
		return holderBinding{}, newError(
			"invalid_mandate_claims",
			fmt.Sprintf(
				"mandate oid4ac_version %v does not match %s",
				claims["oid4ac_version"], expectedVersion,
			),
		)
	}
	if err := validateTemporalClaims(claims, iatTolerance(options)); err != nil {
		return holderBinding{}, err
	}
	binding, err := resolveHolderBinding(claims, oid4payHolderKeys)
	if err != nil {
		return holderBinding{}, err
	}
	for _, field := range []string{"mandate_id", "agent_client_id", "sub"} {
		s, ok := claims[field].(string)
		if !ok || s == "" {
			return holderBinding{}, newError(
				"invalid_mandate_claims",
				fmt.Sprintf("mandate %s missing or empty", field),
			)
		}
	}
	return binding, nil
}

func checkAudience(claims map[string]interface{}, merchantAudience string) (string, error) {
	aud := claims["aud"]
	if s, ok := aud.(string); ok {
		if s != merchantAudience {
			return "", newError(
				"audience_mismatch",
				fmt.Sprintf(
					"mandate aud %q does not match request audience %q",
					s, merchantAudience,
				),
			)
		}
		return s, nil
	}
	if arr, ok := aud.([]interface{}); ok {
		for _, item := range arr {
			if item == merchantAudience {
				return merchantAudience, nil
			}
		}
		return "", newError(
			"audience_mismatch",
			fmt.Sprintf(
				"mandate aud %v does not include request audience %q",
				arr, merchantAudience,
			),
		)
	}
	return "", newError(
		"invalid_mandate_claims",
		fmt.Sprintf("mandate aud must be string or array of strings, got %T", aud),
	)
}

func checkTransactionPins(disclosed map[string]interface{}, options VerifyMandateOptions) error {
	if options.ExpectedAmountMinor != nil {
		actual, ok := numberToInt64(disclosed["amount_minor"])
		if !ok || actual != *options.ExpectedAmountMinor {
			return newError(
				"amount_mismatch",
				fmt.Sprintf(
					"amount_minor %v does not match expected %d",
					disclosed["amount_minor"], *options.ExpectedAmountMinor,
				),
			)
		}
	}
	if options.ExpectedCurrency != "" {
		if actual, ok := disclosed["currency"].(string); !ok || actual != options.ExpectedCurrency {
			return newError(
				"currency_mismatch",
				fmt.Sprintf(
					"currency %v does not match expected %q",
					disclosed["currency"], options.ExpectedCurrency,
				),
			)
		}
	}
	if options.ExpectedPayee != "" {
		if actual, ok := disclosed["merchant"].(string); !ok || actual != options.ExpectedPayee {
			return newError(
				"payee_mismatch",
				fmt.Sprintf(
					"merchant %v does not match expected payee %q",
					disclosed["merchant"], options.ExpectedPayee,
				),
			)
		}
	}
	return nil
}

// VerifyMandate verifies an SD-JWT VC mandate presentation.
//
// presentation is the compact SD-JWT VC + KB-JWT string the agent
// posted to the merchant. merchantAudience is the merchant's resource
// URL. options.ExpectedNonce and options.ExpectedIssuer are required (the
// trusted-issuer list stands in for ExpectedIssuer when no AS JWKS is
// configured); a call without them fails with invalid_options before any
// network or cryptographic work. Without TrustedIssuers only mandates of
// the OID4Pay AS are accepted; with TrustedIssuers, credentials of those
// issuers are accepted too and the result carries Profile to tell them
// apart.
func VerifyMandate(
	presentation string,
	merchantAudience string,
	options VerifyMandateOptions,
) (*VerifiedMandate, error) {
	return VerifyMandateContext(context.Background(), presentation, merchantAudience, options)
}

// VerifyMandateContext is the context-aware variant of VerifyMandate.
func VerifyMandateContext(
	ctx context.Context,
	presentation string,
	merchantAudience string,
	options VerifyMandateOptions,
) (*VerifiedMandate, error) {
	return observeVerify(options.Observer, VerifyMandateName, func() (*VerifiedMandate, error) {
		return verifyMandate(ctx, presentation, merchantAudience, options)
	})
}

func verifyMandate(
	ctx context.Context,
	presentation string,
	merchantAudience string,
	options VerifyMandateOptions,
) (*VerifiedMandate, error) {
	if err := validateOptions(options); err != nil {
		return nil, err
	}
	if presentation == "" {
		return nil, newError(
			"invalid_mandate_format",
			"presentation must be a non-empty string",
		)
	}
	if merchantAudience == "" {
		return nil, newError(
			"audience_mismatch",
			"merchantAudience must be a non-empty string",
		)
	}

	var trusted map[string]*resolvedTrustedIssuer
	if options.TrustedIssuers != nil {
		resolved, err := resolveTrustedIssuers(options)
		if err != nil {
			return nil, err
		}
		trusted = resolved
	}

	parsed, err := parsePresentation(presentation)
	if err != nil {
		return nil, err
	}
	var issuerClaims map[string]interface{}
	var entry *resolvedTrustedIssuer
	if trusted == nil {
		issuerClaims, err = verifyIssuerJWT(ctx, parsed.IssuerJWS, options)
	} else {
		issuerClaims, entry, err = verifyRoutedIssuerJWT(ctx, parsed.IssuerJWS, options, trusted)
	}
	if err != nil {
		return nil, err
	}

	var binding holderBinding
	var audience string
	if entry == nil {
		if binding, err = validateIssuerClaims(issuerClaims, options); err != nil {
			return nil, err
		}
		if audience, err = checkAudience(issuerClaims, merchantAudience); err != nil {
			return nil, err
		}
	} else {
		if binding, err = validateTrustedIssuerClaims(issuerClaims, entry, options); err != nil {
			return nil, err
		}
		if audience, err = checkCredentialAudience(issuerClaims, merchantAudience); err != nil {
			return nil, err
		}
	}
	disclosed, err := unfoldDisclosures(issuerClaims, parsed.Disclosures)
	if err != nil {
		return nil, err
	}
	if entry != nil {
		if err := validateTransactionClaims(disclosed); err != nil {
			return nil, err
		}
	}
	if options.ExpectedOfferDigest != "" {
		actual, _ := disclosed["offer_digest"].(string)
		if actual != options.ExpectedOfferDigest {
			return nil, newError(
				"offer_digest_mismatch",
				fmt.Sprintf(
					"disclosed offer_digest %q does not match expected %q",
					actual, options.ExpectedOfferDigest,
				),
			)
		}
	}
	if err := checkTransactionPins(disclosed, options); err != nil {
		return nil, err
	}
	sdHashInput, err := splitCompactWithoutKB(presentation)
	if err != nil {
		return nil, err
	}
	kbContext := kbJWTContext{
		ExpectedAud:         audience,
		ExpectedNonce:       options.ExpectedNonce,
		ExpectNonce:         true,
		HolderJKT:           binding.jkt,
		HolderJWK:           binding.jwk,
		SDHashInput:         sdHashInput,
		IATToleranceSeconds: options.IATToleranceSeconds,
	}
	// An OID4Pay mandate's KB-JWT is ML-DSA-65; a trusted issuer's holder
	// signs with that issuer's own algorithms (trusted_issuers.go).
	verifyKB := verifyKBJWT
	if entry != nil {
		verifyKB = verifyThirdPartyKBJWT
	}
	if err := verifyKB(parsed.KBJWT, kbContext); err != nil {
		return nil, err
	}

	verifiedAt := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	profile := ProfileOID4AC
	identity := issuerClaims
	if entry != nil {
		profile = ProfileTrustedIssuer
		identity = disclosed
	}
	mandateID, _ := identity["mandate_id"].(string)
	agentClientID, _ := identity["agent_client_id"].(string)
	principalID, _ := identity["sub"].(string)
	issuer, _ := issuerClaims["iss"].(string)
	vct, _ := issuerClaims["vct"].(string)
	iat, _ := numberToInt64(issuerClaims["iat"])
	exp, _ := numberToInt64(issuerClaims["exp"])

	var amountMinor *int64
	if v, ok := numberToInt64(disclosed["amount_minor"]); ok {
		amountMinor = &v
	}
	var currency *string
	if v, ok := disclosed["currency"].(string); ok {
		currency = &v
	}
	var merchant *string
	if v, ok := disclosed["merchant"].(string); ok {
		merchant = &v
	}
	var offerDigest *string
	if v, ok := disclosed["offer_digest"].(string); ok {
		offerDigest = &v
	}
	var lineItems []interface{}
	if v, ok := disclosed["line_items"].([]interface{}); ok {
		lineItems = v
	}

	return &VerifiedMandate{
		MandateID:        mandateID,
		AgentClientID:    agentClientID,
		PrincipalID:      principalID,
		AmountMinor:      amountMinor,
		Currency:         currency,
		Merchant:         merchant,
		LineItems:        lineItems,
		CnfJKT:           binding.jkt,
		AudienceResolved: audience,
		OfferDigest:      offerDigest,
		IssuedAt:         iat,
		ExpiresAt:        exp,
		VerifiedAt:       verifiedAt,
		IssuerClaims:     issuerClaims,
		DisclosedClaims:  disclosed,
		Profile:          profile,
		Issuer:           issuer,
		VCT:              vct,
	}, nil
}
