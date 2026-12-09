package oid4ac

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// OfferSignatureAlgAllowlist enumerates the only HTTP-Message-Signature
// algorithm names the SDK accepts: ml-dsa-65 and nothing else. An offer or
// catalog signed ed25519 or ecdsa-p256-sha256 is refused at the signature
// input (offer_alg_rejected).
var OfferSignatureAlgAllowlist = map[string]bool{
	MLDSA65HTTPSigAlg: true,
}

const (
	// DefaultOfferCreatedSkewSeconds is the tolerated forward clock
	// skew on the `created` parameter.
	DefaultOfferCreatedSkewSeconds = 60
	// MaxOfferSignatureLifetimeSeconds is the ceiling on `expires -
	// created` for a signed offer (and, by default, for a signature
	// verified by VerifyOffer).
	MaxOfferSignatureLifetimeSeconds = 300
)

// RequiredSigInputComponents are the components every offer signature
// MUST cover in its RFC 9421 signature base.
var RequiredSigInputComponents = []string{"@method", "@target-uri", "@authority"}

// OfferSignatureHeaders is the HTTP header set the merchant emits on
// a signed-offer response and the SDK verifier consumes.
type OfferSignatureHeaders struct {
	SignatureInput string
	Signature      string
	ContentDigest  string
	ContentType    string
	Method         string
	TargetURI      string
}

// VerifyOfferOptions configures a VerifyOffer call.
type VerifyOfferOptions struct {
	// ExpectedTargetURI pins the signed @target-uri byte-for-byte. It is
	// required: an empty value fails with invalid_options before any
	// cryptographic work, so a signature minted for one URL is never
	// accepted for another.
	ExpectedTargetURI string
	// Now overrides the wall clock used to check `expires` /
	// `created`. Pass a non-zero time to make a test deterministic.
	Now time.Time
	// CreatedSkewSeconds overrides the default forward skew window.
	CreatedSkewSeconds int
	// maxLifetimeSeconds is the ceiling on `expires - created`. Zero means
	// MaxOfferSignatureLifetimeSeconds (300). A catalog page may live
	// longer than a per-order offer, so VerifyCatalog sets its own ceiling.
	// It is not a public option: a caller cannot raise it.
	maxLifetimeSeconds int
	// Observer, when set, receives the verification hooks of this call.
	Observer Observer
}

// VerifiedOffer is the success result of VerifyOffer.
type VerifiedOffer struct {
	KeyID      string
	Alg        string
	Created    int64
	Expires    int64
	BodyDigest string
	Method     string
	TargetURI  string
	Authority  string
}

// CanonicalOfferDigest computes the canonical SHA-256 digest of an
// offer body. The canonical form is sorted-keys compact JSON; the
// digest is returned as unpadded base64url. This produces the digest
// the Authorization Server expects on the wire.
func CanonicalOfferDigest(offerBody interface{}) (string, error) {
	canonical, err := canonicalJSON(offerBody)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(canonical)
	return b64URLEncode(digest[:]), nil
}

func canonicalJSON(value interface{}) ([]byte, error) {
	// Marshal via reflective sort. encoding/json sorts maps by key
	// already; this branch also sorts nested arrays' object keys.
	switch v := value.(type) {
	case nil:
		return []byte("null"), nil
	case []interface{}:
		var parts []string
		for _, item := range v {
			raw, err := canonicalJSON(item)
			if err != nil {
				return nil, err
			}
			parts = append(parts, string(raw))
		}
		return []byte("[" + strings.Join(parts, ",") + "]"), nil
	case map[string]interface{}:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var parts []string
		for _, k := range keys {
			keyBytes, err := marshalCanonicalString(k)
			if err != nil {
				return nil, err
			}
			valBytes, err := canonicalJSON(v[k])
			if err != nil {
				return nil, err
			}
			parts = append(parts, string(keyBytes)+":"+string(valBytes))
		}
		return []byte("{" + strings.Join(parts, ",") + "}"), nil
	case string:
		return marshalCanonicalString(v)
	default:
		return json.Marshal(v)
	}
}

// marshalCanonicalString emits a JSON string in the canonical form:
// HTML-unsafe ASCII (<, >, &) and the line
// separators U+2028 and U+2029 stay raw. Go's encoding/json escapes all
// five by default, which would make a per-order offer title such as
// "Salt & Pepper" digest differently from the same body canonicalised by
// an implementation in another language.
func marshalCanonicalString(s string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	// encoding/json always escapes U+2028 and U+2029 (as the six bytes
	// \u2028 and \u2029). Walk the escapes so that an escaped backslash
	// followed by the text "u2028" is left alone.
	var res bytes.Buffer
	res.Grow(len(out))
	for i := 0; i < len(out); i++ {
		if out[i] != '\\' || i+1 >= len(out) {
			res.WriteByte(out[i])
			continue
		}
		if out[i+1] == 'u' && i+5 < len(out) {
			switch string(out[i+2 : i+6]) {
			case "2028":
				res.WriteString("\u2028")
				i += 5
				continue
			case "2029":
				res.WriteString("\u2029")
				i += 5
				continue
			}
		}
		res.WriteByte(out[i])
		res.WriteByte(out[i+1])
		i++
	}
	return res.Bytes(), nil
}

// parsedSignatureInput is the labelled output of parseSignatureInput.
type parsedSignatureInput struct {
	Label      string
	Components []string
	Params     map[string]string
}

func parseSignatureInput(header string) (*parsedSignatureInput, error) {
	if header == "" || !strings.Contains(header, "=") {
		return nil, newError(
			"offer_signature_malformed",
			"Signature-Input header is malformed",
		)
	}
	eq := strings.Index(header, "=")
	label := strings.TrimSpace(header[:eq])
	rhs := strings.TrimSpace(header[eq+1:])
	if label == "" || !strings.HasPrefix(rhs, "(") {
		return nil, newError(
			"offer_signature_malformed",
			"Signature-Input header missing '(' after label",
		)
	}
	close := strings.Index(rhs, ")")
	if close == -1 {
		return nil, newError(
			"offer_signature_malformed",
			"Signature-Input header missing ')' for covered components",
		)
	}
	componentsBlob := rhs[1:close]
	components := make([]string, 0)
	for _, item := range strings.Fields(componentsBlob) {
		clean := strings.Trim(item, "\"")
		if clean != "" {
			components = append(components, clean)
		}
	}
	paramsBlob := strings.TrimLeft(rhs[close+1:], ";")
	paramsBlob = strings.TrimSpace(paramsBlob)
	params := make(map[string]string)
	if paramsBlob != "" {
		for _, pair := range strings.Split(paramsBlob, ";") {
			pair = strings.TrimSpace(pair)
			if pair == "" || !strings.Contains(pair, "=") {
				continue
			}
			idx := strings.Index(pair, "=")
			key := strings.TrimSpace(pair[:idx])
			raw := strings.TrimSpace(pair[idx+1:])
			if len(raw) >= 2 && strings.HasPrefix(raw, "\"") && strings.HasSuffix(raw, "\"") {
				raw = raw[1 : len(raw)-1]
			}
			params[key] = raw
		}
	}
	return &parsedSignatureInput{Label: label, Components: components, Params: params}, nil
}

func parseSignatureHeader(header, label string) ([]byte, error) {
	prefix := label + "=:"
	if !strings.HasPrefix(header, prefix) || !strings.HasSuffix(header, ":") {
		return nil, newError(
			"offer_signature_malformed",
			fmt.Sprintf("Signature header does not match expected shape %s=:<base64>:", label),
		)
	}
	blob := header[len(prefix) : len(header)-1]
	sig, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		return nil, newError(
			"offer_signature_malformed",
			fmt.Sprintf("Signature header base64 decode failed: %v", err),
		)
	}
	return sig, nil
}

func parseContentDigest(header string) ([]byte, error) {
	if header == "" {
		return nil, newError(
			"offer_signature_malformed",
			"Content-Digest header missing",
		)
	}
	for _, piece := range strings.Split(header, ",") {
		piece = strings.TrimSpace(piece)
		if strings.HasPrefix(piece, "sha-256=:") && strings.HasSuffix(piece, ":") {
			blob := piece[len("sha-256=:") : len(piece)-1]
			digest, err := base64.StdEncoding.DecodeString(blob)
			if err != nil {
				return nil, newError(
					"offer_signature_malformed",
					fmt.Sprintf("Content-Digest sha-256 base64 decode failed: %v", err),
				)
			}
			return digest, nil
		}
	}
	return nil, newError(
		"offer_signature_malformed",
		"Content-Digest header does not contain a sha-256 entry",
	)
}

func normaliseAuthority(targetURI string) (string, error) {
	parsed, err := url.Parse(targetURI)
	if err != nil {
		return "", newError(
			"offer_signature_malformed",
			fmt.Sprintf("targetURI parse failed: %v", err),
		)
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return "", newError(
			"offer_signature_malformed",
			fmt.Sprintf("targetURI must be an absolute http(s) URL, got %s", targetURI),
		)
	}
	authority := strings.ToLower(parsed.Host)
	if parsed.Scheme == "https" && strings.HasSuffix(authority, ":443") {
		authority = strings.TrimSuffix(authority, ":443")
	} else if parsed.Scheme == "http" && strings.HasSuffix(authority, ":80") {
		authority = strings.TrimSuffix(authority, ":80")
	}
	return authority, nil
}

type signatureBaseArgs struct {
	Components          []string
	Params              map[string]string
	Method              string
	TargetURI           string
	ContentType         string
	ContentDigestHeader string
}

func buildSignatureBase(args signatureBaseArgs) ([]byte, error) {
	authority, err := normaliseAuthority(args.TargetURI)
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, component := range args.Components {
		name := strings.ToLower(component)
		switch name {
		case "@method":
			lines = append(lines, fmt.Sprintf(`"@method": %s`, strings.ToUpper(args.Method)))
		case "@target-uri":
			lines = append(lines, fmt.Sprintf(`"@target-uri": %s`, args.TargetURI))
		case "@authority":
			lines = append(lines, fmt.Sprintf(`"@authority": %s`, authority))
		case "content-type":
			lines = append(lines, fmt.Sprintf(`"content-type": %s`, args.ContentType))
		case "content-digest":
			lines = append(lines, fmt.Sprintf(`"content-digest": %s`, args.ContentDigestHeader))
		default:
			return nil, newError(
				"offer_signature_malformed",
				fmt.Sprintf("signature input names an unsupported component %s", component),
			)
		}
	}
	var componentsSerialised []string
	for _, c := range args.Components {
		componentsSerialised = append(componentsSerialised, fmt.Sprintf("%q", c))
	}
	var paramPieces []string
	for k, v := range args.Params {
		if k == "created" || k == "expires" {
			paramPieces = append(paramPieces, fmt.Sprintf("%s=%s", k, v))
		} else {
			paramPieces = append(paramPieces, fmt.Sprintf("%s=%q", k, v))
		}
	}
	// Iteration order of a Go map is random; the verifier must use
	// the same byte ordering the signer used, so sort the keys.
	sort.Strings(paramPieces)
	// Sorting the entire slice by composed string is non-ideal because
	// it puts "alg=" before "created=" etc. The signer in this SDK
	// emits params in a fixed order (keyid, created, expires, alg,
	// nonce, ...), but the verifier needs to recover that order. Use
	// the canonical parameter order the signer emits:
	canonicalOrder := []string{"keyid", "created", "expires", "alg", "nonce", "tag"}
	paramPiecesOrdered := orderedParamPieces(args.Params, canonicalOrder)
	sigParams := "(" + strings.Join(componentsSerialised, " ") + ")"
	if len(paramPiecesOrdered) > 0 {
		sigParams = sigParams + ";" + strings.Join(paramPiecesOrdered, ";")
	}
	lines = append(lines, fmt.Sprintf(`"@signature-params": %s`, sigParams))
	return []byte(strings.Join(lines, "\n")), nil
}

func orderedParamPieces(params map[string]string, order []string) []string {
	seen := make(map[string]bool)
	var pieces []string
	for _, k := range order {
		if v, ok := params[k]; ok {
			if k == "created" || k == "expires" {
				pieces = append(pieces, fmt.Sprintf("%s=%s", k, v))
			} else {
				pieces = append(pieces, fmt.Sprintf("%s=%q", k, v))
			}
			seen[k] = true
		}
	}
	// Append any extra params (sorted) the canonical list did not cover.
	var extra []string
	for k := range params {
		if !seen[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	for _, k := range extra {
		v := params[k]
		if k == "created" || k == "expires" {
			pieces = append(pieces, fmt.Sprintf("%s=%s", k, v))
		} else {
			pieces = append(pieces, fmt.Sprintf("%s=%q", k, v))
		}
	}
	return pieces
}

// isSigningMember reports whether a JWKS member may verify a signature: a
// member whose use is not "sig", or whose key_ops leave out "verify", is
// passed over.
func isSigningMember(key JSONWebKey) bool {
	if use, ok := key["use"].(string); ok && use != "sig" {
		return false
	}
	if ops, ok := key["key_ops"].([]interface{}); ok {
		for _, op := range ops {
			if op == "verify" {
				return true
			}
		}
		return false
	}
	return true
}

// resolveOfferKey resolves the keyid to the merchant's ML-DSA-65 public key.
//
// A JWKS may carry other keys (an X25519 use "enc" key, a key kept for another
// protocol), so the set is parsed by skipping: members with another kid, and
// members whose use or key_ops rule out verifying, are passed over. Only the
// key the keyid names is judged, and it must be an AKP key with JOSE alg
// ML-DSA-65; an OKP (Ed25519) or EC (P-256) key under that kid is refused
// with offer_alg_mismatch. The JOSE name (ML-DSA-65) and the RFC 9421 name
// (ml-dsa-65) do not stand in for each other.
func resolveOfferKey(jwks *JWKSet, keyid string) (*mldsa.PublicKey, error) {
	var named, signing []JSONWebKey
	if jwks != nil {
		for _, k := range jwks.Keys {
			if k["kid"] != keyid {
				continue
			}
			named = append(named, k)
			if isSigningMember(k) {
				signing = append(signing, k)
			}
		}
	}
	if len(signing) == 0 {
		msg := fmt.Sprintf("merchant JWKS does not contain a key with kid=%q", keyid)
		if len(named) > 0 {
			msg = fmt.Sprintf("merchant JWKS key kid=%q is not a signing key", keyid)
		}
		return nil, newError("offer_keyid_unknown", msg)
	}
	jwk := signing[0]
	for _, k := range signing {
		if k["kty"] == AKP {
			jwk = k
			break
		}
	}
	if jwk["kty"] != AKP {
		return nil, newError("offer_alg_mismatch", fmt.Sprintf(
			"JWK kid=%q is kty=%s; only %s %s keys verify signed offers",
			keyid, jsonish(jwk["kty"]), AKP, MLDSA65))
	}
	if jwk["alg"] != MLDSA65 {
		return nil, newError("offer_alg_mismatch", fmt.Sprintf(
			"JWK kid=%q alg=%s does not match the signature alg %q; the JWK must say %q",
			keyid, jsonish(jwk["alg"]), MLDSA65HTTPSigAlg, MLDSA65))
	}
	pub, err := MLDSA65PublicKeyFromJWK(jwk)
	if err != nil {
		return nil, newError("offer_signature_invalid",
			fmt.Sprintf("ML-DSA-65 public key import failed: %v", err))
	}
	return pub, nil
}

// VerifyOffer verifies an RFC 9421 HTTP Message Signature attached to
// a schema.org Offer JSON-LD body. options.ExpectedTargetURI is required.
func VerifyOffer(
	offerBody interface{},
	headers OfferSignatureHeaders,
	merchantJWKS *JWKSet,
	options VerifyOfferOptions,
) (*VerifiedOffer, error) {
	return observeVerify(options.Observer, VerifyOfferName, func() (*VerifiedOffer, error) {
		if options.ExpectedTargetURI == "" {
			return nil, newOptionError(
				"ExpectedTargetURI is required: pass the URL the offer was requested from",
			)
		}
		return verifyOffer(offerBody, headers, func() (*JWKSet, error) {
			return merchantJWKS, nil
		}, options)
	})
}

// jwksLoader resolves the merchant JWKS on first need. verifyOffer calls
// it after the Signature-Input parse, the algorithm gate and the other
// header checks, so a signature refused on its face costs no network
// call. An error it returns is passed to the caller unchanged.
type jwksLoader func() (*JWKSet, error)

func verifyOffer(
	offerBody interface{},
	headers OfferSignatureHeaders,
	loadJWKS jwksLoader,
	options VerifyOfferOptions,
) (*VerifiedOffer, error) {
	parsed, err := parseSignatureInput(headers.SignatureInput)
	if err != nil {
		return nil, err
	}
	for _, required := range []string{"created", "expires", "keyid", "alg", "nonce"} {
		if _, ok := parsed.Params[required]; !ok {
			return nil, newError(
				"offer_signature_malformed",
				fmt.Sprintf("Signature-Input missing required parameter %s", required),
			)
		}
	}
	created, err := strconv.ParseInt(parsed.Params["created"], 10, 64)
	if err != nil {
		return nil, newError(
			"offer_signature_malformed",
			fmt.Sprintf("created must be an integer: %v", err),
		)
	}
	expires, err := strconv.ParseInt(parsed.Params["expires"], 10, 64)
	if err != nil {
		return nil, newError(
			"offer_signature_malformed",
			fmt.Sprintf("expires must be an integer: %v", err),
		)
	}
	if parsed.Params["nonce"] == "" {
		return nil, newError(
			"offer_signature_malformed",
			"Signature-Input nonce parameter must not be empty",
		)
	}
	if created < 0 || expires < 0 || expires < created {
		return nil, newError(
			"offer_signature_malformed",
			fmt.Sprintf("created=%d and expires=%d are not a valid time window", created, expires),
		)
	}
	maxLifetime := int64(options.maxLifetimeSeconds)
	if maxLifetime <= 0 {
		maxLifetime = MaxOfferSignatureLifetimeSeconds
	}
	if expires-created > maxLifetime {
		return nil, newError(
			"offer_signature_lifetime_exceeded",
			fmt.Sprintf(
				"offer signature lives %ds (created=%d expires=%d); the ceiling is %ds",
				expires-created, created, expires, maxLifetime,
			),
		)
	}
	alg := parsed.Params["alg"]
	if !OfferSignatureAlgAllowlist[alg] {
		return nil, newError(
			"offer_alg_rejected",
			fmt.Sprintf(
				"alg %q is not in the signed-offer algorithm whitelist; OID4Pay offers are signed with %s only",
				alg, MLDSA65HTTPSigAlg,
			),
		)
	}
	skew := options.CreatedSkewSeconds
	if skew == 0 {
		skew = DefaultOfferCreatedSkewSeconds
	}
	var nowUnix int64
	if !options.Now.IsZero() {
		nowUnix = options.Now.Unix()
	} else {
		nowUnix = time.Now().Unix()
	}
	if expires <= nowUnix {
		return nil, newError(
			"offer_signature_expired",
			fmt.Sprintf("offer signature expired at %d (now=%d)", expires, nowUnix),
		)
	}
	if created > nowUnix+int64(skew) {
		return nil, newError(
			"offer_signature_created_in_future",
			fmt.Sprintf(
				"offer signature created at %d which is more than %ds ahead of now=%d",
				created, skew, nowUnix,
			),
		)
	}

	componentSet := make(map[string]bool, len(parsed.Components))
	for _, c := range parsed.Components {
		componentSet[strings.ToLower(c)] = true
	}
	for _, required := range RequiredSigInputComponents {
		if !componentSet[required] {
			return nil, newError(
				"offer_signature_malformed",
				fmt.Sprintf("signature input is missing required component %s", required),
			)
		}
	}
	if !componentSet["content-digest"] || !componentSet["content-type"] {
		return nil, newError(
			"offer_signature_malformed",
			"signature input must cover content-digest and content-type",
		)
	}

	expectedDigest, err := parseContentDigest(headers.ContentDigest)
	if err != nil {
		return nil, err
	}
	canonical, err := canonicalJSON(offerBody)
	if err != nil {
		return nil, newError(
			"offer_signature_malformed",
			fmt.Sprintf("offer body canonicalisation failed: %v", err),
		)
	}
	computed := sha256.Sum256(canonical)
	if !bytes.Equal(expectedDigest, computed[:]) {
		return nil, newError(
			"offer_body_digest_mismatch",
			"Content-Digest header does not match the offer body's canonical SHA-256",
		)
	}

	// VerifyCatalog calls verifyOffer without a pin: the catalog URL is
	// part of the signed body.
	if options.ExpectedTargetURI != "" && options.ExpectedTargetURI != headers.TargetURI {
		return nil, newError(
			"offer_target_uri_mismatch",
			fmt.Sprintf(
				"signature target_uri %q does not match expected %q",
				headers.TargetURI, options.ExpectedTargetURI,
			),
		)
	}

	keyid := parsed.Params["keyid"]
	merchantJWKS, err := loadJWKS()
	if err != nil {
		return nil, err
	}
	pub, err := resolveOfferKey(merchantJWKS, keyid)
	if err != nil {
		return nil, err
	}
	method := headers.Method
	if method == "" {
		method = "GET"
	}
	contentType := headers.ContentType
	if contentType == "" {
		contentType = "application/json"
	}
	signatureBase, err := buildSignatureBase(signatureBaseArgs{
		Components:          parsed.Components,
		Params:              parsed.Params,
		Method:              method,
		TargetURI:           headers.TargetURI,
		ContentType:         contentType,
		ContentDigestHeader: headers.ContentDigest,
	})
	if err != nil {
		return nil, err
	}
	signature, err := parseSignatureHeader(headers.Signature, parsed.Label)
	if err != nil {
		return nil, err
	}
	if !verifyMLDSA65(pub, signatureBase, signature) {
		return nil, newError("offer_signature_invalid", "ML-DSA-65 signature did not verify")
	}

	authority, err := normaliseAuthority(headers.TargetURI)
	if err != nil {
		return nil, err
	}
	return &VerifiedOffer{
		KeyID:      keyid,
		Alg:        alg,
		Created:    created,
		Expires:    expires,
		BodyDigest: b64URLEncode(computed[:]),
		Method:     strings.ToUpper(method),
		TargetURI:  headers.TargetURI,
		Authority:  authority,
	}, nil
}

// SignOfferOptions configures SignOffer.
type SignOfferOptions struct {
	// Method is the HTTP method of the response's request. Empty means GET.
	Method string
	// TargetURI is the absolute https URL the offer is served from. It is
	// covered by the signature as @target-uri and @authority. Required.
	TargetURI string
	// ContentType is the response Content-Type. Empty means
	// application/json.
	ContentType string
	// KeyID names the signing key in the merchant JWKS. Required.
	KeyID string
	// SigningKey is the merchant's ML-DSA-65 key (MLDSA65KeyFromSeed or
	// MLDSA65KeyFromPrivateJWK). Required.
	SigningKey *mldsa.PrivateKey
	// Now overrides the wall clock; zero means time.Now().
	Now time.Time
	// TTL is the signature lifetime. Zero means 300s; the ceiling is 300s
	// and the floor one second.
	TTL time.Duration
}

// signedOfferComponents are the exact RFC 9421 components a signed offer
// covers: the contract pinned for per-order offers.
var signedOfferComponents = []string{
	"@method", "@target-uri", "@authority", "content-type", "content-digest",
}

// SignOffer signs an offer body with an RFC 9421 HTTP Message Signature
// (alg=ml-dsa-65, 3309 bytes), covering exactly @method, @target-uri, @authority,
// content-type and content-digest, with created, expires, a 16-byte
// nonce, keyid and alg parameters.
//
// body is any JSON document. SignOffer returns its canonical form (sorted
// keys, compact, the exact bytes VerifyOffer hashes) and the three headers
// the merchant sets on the response: Signature, Signature-Input and
// Content-Digest, plus the method, target URI and content type it signed.
// The merchant MUST send the returned canonical bytes as the response
// body; re-serialising the document changes the digest.
//
// The signature lives at most 300 seconds, so a per-order offer is signed
// again on every request rather than stored.
func SignOffer(body []byte, opt SignOfferOptions) ([]byte, OfferSignatureHeaders, error) {
	var zero OfferSignatureHeaders
	if opt.KeyID == "" {
		return nil, zero, fmt.Errorf("SignOffer: KeyID is required")
	}
	if !isMLDSA65(opt.SigningKey) {
		return nil, zero, fmt.Errorf("SignOffer: SigningKey must be an ML-DSA-65 key")
	}
	if opt.TargetURI == "" {
		return nil, zero, fmt.Errorf("SignOffer: TargetURI is required")
	}
	if _, err := normaliseAuthority(opt.TargetURI); err != nil {
		return nil, zero, fmt.Errorf("SignOffer: %w", err)
	}
	ttl := opt.TTL
	if ttl == 0 {
		ttl = MaxOfferSignatureLifetimeSeconds * time.Second
	}
	if ttl < time.Second {
		return nil, zero, fmt.Errorf("SignOffer: TTL must be at least one second, got %s", ttl)
	}
	if ttl > MaxOfferSignatureLifetimeSeconds*time.Second {
		return nil, zero, fmt.Errorf(
			"SignOffer: TTL %s exceeds the %ds ceiling", ttl, MaxOfferSignatureLifetimeSeconds,
		)
	}
	method := strings.ToUpper(opt.Method)
	if method == "" {
		method = "GET"
	}
	contentType := opt.ContentType
	if contentType == "" {
		contentType = "application/json"
	}

	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var doc interface{}
	if err := dec.Decode(&doc); err != nil {
		return nil, zero, fmt.Errorf("SignOffer: body is not valid JSON: %w", err)
	}
	if dec.More() {
		return nil, zero, fmt.Errorf("SignOffer: body holds more than one JSON value")
	}
	canonical, err := canonicalJSON(doc)
	if err != nil {
		return nil, zero, fmt.Errorf("SignOffer: canonicalisation failed: %w", err)
	}
	digest := sha256.Sum256(canonical)
	contentDigest := "sha-256=:" + base64.StdEncoding.EncodeToString(digest[:]) + ":"

	now := opt.Now
	if now.IsZero() {
		now = time.Now()
	}
	created := now.Unix()
	expires := created + int64(ttl/time.Second)
	nonceRaw := make([]byte, 16)
	if _, err := rand.Read(nonceRaw); err != nil {
		return nil, zero, fmt.Errorf("SignOffer: nonce generation failed: %w", err)
	}
	nonce := b64URLEncode(nonceRaw)

	params := map[string]string{
		"keyid":   opt.KeyID,
		"created": strconv.FormatInt(created, 10),
		"expires": strconv.FormatInt(expires, 10),
		"alg":     MLDSA65HTTPSigAlg,
		"nonce":   nonce,
	}
	base, err := buildSignatureBase(signatureBaseArgs{
		Components:          signedOfferComponents,
		Params:              params,
		Method:              method,
		TargetURI:           opt.TargetURI,
		ContentType:         contentType,
		ContentDigestHeader: contentDigest,
	})
	if err != nil {
		return nil, zero, fmt.Errorf("SignOffer: %w", err)
	}
	sig, err := signMLDSA65(opt.SigningKey, base)
	if err != nil {
		return nil, zero, fmt.Errorf("SignOffer: %w", err)
	}
	quoted := make([]string, len(signedOfferComponents))
	for i, c := range signedOfferComponents {
		quoted[i] = fmt.Sprintf("%q", c)
	}
	const label = "sig1"
	sigInput := fmt.Sprintf(
		"%s=(%s);keyid=%q;created=%d;expires=%d;alg=%q;nonce=%q",
		label, strings.Join(quoted, " "), opt.KeyID, created, expires, MLDSA65HTTPSigAlg, nonce,
	)
	return canonical, OfferSignatureHeaders{
		SignatureInput: sigInput,
		Signature:      label + "=:" + base64.StdEncoding.EncodeToString(sig) + ":",
		ContentDigest:  contentDigest,
		ContentType:    contentType,
		Method:         method,
		TargetURI:      opt.TargetURI,
	}, nil
}
