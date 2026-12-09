package oid4ac

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"
)

const (
	DefaultASIssuer         = "https://as.oid4pay.com"
	DefaultMerchantAudience = "https://shop.example.com"
	DefaultPrincipalID      = "test-principal-default"
	DefaultAgentClientID    = "test-agent-client"
)

func defaultOfferBody() map[string]interface{} {
	return map[string]interface{}{
		"@context":      "https://schema.org",
		"@type":         "Offer",
		"merchant":      "https://shop.example.com",
		"price":         "25.99",
		"priceCurrency": "EUR",
		"itemOffered": map[string]interface{}{
			"@type": "Product",
			"sku":   "demo-tote",
			"name":  "Cotton Tote Bag",
		},
	}
}

// -------------------------------------------------------------------------
// Key helpers
// -------------------------------------------------------------------------

// mlKey is an ML-DSA-65 key: what the AS, a holder and a merchant sign with.
type mlKey struct {
	kid       string
	private   *mldsa.PrivateKey
	publicJWK JSONWebKey
}

func makeMLKey(t *testing.T, kid string) *mlKey {
	t.Helper()
	priv, err := GenerateMLDSA65Key()
	if err != nil {
		t.Fatalf("ml-dsa-65 generate: %v", err)
	}
	if kid == "" {
		kid = randomHex(8)
	}
	jwk := MLDSA65PublicJWK(priv.PublicKey(), kid, "sig")
	return &mlKey{kid: kid, private: priv, publicJWK: jwk}
}

// signMLDSAJWT signs a compact JWS with ML-DSA-65; the header must say so.
func signMLDSAJWT(t *testing.T, header, payload map[string]interface{}, priv *mldsa.PrivateKey) string {
	t.Helper()
	headerBytes, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("header marshal: %v", err)
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("payload marshal: %v", err)
	}
	jws, err := SignCompactJWS(headerBytes, payloadBytes, priv)
	if err != nil {
		t.Fatalf("ml-dsa-65 sign: %v", err)
	}
	return jws
}

// fixtureThumbprint is the RFC 7638 thumbprint of any key a fixture binds:
// AKP under ML-DSA-65, OKP or EC under the classical rule.
func fixtureThumbprint(t *testing.T, jwk JSONWebKey) string {
	t.Helper()
	var tp string
	var err error
	if jwk["kty"] == AKP {
		tp, err = MLDSA65Thumbprint(jwk)
	} else {
		tp, err = jktThumbprint(jwk)
	}
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}
	return tp
}

// edKey is a classical Ed25519 key: OID4Pay refuses it, and a trusted
// issuer may sign with it.
type edKey struct {
	kid       string
	publicKey ed25519.PublicKey
	private   ed25519.PrivateKey
	publicJWK JSONWebKey
}

func makeEdKey(t *testing.T, kid string) *edKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 generate: %v", err)
	}
	if kid == "" {
		kid = randomHex(8)
	}
	publicJWK := JSONWebKey{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   base64.RawURLEncoding.EncodeToString(pub),
		"kid": kid,
		"use": "sig",
		"alg": "EdDSA",
	}
	return &edKey{kid: kid, publicKey: pub, private: priv, publicJWK: publicJWK}
}

type p256Key struct {
	kid       string
	private   *ecdsa.PrivateKey
	publicJWK JSONWebKey
}

func makeP256Key(t *testing.T, kid string) *p256Key {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("p256 generate: %v", err)
	}
	if kid == "" {
		kid = randomHex(8)
	}
	// Uncompressed point: 0x04 || X (32 bytes) || Y (32 bytes).
	point, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("p256 public bytes: %v", err)
	}
	x32 := point[1:33]
	y32 := point[33:65]
	publicJWK := JSONWebKey{
		"kty": "EC",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(x32),
		"y":   base64.RawURLEncoding.EncodeToString(y32),
		"kid": kid,
		"use": "sig",
		"alg": "ecdsa-p256-sha256",
	}
	return &p256Key{kid: kid, private: priv, publicJWK: publicJWK}
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// -------------------------------------------------------------------------
// SD-JWT VC issuance helpers (test-side fixtures).
// -------------------------------------------------------------------------

func makePropertyDisclosure(t *testing.T, key string, value interface{}) (string, string) {
	t.Helper()
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		t.Fatalf("rand salt: %v", err)
	}
	saltStr := base64.RawURLEncoding.EncodeToString(salt)
	saltJSON, _ := json.Marshal(saltStr)
	keyJSON, _ := json.Marshal(key)
	valueJSON, _ := json.Marshal(value)
	payload := fmt.Sprintf("[%s, %s, %s]", saltJSON, keyJSON, valueJSON)
	disclosure := base64.RawURLEncoding.EncodeToString([]byte(payload))
	digest := sha256.Sum256([]byte(disclosure))
	return disclosure, base64.RawURLEncoding.EncodeToString(digest[:])
}

func makeArrayElementDisclosure(t *testing.T, value interface{}) (string, string) {
	t.Helper()
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		t.Fatalf("rand salt: %v", err)
	}
	saltStr := base64.RawURLEncoding.EncodeToString(salt)
	saltJSON, _ := json.Marshal(saltStr)
	valueJSON, _ := json.Marshal(value)
	payload := fmt.Sprintf("[%s, %s]", saltJSON, valueJSON)
	disclosure := base64.RawURLEncoding.EncodeToString([]byte(payload))
	digest := sha256.Sum256([]byte(disclosure))
	return disclosure, base64.RawURLEncoding.EncodeToString(digest[:])
}

type issueOptions struct {
	asKey     *mlKey
	holderKey *mlKey
	// edASKey, when set, signs the issuer JWT with EdDSA instead of asKey:
	// a mandate signed with EdDSA, which the verifier refuses.
	edASKey          *edKey
	merchantAudience interface{} // string or []string
	mandateID        string
	issuedAt         int64
	expiresAt        int64
	offerDigest      *string
	amountMinor      int64
	currency         string
	merchant         string
	lineItems        []interface{}
	issuerURL        string
	// nbf, when non-nil, sets the mandate "nbf" claim to *nbf. The
	// default (nil) preserves the historical behaviour of stamping
	// nbf=iat. Used by the nbf-enforcement tests.
	nbf *int64
	// nbfRaw, when non-nil, sets the mandate "nbf" claim to the given
	// JSON-encodable value (e.g., a string) so the verifier exercise
	// the "non-integer when present" branch. nbfRaw takes precedence
	// over nbf.
	nbfRaw interface{}
	// nbfNull, when true, sets the mandate "nbf" claim to the JSON
	// null literal (semantically equivalent to "claim absent" per RFC
	// 7519 sec 4.1.5; the verifier branch is `present && nbfRaw !=
	// nil`). Test ergonomics: lets a test express "explicit nbf=null"
	// without rebuilding the presentation by hand. Takes
	// precedence over nbf and nbfRaw.
	nbfNull bool
	// typ sets the issuer JWT header typ; defaults to MandateTyp.
	typ string
	// sdAlg, when non-nil, replaces the default "sha-256" _sd_alg claim.
	sdAlg interface{}
	// cnf replaces the default {"jkt": <holder thumbprint>} binding
	// verbatim.
	cnf map[string]interface{}
	// holderJWK, when set, is the key whose thumbprint the default cnf
	// carries (a classical holder the verifier must refuse); holderKey may
	// then be nil.
	holderJWK JSONWebKey
}

func issueMandateFixture(t *testing.T, opts issueOptions) (compact string, claims map[string]interface{}, mandateID string) {
	t.Helper()
	now := time.Now().Unix()
	if opts.issuedAt == 0 {
		opts.issuedAt = now
	}
	if opts.expiresAt == 0 {
		opts.expiresAt = opts.issuedAt + 86400
	}
	if opts.mandateID == "" {
		opts.mandateID = "mandate-" + randomHex(8)
	}
	if opts.amountMinor == 0 {
		opts.amountMinor = 2599
	}
	if opts.currency == "" {
		opts.currency = "EUR"
	}
	if opts.merchant == "" {
		opts.merchant = "https://shop.example.com"
	}
	if opts.lineItems == nil {
		opts.lineItems = []interface{}{
			map[string]interface{}{
				"sku":          "demo-tote",
				"qty":          float64(1),
				"amount_minor": float64(opts.amountMinor),
			},
		}
	}
	if opts.merchantAudience == nil {
		opts.merchantAudience = DefaultMerchantAudience
	}
	if opts.issuerURL == "" {
		opts.issuerURL = DefaultASIssuer
	}

	var sdDigests []string
	disclosures := make(map[string]string)
	d, h := makePropertyDisclosure(t, "amount_minor", opts.amountMinor)
	disclosures["amount_minor"] = d
	sdDigests = append(sdDigests, h)
	d, h = makePropertyDisclosure(t, "currency", opts.currency)
	disclosures["currency"] = d
	sdDigests = append(sdDigests, h)
	d, h = makePropertyDisclosure(t, "merchant", opts.merchant)
	disclosures["merchant"] = d
	sdDigests = append(sdDigests, h)
	if opts.offerDigest != nil {
		d, h = makePropertyDisclosure(t, "offer_digest", *opts.offerDigest)
		disclosures["offer_digest"] = d
		sdDigests = append(sdDigests, h)
	}
	var lineItemPlaceholders []map[string]string
	for idx, element := range opts.lineItems {
		d2, h2 := makeArrayElementDisclosure(t, element)
		disclosures[fmt.Sprintf("line_items[%d]", idx)] = d2
		lineItemPlaceholders = append(lineItemPlaceholders, map[string]string{"...": h2})
	}

	cnfClaim := opts.cnf
	if cnfClaim == nil {
		holderJWK := opts.holderJWK
		if holderJWK == nil {
			holderJWK = opts.holderKey.publicJWK
		}
		cnfClaim = map[string]interface{}{"jkt": fixtureThumbprint(t, holderJWK)}
	}
	if opts.typ == "" {
		opts.typ = MandateTyp
	}
	// nbf claim resolution. Precedence (highest first):
	//   1. opts.nbfNull -> explicit JSON null literal
	//      (RFC 7519 sec 4.1.5: "claim absent" sentinel; verifier
	//      branch `present && nbfRaw != nil` treats this as absent).
	//   2. opts.nbfRaw -> arbitrary JSON-encodable value (used by the
	//      "non-integer when present" test).
	//   3. opts.nbf -> integer override.
	//   4. default -> nbf=iat (matches the AS issuer behaviour).
	var nbfClaim interface{} = opts.issuedAt
	switch {
	case opts.nbfNull:
		nbfClaim = nil
	case opts.nbfRaw != nil:
		nbfClaim = opts.nbfRaw
	case opts.nbf != nil:
		nbfClaim = *opts.nbf
	}
	payload := map[string]interface{}{
		"vct":             DefaultVCT,
		"iss":             opts.issuerURL,
		"sub":             DefaultPrincipalID,
		"aud":             opts.merchantAudience,
		"iat":             opts.issuedAt,
		"nbf":             nbfClaim,
		"exp":             opts.expiresAt,
		"mandate_id":      opts.mandateID,
		"agent_client_id": DefaultAgentClientID,
		"oid4ac_version":  DefaultOID4ACVersion,
		"cnf":             cnfClaim,
		"_sd_alg":         "sha-256",
	}
	if opts.sdAlg != nil {
		payload["_sd_alg"] = opts.sdAlg
	}
	if len(sdDigests) > 0 {
		sorted := make([]string, len(sdDigests))
		copy(sorted, sdDigests)
		sort.Strings(sorted)
		anyList := make([]interface{}, len(sorted))
		for i, s := range sorted {
			anyList[i] = s
		}
		payload["_sd"] = anyList
	}
	if len(lineItemPlaceholders) > 0 {
		anyList := make([]interface{}, len(lineItemPlaceholders))
		for i, p := range lineItemPlaceholders {
			anyList[i] = p
		}
		payload["line_items"] = anyList
	}

	var jws string
	if opts.edASKey != nil {
		header := map[string]interface{}{"typ": opts.typ, "alg": AlgEdDSA, "kid": opts.edASKey.kid}
		jws = signEd25519JWT(t, header, payload, opts.edASKey.private)
	} else {
		header := map[string]interface{}{"typ": opts.typ, "alg": MandateAlg, "kid": opts.asKey.kid}
		jws = signMLDSAJWT(t, header, payload, opts.asKey.private)
	}
	out := jws + "~"
	// Preserve insertion order: deterministic order matters for hashing.
	keysOrder := []string{"amount_minor", "currency", "merchant"}
	if opts.offerDigest != nil {
		keysOrder = append(keysOrder, "offer_digest")
	}
	for i := range opts.lineItems {
		keysOrder = append(keysOrder, fmt.Sprintf("line_items[%d]", i))
	}
	for _, k := range keysOrder {
		out += disclosures[k] + "~"
	}
	return out, payload, opts.mandateID
}

// signES256JWT signs a compact JWS with ES256: the signature is the raw
// 64-byte r || s form JWS requires.
func signES256JWT(t *testing.T, header, payload map[string]interface{}, priv *ecdsa.PrivateKey) string {
	t.Helper()
	headerBytes, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("header marshal: %v", err)
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("payload marshal: %v", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(headerBytes) + "." +
		base64.RawURLEncoding.EncodeToString(payloadBytes)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("ecdsa sign: %v", err)
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(raw)
}

func signEd25519JWT(t *testing.T, header, payload map[string]interface{}, priv ed25519.PrivateKey) string {
	t.Helper()
	headerBytes, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("header marshal: %v", err)
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("payload marshal: %v", err)
	}
	hb := base64.RawURLEncoding.EncodeToString(headerBytes)
	pb := base64.RawURLEncoding.EncodeToString(payloadBytes)
	signingInput := hb + "." + pb
	sig := ed25519.Sign(priv, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

type kbOptions struct {
	sdJwtCompactWithoutKB string
	aud                   string
	nonce                 string
	holderKey             *mlKey
	iat                   int64
	// p256Holder, when set, signs the KB-JWT with ES256 instead of
	// holderKey; edHolder with EdDSA. An OID4Pay mandate refuses both.
	p256Holder *p256Key
	edHolder   *edKey
	// omitHeaderJWK leaves the holder JWK out of the header (cnf.jwk
	// binding).
	omitHeaderJWK bool
}

func mintKBJWT(t *testing.T, opts kbOptions) string {
	t.Helper()
	now := time.Now().Unix()
	if opts.iat == 0 {
		opts.iat = now
	}
	digest := sha256.Sum256([]byte(opts.sdJwtCompactWithoutKB))
	sdHash := base64.RawURLEncoding.EncodeToString(digest[:])
	header := map[string]interface{}{
		"typ": KBJWTTyp,
		"alg": MandateAlg,
	}
	payload := map[string]interface{}{
		"iat":     opts.iat,
		"aud":     opts.aud,
		"nonce":   opts.nonce,
		"sd_hash": sdHash,
	}
	if opts.p256Holder != nil {
		header["alg"] = AlgES256
		if !opts.omitHeaderJWK {
			header["jwk"] = opts.p256Holder.publicJWK
		}
		return signES256JWT(t, header, payload, opts.p256Holder.private)
	}
	if opts.edHolder != nil {
		header["alg"] = AlgEdDSA
		if !opts.omitHeaderJWK {
			header["jwk"] = opts.edHolder.publicJWK
		}
		return signEd25519JWT(t, header, payload, opts.edHolder.private)
	}
	if !opts.omitHeaderJWK {
		header["jwk"] = opts.holderKey.publicJWK
	}
	return signMLDSAJWT(t, header, payload, opts.holderKey.private)
}

type buildPresentationOptions struct {
	asKey            *mlKey
	holderKey        *mlKey
	nonce            string
	merchantAudience interface{}
	offerDigest      *string
	issuedAt         int64
	expiresAt        int64
	kbAudOverride    string
	// nbf, when non-nil, overrides the mandate "nbf" claim independently
	// of iat. See issueOptions.nbf.
	nbf *int64
	// nbfRaw, when non-nil, overrides the mandate "nbf" claim with a
	// non-integer JSON value. See issueOptions.nbfRaw.
	nbfRaw interface{}
	// nbfNull, when true, sets the mandate "nbf" claim to JSON null.
	// See issueOptions.nbfNull.
	nbfNull bool
	// typ sets the issuer JWT header typ; defaults to MandateTyp.
	typ string
	// sdAlg replaces the default "sha-256" _sd_alg claim when non-nil.
	sdAlg interface{}
}

func buildPresentation(t *testing.T, opts buildPresentationOptions) (presentation string, mandateID string) {
	t.Helper()
	if opts.merchantAudience == nil {
		opts.merchantAudience = DefaultMerchantAudience
	}
	compact, _, m := issueMandateFixture(t, issueOptions{
		asKey:            opts.asKey,
		holderKey:        opts.holderKey,
		merchantAudience: opts.merchantAudience,
		offerDigest:      opts.offerDigest,
		issuedAt:         opts.issuedAt,
		expiresAt:        opts.expiresAt,
		nbf:              opts.nbf,
		nbfRaw:           opts.nbfRaw,
		nbfNull:          opts.nbfNull,
		typ:              opts.typ,
		sdAlg:            opts.sdAlg,
	})
	aud := opts.kbAudOverride
	if aud == "" {
		switch v := opts.merchantAudience.(type) {
		case string:
			aud = v
		case []string:
			aud = v[0]
		case []interface{}:
			aud = v[0].(string)
		}
	}
	kb := mintKBJWT(t, kbOptions{
		sdJwtCompactWithoutKB: compact,
		aud:                   aud,
		nonce:                 opts.nonce,
		holderKey:             opts.holderKey,
		iat:                   opts.issuedAt,
	})
	return compact + kb, m
}

// -------------------------------------------------------------------------
// RFC 9421 signed-offer builders (test-side only).
// -------------------------------------------------------------------------

type signedOfferBundle struct {
	Body           interface{}
	SignatureInput string
	Signature      string
	ContentDigest  string
	ContentType    string
	Method         string
	TargetURI      string
	KeyID          string
	Alg            string
}

type signOfferOptions struct {
	targetURI   string
	method      string
	contentType string
	components  []string
	created     int64
	expires     int64
	nonce       string
	label       string
}

func defaultSignOptions(opts signOfferOptions) signOfferOptions {
	if opts.targetURI == "" {
		opts.targetURI = "https://shop.example.com/oid4ac/offer/demo-tote"
	}
	if opts.method == "" {
		opts.method = "GET"
	}
	if opts.contentType == "" {
		opts.contentType = "application/json"
	}
	if opts.components == nil {
		opts.components = []string{
			"@method",
			"@target-uri",
			"@authority",
			"content-type",
			"content-digest",
		}
	}
	if opts.created == 0 {
		opts.created = time.Now().Unix()
	}
	if opts.expires == 0 {
		opts.expires = opts.created + 60
	}
	if opts.nonce == "" {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			panic(err)
		}
		opts.nonce = base64.RawURLEncoding.EncodeToString(b)
	}
	if opts.label == "" {
		opts.label = "sig1"
	}
	return opts
}

func canonicalDigestForBody(body interface{}) string {
	c, _ := canonicalJSON(body)
	digest := sha256.Sum256(c)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(digest[:]) + ":"
}

func buildSignatureBaseForSigning(args signatureBaseArgs) []byte {
	out, _ := buildSignatureBase(args)
	return out
}

// signOfferWith builds an RFC 9421 signed offer under alg; sign signs the
// signature base.
func signOfferWith(t *testing.T, kid, alg string, sign func(base []byte) []byte, body interface{}, opts signOfferOptions) signedOfferBundle {
	t.Helper()
	opts = defaultSignOptions(opts)
	digestHeader := canonicalDigestForBody(body)
	componentsSerialised := make([]string, len(opts.components))
	for i, c := range opts.components {
		componentsSerialised[i] = fmt.Sprintf("%q", c)
	}
	paramsValue := fmt.Sprintf(
		"(%s);keyid=%q;created=%d;expires=%d;alg=%q;nonce=%q",
		strings.Join(componentsSerialised, " "),
		kid, opts.created, opts.expires, alg, opts.nonce,
	)
	base := buildSignatureBaseForSigning(signatureBaseArgs{
		Components: opts.components,
		Params: map[string]string{
			"keyid":   kid,
			"created": fmt.Sprintf("%d", opts.created),
			"expires": fmt.Sprintf("%d", opts.expires),
			"alg":     alg,
			"nonce":   opts.nonce,
		},
		Method:              opts.method,
		TargetURI:           opts.targetURI,
		ContentType:         opts.contentType,
		ContentDigestHeader: digestHeader,
	})
	return signedOfferBundle{
		Body:           body,
		SignatureInput: opts.label + "=" + paramsValue,
		Signature:      opts.label + "=:" + base64.StdEncoding.EncodeToString(sign(base)) + ":",
		ContentDigest:  digestHeader,
		ContentType:    opts.contentType,
		Method:         strings.ToUpper(opts.method),
		TargetURI:      opts.targetURI,
		KeyID:          kid,
		Alg:            alg,
	}
}

// signMLDSAOffer signs an offer as OID4Pay does: RFC 9421 alg ml-dsa-65.
func signMLDSAOffer(t *testing.T, key *mlKey, body interface{}, opts signOfferOptions) signedOfferBundle {
	t.Helper()
	return signOfferWith(t, key.kid, MLDSA65HTTPSigAlg, func(base []byte) []byte {
		sig, err := signMLDSA65(key.private, base)
		if err != nil {
			t.Fatalf("ml-dsa-65 sign: %v", err)
		}
		return sig
	}, body, opts)
}

// signEd25519Offer signs an offer ed25519, which the verifier refuses.
func signEd25519Offer(t *testing.T, key *edKey, body interface{}, opts signOfferOptions) signedOfferBundle {
	t.Helper()
	return signOfferWith(t, key.kid, "ed25519", func(base []byte) []byte {
		return ed25519.Sign(key.private, base)
	}, body, opts)
}

// signP256Offer signs an offer ecdsa-p256-sha256, which the verifier refuses.
func signP256Offer(t *testing.T, key *p256Key, body interface{}, opts signOfferOptions) signedOfferBundle {
	t.Helper()
	return signOfferWith(t, key.kid, "ecdsa-p256-sha256", func(base []byte) []byte {
		digest := sha256.Sum256(base)
		r, sv, err := ecdsa.Sign(rand.Reader, key.private, digest[:])
		if err != nil {
			t.Fatalf("ecdsa sign: %v", err)
		}
		raw := make([]byte, 64)
		r.FillBytes(raw[:32])
		sv.FillBytes(raw[32:])
		return raw
	}, body, opts)
}
