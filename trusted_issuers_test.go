package oid4ac

// Trusted-issuer acceptance of AP2 and Verifiable Intent shaped
// credentials.
//
// Every vector is minted here: an ES256 issuer key, an ES256 holder
// key, typ dc+sd-jwt, holder binding through cnf.jwk, and amount,
// currency and payee carried as selectively disclosed claims. The
// OID4Pay mandate vectors come from the shared fixtures, so both shapes
// are exercised side by side.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	ap2Issuer = "https://credentials.payments-issuer.example"
	ap2VCT    = "mandate.checkout.1"
	ap2Nonce  = "ap2-presentation-nonce"
	ap2Payee  = DefaultMerchantAudience
)

func ap2DefaultDisclosed() map[string]interface{} {
	return map[string]interface{}{
		"amount_minor": 4200,
		"currency":     "EUR",
		"merchant":     ap2Payee,
	}
}

// joseKey is a signing key for minting credentials: alg is EdDSA
// (Ed25519) or ES256 (P-256) for a trusted issuer, ML-DSA-65 for the
// OID4Pay AS route. publicJWK carries kid, alg and use.
type joseKey struct {
	kid       string
	alg       string
	ed        ed25519.PrivateKey
	ec        *ecdsa.PrivateKey
	ml        *mldsa.PrivateKey
	publicJWK JSONWebKey
}

func newES256Key(t *testing.T, kid string) *joseKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("p256 generate: %v", err)
	}
	point, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("p256 public bytes: %v", err)
	}
	x, y := point[1:33], point[33:]
	return &joseKey{
		kid: kid,
		alg: AlgES256,
		ec:  priv,
		publicJWK: JSONWebKey{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(x),
			"y":   base64.RawURLEncoding.EncodeToString(y),
			"kid": kid,
			"alg": AlgES256,
			"use": "sig",
		},
	}
}

func newEdDSAKey(t *testing.T, kid string) *joseKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 generate: %v", err)
	}
	return &joseKey{
		kid: kid,
		alg: AlgEdDSA,
		ed:  priv,
		publicJWK: JSONWebKey{
			"kty": "OKP",
			"crv": "Ed25519",
			"x":   base64.RawURLEncoding.EncodeToString(pub),
			"kid": kid,
			"alg": AlgEdDSA,
			"use": "sig",
		},
	}
}

// newMLDSAKey is a joseKey for the OID4Pay route: ML-DSA-65, AKP.
func newMLDSAKey(t *testing.T, kid string) *joseKey {
	t.Helper()
	key := makeMLKey(t, kid)
	return &joseKey{kid: kid, alg: MLDSA65, ml: key.private, publicJWK: key.publicJWK}
}

func (k *joseKey) sign(t *testing.T, header, payload map[string]interface{}) string {
	t.Helper()
	if k.ml != nil {
		return signMLDSAJWT(t, header, payload, k.ml)
	}
	if k.ec != nil {
		return signES256JWT(t, header, payload, k.ec)
	}
	return signEd25519JWT(t, header, payload, k.ed)
}

func publicMembers(key JSONWebKey) map[string]interface{} {
	if key["kty"] == AKP {
		return map[string]interface{}{"kty": AKP, "alg": key["alg"], "pub": key["pub"]}
	}
	if key["kty"] == "EC" {
		return map[string]interface{}{"kty": "EC", "crv": key["crv"], "x": key["x"], "y": key["y"]}
	}
	return map[string]interface{}{"kty": key["kty"], "crv": key["crv"], "x": key["x"]}
}

func b64JSON(t *testing.T, v interface{}) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func withoutKB(issuerJWS string, disclosures []string) string {
	var b strings.Builder
	b.WriteString(issuerJWS)
	b.WriteString("~")
	for _, d := range disclosures {
		b.WriteString(d)
		b.WriteString("~")
	}
	return b.String()
}

func signKB(t *testing.T, compact string, key *joseKey, headerJWK map[string]interface{}, aud, nonce string) string {
	t.Helper()
	header := map[string]interface{}{"alg": key.alg, "typ": KBJWTTyp}
	if headerJWK != nil {
		header["jwk"] = headerJWK
	}
	digest := sha256.Sum256([]byte(compact))
	payload := map[string]interface{}{
		"iat":     time.Now().Unix(),
		"aud":     aud,
		"nonce":   nonce,
		"sd_hash": base64.RawURLEncoding.EncodeToString(digest[:]),
	}
	return key.sign(t, header, payload)
}

type ap2Options struct {
	issuerKey   *joseKey
	holderKey   *joseKey
	iss         string
	vct         string
	typ         string
	extraHeader map[string]interface{}
	omitKid     bool
	cnf         map[string]interface{}
	disclosed   map[string]interface{}
	extraClaims map[string]interface{}
	omitClaims  []string
	kbKey       *joseKey
	kbHeaderJWK map[string]interface{}
	kbAud       string
}

type ap2Vector struct {
	presentation string
	issuerJWS    string
	disclosures  []string
	kbJWT        string
}

func mintAP2(t *testing.T, opts ap2Options) ap2Vector {
	t.Helper()
	now := time.Now().Unix()
	disclosed := opts.disclosed
	if disclosed == nil {
		disclosed = ap2DefaultDisclosed()
	}
	names := make([]string, 0, len(disclosed))
	for name := range disclosed {
		names = append(names, name)
	}
	sort.Strings(names)
	var disclosures []string
	var digests []string
	for _, name := range names {
		d, h := makePropertyDisclosure(t, name, disclosed[name])
		disclosures = append(disclosures, d)
		digests = append(digests, h)
	}
	sort.Strings(digests)
	sd := make([]interface{}, len(digests))
	for i, h := range digests {
		sd[i] = h
	}
	cnf := opts.cnf
	if cnf == nil {
		cnf = map[string]interface{}{"jwk": publicMembers(opts.holderKey.publicJWK)}
	}
	payload := map[string]interface{}{
		"iss":     firstNonEmpty(opts.iss, ap2Issuer),
		"vct":     firstNonEmpty(opts.vct, ap2VCT),
		"iat":     now,
		"nbf":     now,
		"exp":     now + 600,
		"cnf":     cnf,
		"_sd_alg": "sha-256",
		"_sd":     sd,
	}
	for k, v := range opts.extraClaims {
		payload[k] = v
	}
	for _, k := range opts.omitClaims {
		delete(payload, k)
	}
	header := map[string]interface{}{"alg": opts.issuerKey.alg, "typ": firstNonEmpty(opts.typ, MandateTypDC)}
	for k, v := range opts.extraHeader {
		header[k] = v
	}
	if !opts.omitKid {
		header["kid"] = opts.issuerKey.kid
	}
	issuerJWS := opts.issuerKey.sign(t, header, payload)
	compact := withoutKB(issuerJWS, disclosures)
	kbKey := opts.kbKey
	if kbKey == nil {
		kbKey = opts.holderKey
	}
	kb := signKB(t, compact, kbKey, opts.kbHeaderJWK, firstNonEmpty(opts.kbAud, DefaultMerchantAudience), ap2Nonce)
	return ap2Vector{presentation: compact + kb, issuerJWS: issuerJWS, disclosures: disclosures, kbJWT: kb}
}

func firstNonEmpty(v, fallback string) string {
	if v != "" {
		return v
	}
	return fallback
}

// represent re-presents a (forged) issuer JWS with a KB-JWT minted over it.
func represent(t *testing.T, issuerJWS string, disclosures []string, holder *joseKey) string {
	t.Helper()
	compact := withoutKB(issuerJWS, disclosures)
	return compact + signKB(t, compact, holder, nil, DefaultMerchantAudience, ap2Nonce)
}

func ap2Keys(t *testing.T) (*joseKey, *joseKey) {
	return newES256Key(t, "ap2-issuer-1"), newES256Key(t, "ap2-holder-1")
}

func trustedEntry(issuerKey *joseKey) TrustedIssuer {
	return TrustedIssuer{Issuer: ap2Issuer, JWKS: &JWKSet{Keys: []JSONWebKey{issuerKey.publicJWK}}}
}

func routing(issuerKey *joseKey) VerifyMandateOptions {
	return VerifyMandateOptions{
		TrustedIssuers: []TrustedIssuer{trustedEntry(issuerKey)},
		ExpectedNonce:  ap2Nonce,
	}
}

func expectCode(t *testing.T, err error, code, fragment string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected %s, got success", code)
	}
	ve, ok := err.(*VerifyError)
	if !ok {
		t.Fatalf("expected *VerifyError, got %T: %v", err, err)
	}
	if ve.Code != code {
		t.Fatalf("expected %s, got %s: %s", code, ve.Code, ve.Message)
	}
	if fragment != "" && !strings.Contains(ve.Message, fragment) {
		t.Fatalf("expected message containing %q, got %q", fragment, ve.Message)
	}
}

func mustVerify(t *testing.T, presentation string, options VerifyMandateOptions) *VerifiedMandate {
	t.Helper()
	res, err := VerifyMandate(presentation, DefaultMerchantAudience, options)
	if err != nil {
		t.Fatalf("verify failed: %v", err)
	}
	return res
}

func thumbprintOf(t *testing.T, key JSONWebKey) string {
	t.Helper()
	return fixtureThumbprint(t, key)
}

// -------------------------------------------------------------------------
// AP2-shaped credentials
// -------------------------------------------------------------------------

func TestTrusted_AP2CredentialAccepted(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey})
	res := mustVerify(t, v.presentation, routing(issuerKey))
	if res.Profile != ProfileTrustedIssuer || res.Issuer != ap2Issuer || res.VCT != ap2VCT {
		t.Fatalf("unexpected profile/issuer/vct: %q %q %q", res.Profile, res.Issuer, res.VCT)
	}
	if res.AmountMinor == nil || *res.AmountMinor != 4200 {
		t.Fatalf("AmountMinor mismatch")
	}
	if res.Currency == nil || *res.Currency != "EUR" || res.Merchant == nil || *res.Merchant != ap2Payee {
		t.Fatalf("currency or merchant mismatch")
	}
	if res.CnfJKT != thumbprintOf(t, holderKey.publicJWK) {
		t.Fatalf("CnfJKT mismatch")
	}
	if res.AudienceResolved != DefaultMerchantAudience {
		t.Fatalf("audience mismatch: %q", res.AudienceResolved)
	}
	if res.MandateID != "" || res.AgentClientID != "" || res.PrincipalID != "" || res.OfferDigest != nil {
		t.Fatalf("OID4AC-only fields should be empty: %+v", res)
	}
}

func TestTrusted_UntrustedIssRejected(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey, iss: "https://rogue-issuer.example"})
	_, err := VerifyMandate(v.presentation, DefaultMerchantAudience, routing(issuerKey))
	expectCode(t, err, "untrusted_issuer", "")
}

func TestTrusted_OID4PayOnlyVerifierRefusesAP2(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	asKey := makeMLKey(t, "as-only-kid")
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey})
	_, err := VerifyMandate(v.presentation, DefaultMerchantAudience, VerifyMandateOptions{
		ExpectedIssuer: DefaultASIssuer,
		JWKS:           &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}},
		ExpectedNonce:  ap2Nonce,
	})
	expectCode(t, err, "invalid_mandate_signature", "mandate algorithm whitelist")
	_, err = VerifyMandate(v.presentation, DefaultMerchantAudience, VerifyMandateOptions{
		JWKS:           &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}},
		ExpectedIssuer: DefaultASIssuer,
		TrustedIssuers: []TrustedIssuer{},
		ExpectedNonce:  ap2Nonce,
	})
	expectCode(t, err, "untrusted_issuer", "")
}

func TestTrusted_CnfJktAndJwkDisagreeRejected(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	other := newES256Key(t, "ap2-other-holder")
	conflicting := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey, cnf: map[string]interface{}{
		"jwk": publicMembers(holderKey.publicJWK),
		"jkt": thumbprintOf(t, other.publicJWK),
	}})
	_, err := VerifyMandate(conflicting.presentation, DefaultMerchantAudience, routing(issuerKey))
	expectCode(t, err, "holder_binding_mismatch", "")

	agreeing := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey, cnf: map[string]interface{}{
		"jwk": publicMembers(holderKey.publicJWK),
		"jkt": thumbprintOf(t, holderKey.publicJWK),
	}})
	res := mustVerify(t, agreeing.presentation, routing(issuerKey))
	if res.CnfJKT != thumbprintOf(t, holderKey.publicJWK) {
		t.Fatalf("CnfJKT mismatch")
	}
}

func TestTrusted_BothTypsAcceptedOtherTypRejected(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	legacy := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey, typ: MandateTyp})
	if res := mustVerify(t, legacy.presentation, routing(issuerKey)); res.Profile != ProfileTrustedIssuer {
		t.Fatalf("profile %q", res.Profile)
	}
	plain := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey, typ: "JWT"})
	_, err := VerifyMandate(plain.presentation, DefaultMerchantAudience, routing(issuerKey))
	expectCode(t, err, "invalid_mandate_claims", "typ")
}

func TestTrusted_EdDSACredentialAccepted(t *testing.T) {
	issuerKey := newEdDSAKey(t, "ap2-issuer-ed")
	holderKey := newEdDSAKey(t, "ap2-holder-ed")
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey})
	if res := mustVerify(t, v.presentation, routing(issuerKey)); res.Profile != ProfileTrustedIssuer {
		t.Fatalf("profile %q", res.Profile)
	}
}

func TestTrusted_KeyHeadersNeverUsed(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	rogue := newES256Key(t, "ap2-issuer-1")
	header := map[string]interface{}{
		"jku": "https://rogue-issuer.example/jwks.json",
		"x5c": []string{"MIIBroguecertificate", "MIIBroguecertificate"},
		"jwk": publicMembers(rogue.publicJWK),
	}
	genuine := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey, extraHeader: header})
	mustVerify(t, genuine.presentation, routing(issuerKey))
	forged := mintAP2(t, ap2Options{issuerKey: rogue, holderKey: holderKey, extraHeader: header})
	_, err := VerifyMandate(forged.presentation, DefaultMerchantAudience, routing(issuerKey))
	expectCode(t, err, "invalid_mandate_signature", "signature failed verification")
}

// -------------------------------------------------------------------------
// Algorithm whitelist
// -------------------------------------------------------------------------

func TestTrusted_AlgNoneIssuerRejected(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey})
	payloadSegment := strings.Split(v.issuerJWS, ".")[1]
	unsigned := b64JSON(t, map[string]interface{}{"alg": "none", "typ": MandateTypDC}) + "." + payloadSegment + "."
	_, err := VerifyMandate(represent(t, unsigned, v.disclosures, holderKey), DefaultMerchantAudience, routing(issuerKey))
	expectCode(t, err, "invalid_mandate_signature", "credential algorithm whitelist")
}

func TestTrusted_HMACIssuerRejected(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey})
	payloadSegment := strings.Split(v.issuerJWS, ".")[1]
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	publicAsSecret, _ := json.Marshal(issuerKey.publicJWK)
	for _, secret := range [][]byte{random, publicAsSecret} {
		signingInput := b64JSON(t, map[string]interface{}{"alg": "HS256", "typ": MandateTypDC, "kid": issuerKey.kid}) + "." + payloadSegment
		mac := hmac.New(sha256.New, secret)
		mac.Write([]byte(signingInput))
		forged := signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
		_, err := VerifyMandate(represent(t, forged, v.disclosures, holderKey), DefaultMerchantAudience, routing(issuerKey))
		expectCode(t, err, "invalid_mandate_signature", "credential algorithm whitelist")
	}
}

func TestTrusted_RS256IssuerRejectedEvenWhenListed(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	e := []byte{1, 0, 1}
	rsaJWK := JSONWebKey{
		"kty": "RSA", "kid": "ap2-rsa", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(e),
	}
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey})
	payloadSegment := strings.Split(v.issuerJWS, ".")[1]
	signingInput := b64JSON(t, map[string]interface{}{"alg": "RS256", "typ": MandateTypDC, "kid": "ap2-rsa"}) + "." + payloadSegment
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	forged := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	_, err = VerifyMandate(represent(t, forged, v.disclosures, holderKey), DefaultMerchantAudience, VerifyMandateOptions{
		TrustedIssuers: []TrustedIssuer{{Issuer: ap2Issuer, JWKS: &JWKSet{Keys: []JSONWebKey{issuerKey.publicJWK, rsaJWK}}}},
		ExpectedNonce:  ap2Nonce,
	})
	expectCode(t, err, "invalid_mandate_signature", "credential algorithm whitelist")
}

func TestTrusted_AlgNoneAndHMACKBJWTRejected(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey})
	compact := withoutKB(v.issuerJWS, v.disclosures)
	digest := sha256.Sum256([]byte(compact))
	kbPayload := b64JSON(t, map[string]interface{}{
		"iat": time.Now().Unix(), "aud": DefaultMerchantAudience, "nonce": ap2Nonce,
		"sd_hash": base64.RawURLEncoding.EncodeToString(digest[:]),
	})
	noneKB := b64JSON(t, map[string]interface{}{"alg": "none", "typ": KBJWTTyp}) + "." + kbPayload + "."
	_, err := VerifyMandate(compact+noneKB, DefaultMerchantAudience, routing(issuerKey))
	expectCode(t, err, "kb_jwt_alg_rejected", "")

	hmacInput := b64JSON(t, map[string]interface{}{"alg": "HS256", "typ": KBJWTTyp}) + "." + kbPayload
	mac := hmac.New(sha256.New, []byte("a-thirty-two-byte-shared-secret!"))
	mac.Write([]byte(hmacInput))
	_, err = VerifyMandate(compact+hmacInput+"."+base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), DefaultMerchantAudience, routing(issuerKey))
	expectCode(t, err, "kb_jwt_alg_rejected", "")
}

func TestTrusted_NarrowedToEdDSARefusesES256(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey})
	entry := trustedEntry(issuerKey)
	entry.Algorithms = []string{AlgEdDSA}
	_, err := VerifyMandate(v.presentation, DefaultMerchantAudience, VerifyMandateOptions{
		TrustedIssuers: []TrustedIssuer{entry},
		ExpectedNonce:  ap2Nonce,
	})
	expectCode(t, err, "invalid_mandate_signature", "not configured for alg ES256")
}

func TestTrusted_ConfigCannotWidenAlgorithms(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey})
	for _, alg := range []string{"HS256", "RS256", "none"} {
		entry := trustedEntry(issuerKey)
		entry.Algorithms = []string{alg}
		_, err := VerifyMandate(v.presentation, DefaultMerchantAudience, VerifyMandateOptions{
			TrustedIssuers: []TrustedIssuer{entry},
			ExpectedNonce:  ap2Nonce,
		})
		expectCode(t, err, "issuer_config_invalid", "non-empty subset of EdDSA, ES256")
	}
}

// -------------------------------------------------------------------------
// Issuer keys
// -------------------------------------------------------------------------

func TestTrusted_KeyOutsideJWKSRejected(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	rogue := newES256Key(t, issuerKey.kid)
	v := mintAP2(t, ap2Options{issuerKey: rogue, holderKey: holderKey})
	_, err := VerifyMandate(v.presentation, DefaultMerchantAudience, routing(issuerKey))
	expectCode(t, err, "invalid_mandate_signature", "signature failed verification")
}

func TestTrusted_UnusableJWKSMembersNeverUsed(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey})
	with := func(k, val interface{}) JSONWebKey {
		out := JSONWebKey{}
		for key, value := range issuerKey.publicJWK {
			out[key] = value
		}
		out[k.(string)] = val
		return out
	}
	d, err := issuerKey.ec.Bytes()
	if err != nil {
		t.Fatalf("p256 private bytes: %v", err)
	}
	unusable := []JSONWebKey{
		with("d", base64.RawURLEncoding.EncodeToString(d)),
		with("use", "enc"),
		with("alg", "ES384"),
		with("key_ops", []interface{}{"encrypt"}),
	}
	_, err = VerifyMandate(v.presentation, DefaultMerchantAudience, VerifyMandateOptions{
		TrustedIssuers: []TrustedIssuer{{Issuer: ap2Issuer, JWKS: &JWKSet{Keys: unusable}}},
		ExpectedNonce:  ap2Nonce,
	})
	expectCode(t, err, "invalid_mandate_signature", "no usable ES256 key")
}

func TestTrusted_WithoutKidEveryUsableKeyTried(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	unrelated := newES256Key(t, "ap2-issuer-old")
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey, omitKid: true})
	mustVerify(t, v.presentation, VerifyMandateOptions{
		TrustedIssuers: []TrustedIssuer{{Issuer: ap2Issuer, JWKS: &JWKSet{Keys: []JSONWebKey{unrelated.publicJWK, issuerKey.publicJWK}}}},
		ExpectedNonce:  ap2Nonce,
	})
}

func TestTrusted_B64HeaderRejected(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey, extraHeader: map[string]interface{}{"b64": true}})
	_, err := VerifyMandate(v.presentation, DefaultMerchantAudience, routing(issuerKey))
	expectCode(t, err, "invalid_mandate_format", "")
}

func TestTrusted_CritHeaderRejected(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	for _, crit := range [][]string{{"exp"}, {"kid"}, {"b64"}} {
		v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey, extraHeader: map[string]interface{}{"crit": crit, "exp": 1}})
		_, err := VerifyMandate(v.presentation, DefaultMerchantAudience, routing(issuerKey))
		expectCode(t, err, "invalid_mandate_signature", "critical header")
	}
}

// An Ed25519 key of the wrong length must be skipped: the standard
// library panics when one reaches ed25519.Verify.
func TestTrusted_MalformedEd25519IssuerKeyDoesNotPanic(t *testing.T) {
	issuerKey := newEdDSAKey(t, "ap2-issuer-ed")
	holderKey := newEdDSAKey(t, "ap2-holder-ed")
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey})
	short := JSONWebKey{}
	for k, val := range issuerKey.publicJWK {
		short[k] = val
	}
	short["x"] = base64.RawURLEncoding.EncodeToString(make([]byte, 31))
	_, err := VerifyMandate(v.presentation, DefaultMerchantAudience, VerifyMandateOptions{
		TrustedIssuers: []TrustedIssuer{{Issuer: ap2Issuer, JWKS: &JWKSet{Keys: []JSONWebKey{short}}}},
		ExpectedNonce:  ap2Nonce,
	})
	expectCode(t, err, "invalid_mandate_signature", "signature failed verification")
}

func TestTrusted_JWKSURLCachedAndRefreshedOnKidMiss(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	var mu sync.Mutex
	served := &JWKSet{Keys: []JSONWebKey{issuerKey.publicJWK}}
	var calls int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&calls, 1)
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(served)
	}))
	defer srv.Close()
	cache := NewJWKSCache()
	cache.Client = srv.Client()
	options := VerifyMandateOptions{
		TrustedIssuers: []TrustedIssuer{{Issuer: ap2Issuer, JWKSURL: srv.URL + "/jwks.json"}},
		JWKSCache:      cache,
		ExpectedNonce:  ap2Nonce,
	}
	for i := 0; i < 2; i++ {
		v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey})
		mustVerify(t, v.presentation, options)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("expected 1 fetch, got %d", got)
	}
	rotated := newES256Key(t, "ap2-issuer-2")
	mu.Lock()
	served = &JWKSet{Keys: []JSONWebKey{issuerKey.publicJWK, rotated.publicJWK}}
	mu.Unlock()
	v := mintAP2(t, ap2Options{issuerKey: rotated, holderKey: holderKey})
	mustVerify(t, v.presentation, options)
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Fatalf("expected 2 fetches after the kid miss, got %d", got)
	}
}

// -------------------------------------------------------------------------
// Key binding JWT
// -------------------------------------------------------------------------

func TestTrusted_KBJWTSignedByAnotherKeyRejected(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	other := newES256Key(t, "ap2-other")
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey, kbKey: other})
	_, err := VerifyMandate(v.presentation, DefaultMerchantAudience, routing(issuerKey))
	expectCode(t, err, "kb_jwt_signature_invalid", "")
}

func TestTrusted_KBJWTHeaderJWKMustBeBoundKey(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	other := newES256Key(t, "ap2-other")
	foreign := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey, kbKey: other, kbHeaderJWK: publicMembers(other.publicJWK)})
	_, err := VerifyMandate(foreign.presentation, DefaultMerchantAudience, routing(issuerKey))
	expectCode(t, err, "kb_jwt_jkt_mismatch", "")
	own := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey, kbHeaderJWK: publicMembers(holderKey.publicJWK)})
	mustVerify(t, own.presentation, routing(issuerKey))
}

func TestTrusted_KBJWTAudNonceSDHashEnforced(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	wrongAud := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey, kbAud: "https://other.example.com"})
	_, err := VerifyMandate(wrongAud.presentation, DefaultMerchantAudience, routing(issuerKey))
	expectCode(t, err, "kb_jwt_aud_mismatch", "")

	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey})
	opts := routing(issuerKey)
	opts.ExpectedNonce = "fresh-nonce-for-this-presentation"
	_, err = VerifyMandate(v.presentation, DefaultMerchantAudience, opts)
	expectCode(t, err, "kb_jwt_nonce_mismatch", "")

	trimmed := withoutKB(v.issuerJWS, v.disclosures[1:]) + v.kbJWT
	_, err = VerifyMandate(trimmed, DefaultMerchantAudience, routing(issuerKey))
	expectCode(t, err, "kb_jwt_sd_hash_mismatch", "")
}

// -------------------------------------------------------------------------
// Claims
// -------------------------------------------------------------------------

func TestTrusted_ClaimViolationsRejected(t *testing.T) {
	now := time.Now().Unix()
	withDisclosed := func(k string, v interface{}) map[string]interface{} {
		d := ap2DefaultDisclosed()
		d[k] = v
		return d
	}
	cases := []struct {
		name     string
		opts     ap2Options
		fragment string
	}{
		{"expired", ap2Options{extraClaims: map[string]interface{}{"exp": now - 10}}, "has expired"},
		{"exp missing", ap2Options{omitClaims: []string{"exp"}}, "exp missing"},
		{"iat missing", ap2Options{omitClaims: []string{"iat"}}, "iat missing"},
		{"nbf in the future", ap2Options{extraClaims: map[string]interface{}{"nbf": now + 3600}}, "not yet valid"},
		{"vct missing", ap2Options{omitClaims: []string{"vct"}}, "vct missing"},
		{"cnf missing", ap2Options{omitClaims: []string{"cnf"}}, "cnf missing"},
		{"unsupported _sd_alg", ap2Options{extraClaims: map[string]interface{}{"_sd_alg": "sha-512"}}, "_sd_alg"},
		{"OID4Pay mandate vct", ap2Options{vct: DefaultVCT}, "OID4Pay mandate type"},
		{"malformed amount", ap2Options{disclosed: withDisclosed("amount_minor", "4200")}, "amount_minor must be"},
		{"boolean amount", ap2Options{disclosed: withDisclosed("amount_minor", true)}, "amount_minor must be"},
		{"fractional amount", ap2Options{disclosed: withDisclosed("amount_minor", 42.5)}, "amount_minor must be"},
		{"malformed currency", ap2Options{disclosed: withDisclosed("currency", "eur")}, "currency must be"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			issuerKey, holderKey := ap2Keys(t)
			tc.opts.issuerKey = issuerKey
			tc.opts.holderKey = holderKey
			v := mintAP2(t, tc.opts)
			_, err := VerifyMandate(v.presentation, DefaultMerchantAudience, routing(issuerKey))
			expectCode(t, err, "invalid_mandate_claims", tc.fragment)
		})
	}
}

func TestTrusted_CredentialAudWhenPresentMustNameMerchant(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	elsewhere := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey, extraClaims: map[string]interface{}{"aud": "https://other.example.com"}})
	_, err := VerifyMandate(elsewhere.presentation, DefaultMerchantAudience, routing(issuerKey))
	expectCode(t, err, "audience_mismatch", "")
	here := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey, extraClaims: map[string]interface{}{"aud": []interface{}{"https://other.example.com", DefaultMerchantAudience}}})
	if res := mustVerify(t, here.presentation, routing(issuerKey)); res.AudienceResolved != DefaultMerchantAudience {
		t.Fatalf("audience %q", res.AudienceResolved)
	}
}

func TestTrusted_PerIssuerVCTPinEnforced(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey})
	entry := trustedEntry(issuerKey)
	entry.VCT = []string{"mandate.cart.1"}
	_, err := VerifyMandate(v.presentation, DefaultMerchantAudience, VerifyMandateOptions{TrustedIssuers: []TrustedIssuer{entry}, ExpectedNonce: ap2Nonce})
	expectCode(t, err, "invalid_mandate_claims", "is not accepted from issuer")
	entry.VCT = []string{ap2VCT}
	if res := mustVerify(t, v.presentation, VerifyMandateOptions{TrustedIssuers: []TrustedIssuer{entry}, ExpectedNonce: ap2Nonce}); res.VCT != ap2VCT {
		t.Fatalf("vct %q", res.VCT)
	}
}

func TestTrusted_SubReturnedWhenCarried(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey, extraClaims: map[string]interface{}{"sub": "principal-at-issuer"}})
	if res := mustVerify(t, v.presentation, routing(issuerKey)); res.PrincipalID != "principal-at-issuer" {
		t.Fatalf("PrincipalID %q", res.PrincipalID)
	}
}

func TestTrusted_PinsAcceptedWhenEqual(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey})
	amount := int64(4200)
	opts := routing(issuerKey)
	opts.ExpectedAmountMinor = &amount
	opts.ExpectedCurrency = "EUR"
	opts.ExpectedPayee = ap2Payee
	if res := mustVerify(t, v.presentation, opts); *res.AmountMinor != 4200 {
		t.Fatalf("amount %d", *res.AmountMinor)
	}
}

func TestTrusted_PinsThatDifferRejected(t *testing.T) {
	a4300, a4200 := int64(4300), int64(4200)
	cases := []struct {
		name      string
		pin       func(*VerifyMandateOptions)
		disclosed map[string]interface{}
		code      string
	}{
		{"amount", func(o *VerifyMandateOptions) { o.ExpectedAmountMinor = &a4300 }, nil, "amount_mismatch"},
		{"currency", func(o *VerifyMandateOptions) { o.ExpectedCurrency = "USD" }, nil, "currency_mismatch"},
		{"payee", func(o *VerifyMandateOptions) { o.ExpectedPayee = "https://other.example.com" }, nil, "payee_mismatch"},
		{"amount absent", func(o *VerifyMandateOptions) { o.ExpectedAmountMinor = &a4200 }, map[string]interface{}{"currency": "EUR", "merchant": ap2Payee}, "amount_mismatch"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			issuerKey, holderKey := ap2Keys(t)
			v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey, disclosed: tc.disclosed})
			opts := routing(issuerKey)
			tc.pin(&opts)
			_, err := VerifyMandate(v.presentation, DefaultMerchantAudience, opts)
			expectCode(t, err, tc.code, "")
		})
	}
}

// -------------------------------------------------------------------------
// The OID4Pay profile is not loosened
// -------------------------------------------------------------------------

func TestTrusted_OID4PayMandateStillVerifiesUnderOID4ACProfile(t *testing.T) {
	issuerKey, _ := ap2Keys(t)
	asKey := makeMLKey(t, "as-routing-kid")
	asHolder := makeMLKey(t, "")
	presentation, mandateID := buildPresentation(t, buildPresentationOptions{asKey: asKey, holderKey: asHolder, nonce: ap2Nonce, typ: MandateTypDC})
	res := mustVerify(t, presentation, VerifyMandateOptions{
		JWKS:           &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}},
		ExpectedIssuer: DefaultASIssuer,
		TrustedIssuers: []TrustedIssuer{trustedEntry(issuerKey)},
		ExpectedNonce:  ap2Nonce,
	})
	if res.Profile != ProfileOID4AC || res.MandateID != mandateID || res.Issuer != DefaultASIssuer {
		t.Fatalf("unexpected result: %q %q %q", res.Profile, res.MandateID, res.Issuer)
	}
}

func TestTrusted_ES256CredentialClaimingOID4PayIssuerRejected(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	asKey := makeMLKey(t, "as-routing-kid")
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey, iss: DefaultASIssuer, vct: DefaultVCT})
	_, err := VerifyMandate(v.presentation, DefaultMerchantAudience, VerifyMandateOptions{
		JWKS:           &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}},
		ExpectedIssuer: DefaultASIssuer,
		TrustedIssuers: []TrustedIssuer{trustedEntry(issuerKey)},
		ExpectedNonce:  ap2Nonce,
	})
	expectCode(t, err, "invalid_mandate_signature", "mandate algorithm whitelist")
}

func TestTrusted_OID4ACClaimRequirementsStillApply(t *testing.T) {
	issuerKey, _ := ap2Keys(t)
	asKey := makeMLKey(t, "as-routing-kid")
	asHolder := makeMLKey(t, "")
	compact, claims, _ := issueMandateFixture(t, issueOptions{asKey: asKey, holderKey: asHolder})
	claims["oid4ac_version"] = "0.9"
	header := map[string]interface{}{"typ": MandateTyp, "alg": MLDSA65, "kid": asKey.kid}
	issuerJWS := signMLDSAJWT(t, header, claims, asKey.private)
	rest := compact[strings.Index(compact, "~"):]
	reissued := issuerJWS + rest
	kb := mintKBJWT(t, kbOptions{sdJwtCompactWithoutKB: reissued, aud: DefaultMerchantAudience, nonce: ap2Nonce, holderKey: asHolder})
	_, err := VerifyMandate(reissued+kb, DefaultMerchantAudience, VerifyMandateOptions{
		JWKS:           &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}},
		ExpectedIssuer: DefaultASIssuer,
		TrustedIssuers: []TrustedIssuer{trustedEntry(issuerKey)},
		ExpectedNonce:  ap2Nonce,
	})
	expectCode(t, err, "invalid_mandate_claims", "oid4ac_version")
}

func TestTrusted_IssuerConfigInvalid(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey})
	empty := &JWKSet{Keys: []JSONWebKey{}}
	cases := []struct {
		name     string
		options  VerifyMandateOptions
		fragment string
	}{
		{"the OID4Pay issuer listed as trusted", VerifyMandateOptions{ExpectedIssuer: ap2Issuer, JWKS: empty, TrustedIssuers: []TrustedIssuer{trustedEntry(issuerKey)}}, "is the OID4Pay issuer"},
		{"a duplicate issuer", VerifyMandateOptions{TrustedIssuers: []TrustedIssuer{trustedEntry(issuerKey), trustedEntry(issuerKey)}}, "listed twice"},
		{"both JWKS and JWKSURL", VerifyMandateOptions{TrustedIssuers: []TrustedIssuer{{Issuer: ap2Issuer, JWKS: empty, JWKSURL: "https://credentials.payments-issuer.example/jwks.json"}}}, "exactly one of JWKS and JWKSURL"},
		{"neither JWKS nor JWKSURL", VerifyMandateOptions{TrustedIssuers: []TrustedIssuer{{Issuer: ap2Issuer}}}, "exactly one of JWKS and JWKSURL"},
		{"an http JWKSURL", VerifyMandateOptions{TrustedIssuers: []TrustedIssuer{{Issuer: ap2Issuer, JWKSURL: "http://credentials.payments-issuer.example/jwks.json"}}}, "must use https"},
		{"a JWKSURL that is not a URL", VerifyMandateOptions{TrustedIssuers: []TrustedIssuer{{Issuer: ap2Issuer, JWKSURL: "jwks.json"}}}, "not a valid absolute URL"},
		{"an empty issuer", VerifyMandateOptions{TrustedIssuers: []TrustedIssuer{{JWKS: empty}}}, "non-empty Issuer"},
		{"an empty VCT list", VerifyMandateOptions{TrustedIssuers: []TrustedIssuer{{Issuer: ap2Issuer, JWKS: empty, VCT: []string{}}}}, "VCT must be"},
		{"an empty Algorithms list", VerifyMandateOptions{TrustedIssuers: []TrustedIssuer{{Issuer: ap2Issuer, JWKS: empty, Algorithms: []string{}}}}, "non-empty subset"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.options.ExpectedNonce = ap2Nonce
			_, err := VerifyMandate(v.presentation, DefaultMerchantAudience, tc.options)
			expectCode(t, err, "issuer_config_invalid", tc.fragment)
		})
	}
}

func TestTrusted_RoutingWithNothingConfiguredReportsJWKSMissing(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey})
	_, err := VerifyMandate(v.presentation, DefaultMerchantAudience, VerifyMandateOptions{
		TrustedIssuers: []TrustedIssuer{}, ExpectedIssuer: DefaultASIssuer, ExpectedNonce: ap2Nonce,
	})
	expectCode(t, err, "jwks_missing", "")
}

// With the AS JWKS configured next to TrustedIssuers, ExpectedIssuer is what
// routes an OID4Pay mandate to it, so it is required.
func TestTrusted_ASJWKSWithoutExpectedIssuerIsInvalidOptions(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey})
	_, err := VerifyMandate(v.presentation, DefaultMerchantAudience, VerifyMandateOptions{
		JWKS:           &JWKSet{Keys: []JSONWebKey{}},
		TrustedIssuers: []TrustedIssuer{trustedEntry(issuerKey)},
		ExpectedNonce:  ap2Nonce,
	})
	expectCode(t, err, "invalid_options", "ExpectedIssuer")
}

// A verifier that lists only trusted issuers needs no ExpectedIssuer: the
// list is the set of accepted issuers.
func TestTrusted_TrustedIssuersAloneSatisfyTheIssuerRequirement(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	v := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey})
	if _, err := VerifyMandate(v.presentation, DefaultMerchantAudience, VerifyMandateOptions{
		TrustedIssuers: []TrustedIssuer{trustedEntry(issuerKey)},
		ExpectedNonce:  ap2Nonce,
	}); err != nil {
		t.Fatalf("trusted issuer alone must verify: %v", err)
	}
}

// -------------------------------------------------------------------------
// RFC 7638 thumbprint known answers: RFC 8037 appendix A.3 (Ed25519) and
// the RFC 9449 section 6.1 example DPoP key (P-256).
// -------------------------------------------------------------------------

var (
	kat25519JWK = JSONWebKey{"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
	kat25519JKT = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
	katP256JWK  = JSONWebKey{
		"kty": "EC", "crv": "P-256",
		"x": "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs",
		"y": "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA",
	}
	katP256JKT = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
)

func TestTrusted_PublishedThumbprintsReproduce(t *testing.T) {
	if got := thumbprintOf(t, kat25519JWK); got != kat25519JKT {
		t.Fatalf("Ed25519 thumbprint %q", got)
	}
	if got := thumbprintOf(t, katP256JWK); got != katP256JKT {
		t.Fatalf("P-256 thumbprint %q", got)
	}
}

func TestTrusted_CnfJWKAgreesWithPublishedJKT(t *testing.T) {
	issuerKey, holderKey := ap2Keys(t)
	agreeing := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey, cnf: map[string]interface{}{"jwk": katP256JWK, "jkt": katP256JKT}})
	_, err := VerifyMandate(agreeing.presentation, DefaultMerchantAudience, routing(issuerKey))
	expectCode(t, err, "kb_jwt_signature_invalid", "")
	changed := katP256JKT[:len(katP256JKT)-1] + "J"
	conflicting := mintAP2(t, ap2Options{issuerKey: issuerKey, holderKey: holderKey, cnf: map[string]interface{}{"jwk": katP256JWK, "jkt": changed}})
	_, err = VerifyMandate(conflicting.presentation, DefaultMerchantAudience, routing(issuerKey))
	expectCode(t, err, "holder_binding_mismatch", "")
}
