// Try the verifier: mint a fresh sample mandate, check it with the real SDK, then
// show what a merchant refuses. Nothing is sent over the network and no payment is
// made. A stand-in issuer plays the part of OID4Pay, so the example runs offline.
//
//	go get github.com/oid4pay/oid4ac-go
//	go run ./examples/try-the-verifier
package main

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	oid4ac "github.com/oid4pay/oid4ac-go"
)

const (
	issuer     = "https://issuer.example"
	shop       = "https://shop.example"
	limitMinor = int64(5000)
)

type product struct {
	name        string
	amountMinor int64
}

var catalogue = map[string]product{
	"starter": {"Standard Starter Set", 4500},
	"refill":  {"Refill Pack", 4900},
	"deluxe":  {"Deluxe 10-Piece Set", 14900},
}

func offerOf(id string) map[string]interface{} {
	p := catalogue[id]
	return map[string]interface{}{
		"@type": "Offer", "merchant": shop, "sku": id, "name": p.name,
		"price": p.amountMinor, "priceCurrency": "EUR",
	}
}

func money(minor int64) string { return fmt.Sprintf("EUR %.2f", float64(minor)/100) }

// ---- tiny JOSE helpers (ML-DSA-65 keys and JWS from the SDK) ------------------
func b64u(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func sha256b64u(text string) string {
	sum := sha256.Sum256([]byte(text))
	return b64u(sum[:])
}

type key struct {
	private *mldsa.PrivateKey
	jwk     oid4ac.JSONWebKey
}

// newKey makes an ML-DSA-65 key: OID4Pay signs with nothing else.
func newKey() key {
	private, err := oid4ac.GenerateMLDSA65Key()
	if err != nil {
		panic(err)
	}
	jwk := oid4ac.MLDSA65PublicJWK(private.PublicKey(), "", "")
	delete(jwk, "kid")
	return key{private, jwk}
}

func thumbprint(jwk oid4ac.JSONWebKey) string {
	tp, err := oid4ac.MLDSA65Thumbprint(jwk)
	if err != nil {
		panic(err)
	}
	return tp
}

func jws(header, payload interface{}, private *mldsa.PrivateKey) string {
	h, _ := json.Marshal(header)
	p, _ := json.Marshal(payload)
	out, err := oid4ac.SignCompactJWS(h, p, private)
	if err != nil {
		panic(err)
	}
	return out
}

func disclosure(name string, value interface{}) string {
	salt := make([]byte, 12)
	_, _ = rand.Read(salt)
	raw, _ := json.Marshal([]interface{}{b64u(salt), name, value})
	return b64u(raw)
}

// mint plays the stand-in issuer: it signs what the human approved.
func mint(issuerKey key, agent key, approved map[string]interface{}, expiresInSeconds int64) string {
	now := time.Now().Unix()
	digest, _ := oid4ac.CanonicalOfferDigest(approved)
	disclosures := []string{
		disclosure("amount_minor", limitMinor),
		disclosure("currency", "EUR"),
		disclosure("merchant", shop),
		disclosure("offer_digest", digest),
	}
	hashes := make([]string, len(disclosures))
	for i, d := range disclosures {
		hashes[i] = sha256b64u(d)
	}
	sort.Strings(hashes)
	suffix := make([]byte, 4)
	_, _ = rand.Read(suffix)
	issuerJWT := jws(
		map[string]interface{}{"typ": "vc+sd-jwt", "alg": oid4ac.MLDSA65, "kid": "issuer-1"},
		map[string]interface{}{
			"vct": "https://schema.oid4pay.com/oid4ac/mandate/v1", "iss": issuer, "sub": "human-123",
			"aud": shop, "iat": now, "nbf": now, "exp": now + expiresInSeconds,
			"mandate_id": "mandate-" + hex.EncodeToString(suffix), "agent_client_id": "agent-1",
			"oid4ac_version": "1.0", "cnf": map[string]interface{}{"jkt": thumbprint(agent.jwk)},
			"_sd_alg": "sha-256", "_sd": hashes,
		},
		issuerKey.private,
	)
	return issuerJWT + "~" + strings.Join(disclosures, "~") + "~"
}

// present plays the agent: it proves it holds its key, for this shop and this nonce.
func present(mandate string, holder key) string {
	kb := jws(
		map[string]interface{}{"typ": "kb+jwt", "alg": oid4ac.MLDSA65, "jwk": holder.jwk},
		map[string]interface{}{"iat": time.Now().Unix(), "aud": shop, "nonce": "nonce-1", "sd_hash": sha256b64u(mandate)},
		holder.private,
	)
	return mandate + kb
}

type scenario struct {
	label            string
	orderID          string
	shop             string
	expiresInSeconds int64
	otherAgent       bool
}

func run(out io.Writer) {
	issuerKey := newKey()
	issuerJWK := oid4ac.JSONWebKey{}
	for k, v := range issuerKey.jwk {
		issuerJWK[k] = v
	}
	issuerJWK["kid"], issuerJWK["use"] = "issuer-1", "sig"

	scenarios := []scenario{
		{"Standard Starter Set", "starter", shop, 3600, false},
		{"Refill Pack", "refill", shop, 3600, false},
		{"Deluxe 10-Piece Set", "deluxe", shop, 3600, false},
		{"another shop", "starter", "https://other-shop.example", 3600, false},
		{"an expired mandate", "starter", shop, -60, false},
		{"another agent", "starter", shop, 3600, true},
	}
	for _, s := range scenarios {
		agent := newKey()
		mandate := mint(issuerKey, agent, offerOf("starter"), s.expiresInSeconds) // the order the human approved
		holder := agent
		if s.otherAgent {
			holder = newKey()
		}
		expectedDigest, _ := oid4ac.CanonicalOfferDigest(offerOf(s.orderID))

		var reasons []string
		approved := limitMinor
		verified, err := oid4ac.VerifyMandate(present(mandate, holder), s.shop, oid4ac.VerifyMandateOptions{
			JWKS:                &oid4ac.JWKSet{Keys: []oid4ac.JSONWebKey{issuerJWK}},
			ExpectedIssuer:      issuer,
			ExpectedNonce:       "nonce-1",
			ExpectedOfferDigest: expectedDigest,
		})
		if err != nil {
			var ve *oid4ac.VerifyError
			if !errors.As(err, &ve) {
				panic(err)
			}
			reasons = append(reasons, ve.Code)
		} else if verified.AmountMinor != nil {
			approved = *verified.AmountMinor
		}
		// The SDK returns the approved maximum; comparing it with the charge is the merchant's rule.
		charge := catalogue[s.orderID].amountMinor
		if charge > approved {
			reasons = append(reasons, "over_limit")
		}
		verdict, detail := "accepted", fmt.Sprintf("%s, within the limit", money(charge))
		if len(reasons) > 0 {
			verdict, detail = "refused", strings.Join(reasons, ", ")
		}
		fmt.Fprintf(out, "%-9s %-21s %s\n", verdict, s.label, detail)
	}
}

func main() { run(os.Stdout) }
