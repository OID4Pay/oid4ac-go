package oid4ac_test

// This file pins the public quickstart API of the SDK with compiled
// godoc examples. They are compile-only (no "// Output:" line), so
// `go test` builds them on every run. If a future change alters the
// exported signature of VerifyMandate or VerifyOffer, these examples
// stop compiling and the build fails, so the README quickstart cannot
// silently drift out of sync with the real call shape.

import (
	"errors"
	"fmt"
	"net/http"

	oid4ac "github.com/oid4pay/oid4ac-go"
)

// ExampleVerifyMandate pins the merchant-side mandate verification
// call. It uses the public three-argument signature:
// VerifyMandate(presentation, merchantAudience, options).
func ExampleVerifyMandate() {
	// presentation is the compact SD-JWT VC + KB-JWT string the agent
	// posted to the merchant. asJWKS is the AS JWKS document the
	// merchant fetched from https://as.oid4pay.com/oauth/jwks.json.
	var presentation string
	var asJWKS *oid4ac.JWKSet
	var serverMintedNonce, offerDigest string

	result, err := oid4ac.VerifyMandate(presentation, "https://shop.example.com",
		oid4ac.VerifyMandateOptions{
			JWKS:                asJWKS,
			ExpectedIssuer:      "https://as.oid4pay.com",
			ExpectedNonce:       serverMintedNonce,
			ExpectedOfferDigest: offerDigest,
		})
	if err != nil {
		var ve *oid4ac.VerifyError
		if errors.As(err, &ve) {
			// Branch on ve.Code to discriminate the failure mode.
			fmt.Println("mandate rejected:", ve.Code)
		}
		return
	}
	fmt.Println("verified mandate", result.MandateID, result.AmountMinor, result.Currency)
}

// ExampleVerifyMandate_jwksURL pins the JWKS-by-URL variant, where the
// SDK fetches the AS JWKS itself (with retry + backoff) instead of
// being handed a pre-fetched document.
func ExampleVerifyMandate_jwksURL() {
	var presentation, serverMintedNonce, offerDigest string

	result, err := oid4ac.VerifyMandate(presentation, "https://shop.example.com",
		oid4ac.VerifyMandateOptions{
			JWKSURL:             "https://as.oid4pay.com/oauth/jwks.json",
			ExpectedIssuer:      "https://as.oid4pay.com",
			ExpectedNonce:       serverMintedNonce,
			ExpectedOfferDigest: offerDigest,
		})
	if err != nil {
		return
	}
	fmt.Println(result.MandateID, result.AmountMinor, result.Currency)
}

// ExampleVerifyOffer pins the merchant-side signed-offer verification
// call. It uses the public four-argument signature:
// VerifyOffer(body, headers, jwks, options).
func ExampleVerifyOffer() {
	// resp is the merchant HTTP response carrying the RFC 9421
	// signature headers; body is its already-decoded JSON offer.
	var resp *http.Response
	var body interface{}
	var merchantJWKS *oid4ac.JWKSet

	headers := oid4ac.OfferSignatureHeaders{
		SignatureInput: resp.Header.Get("Signature-Input"),
		Signature:      resp.Header.Get("Signature"),
		ContentDigest:  resp.Header.Get("Content-Digest"),
		ContentType:    resp.Header.Get("Content-Type"),
		Method:         "GET",
		TargetURI:      resp.Request.URL.String(),
	}

	verified, err := oid4ac.VerifyOffer(body, headers, merchantJWKS, oid4ac.VerifyOfferOptions{ExpectedTargetURI: headers.TargetURI})
	if err != nil {
		return
	}
	fmt.Println("offer signed by", verified.KeyID, "alg", verified.Alg)
}
