package oid4ac

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func sampleCatalogItems() []CatalogItem {
	return []CatalogItem{
		{
			SKU:         "demo-tote",
			Name:        "Cotton Tote Bag",
			AmountMinor: 8999,
			Currency:    "EUR",
			InStock:     true,
			OfferURL:    "/products/demo-tote",
			Description: "Durable everyday cotton tote.",
		},
		{
			SKU:         "demo-mug-cream",
			Name:        "Ceramic Mug (Cream)",
			AmountMinor: 1250,
			Currency:    "EUR",
			InStock:     true,
			OfferURL:    "/products/demo-mug-cream",
		},
		{
			SKU:         "demo-mug-cobalt",
			Name:        "Ceramic Mug (Cobalt)",
			AmountMinor: 1450,
			Currency:    "EUR",
			InStock:     false,
			OfferURL:    "/products/demo-mug-cobalt",
		},
		{
			SKU:         "demo-backpack",
			Name:        "Canvas Backpack",
			AmountMinor: 1299,
			Currency:    "EUR",
			InStock:     true,
			OfferURL:    "/products/demo-backpack",
		},
	}
}

// -------------------------------------------------------------------------
// Signature round trip
// -------------------------------------------------------------------------

func Test_catalog_signature_round_trip(t *testing.T) {
	key := makeMLKey(t, "merchant-kid")
	// The JWK's `alg` annotation MUST match the HTTP-Message-
	// Signature alg name (`ed25519`), not the JWS alg name
	// (`EdDSA`); the makeEdKey helper defaults to `EdDSA`.
	items := sampleCatalogItems()
	response, err := ServeCatalog(ServeCatalogOptions{
		MerchantAudience:   "https://shop.example.com",
		Items:              items,
		MerchantSigningKey: key.private,
		KeyID:              key.kid,
	})
	if err != nil {
		t.Fatalf("ServeCatalog: %v", err)
	}
	if response["@context"] != CatalogContextIRI {
		t.Fatalf("unexpected @context: %v", response["@context"])
	}
	if response["@type"] != CatalogType {
		t.Fatalf("unexpected @type: %v", response["@type"])
	}
	if response["version"] != CatalogVersion {
		t.Fatalf("unexpected version: %v", response["version"])
	}
	if response["merchant"] != "https://shop.example.com" {
		t.Fatalf("unexpected merchant: %v", response["merchant"])
	}

	jwks := &JWKSet{Keys: []JSONWebKey{key.publicJWK}}
	verified, err := VerifyCatalog(context.Background(), response, jwks, VerifyCatalogOptions{
		ExpectedMerchant: "https://shop.example.com",
	})
	if err != nil {
		t.Fatalf("VerifyCatalog: %v", err)
	}
	if verified.Page.Number != 1 {
		t.Fatalf("page number: got %d, want 1", verified.Page.Number)
	}
	if verified.Page.TotalItems != len(items) {
		t.Fatalf("total_items: got %d, want %d", verified.Page.TotalItems, len(items))
	}
	if verified.Page.TotalPages != 1 {
		t.Fatalf("total_pages: got %d, want 1", verified.Page.TotalPages)
	}
	if verified.Alg != MLDSA65HTTPSigAlg {
		t.Fatalf("alg: got %q, want ed25519", verified.Alg)
	}
	if verified.KeyID != key.kid {
		t.Fatalf("keyid: got %q, want %q", verified.KeyID, key.kid)
	}
}

func Test_catalog_tampered_body_rejected(t *testing.T) {
	key := makeMLKey(t, "merchant-kid")
	// The JWK's `alg` annotation MUST match the HTTP-Message-
	// Signature alg name (`ed25519`), not the JWS alg name
	// (`EdDSA`); the makeEdKey helper defaults to `EdDSA`.
	response, err := ServeCatalog(ServeCatalogOptions{
		MerchantAudience:   "https://shop.example.com",
		Items:              sampleCatalogItems(),
		MerchantSigningKey: key.private,
		KeyID:              key.kid,
	})
	if err != nil {
		t.Fatalf("ServeCatalog: %v", err)
	}
	itemsRaw := response["items"].([]interface{})
	first := itemsRaw[0].(map[string]interface{})
	first["amount_minor"] = int64(1)

	jwks := &JWKSet{Keys: []JSONWebKey{key.publicJWK}}
	_, err = VerifyCatalog(context.Background(), response, jwks, VerifyCatalogOptions{ExpectedMerchant: "https://shop.example.com"})
	if err == nil {
		t.Fatal("expected VerifyCatalog to fail with catalog_body_digest_mismatch")
	}
	ve, ok := err.(*VerifyError)
	if !ok {
		t.Fatalf("expected *VerifyError, got %T: %v", err, err)
	}
	if ve.Code != "catalog_body_digest_mismatch" {
		t.Fatalf("expected catalog_body_digest_mismatch, got %q", ve.Code)
	}
}

func Test_catalog_alg_substitution_rejected(t *testing.T) {
	key := makeMLKey(t, "merchant-kid")
	// The JWK's `alg` annotation MUST match the HTTP-Message-
	// Signature alg name (`ed25519`), not the JWS alg name
	// (`EdDSA`); the makeEdKey helper defaults to `EdDSA`.
	response, err := ServeCatalog(ServeCatalogOptions{
		MerchantAudience:   "https://shop.example.com",
		Items:              sampleCatalogItems(),
		MerchantSigningKey: key.private,
		KeyID:              key.kid,
	})
	if err != nil {
		t.Fatalf("ServeCatalog: %v", err)
	}
	siHeader, _ := response["signature_input"].(string)
	tampered := replaceFirst(siHeader, `alg="ml-dsa-65"`, `alg="hmac-sha256"`)
	response["signature_input"] = tampered

	jwks := &JWKSet{Keys: []JSONWebKey{key.publicJWK}}
	_, err = VerifyCatalog(context.Background(), response, jwks, VerifyCatalogOptions{ExpectedMerchant: "https://shop.example.com"})
	if err == nil {
		t.Fatal("expected VerifyCatalog to fail with catalog_alg_rejected")
	}
	ve, ok := err.(*VerifyError)
	if !ok {
		t.Fatalf("expected *VerifyError, got %T: %v", err, err)
	}
	if ve.Code != "catalog_alg_rejected" {
		t.Fatalf("expected catalog_alg_rejected, got %q", ve.Code)
	}
}

func replaceFirst(s, old, replacement string) string {
	idx := -1
	for i := 0; i+len(old) <= len(s); i++ {
		if s[i:i+len(old)] == old {
			idx = i
			break
		}
	}
	if idx == -1 {
		return s
	}
	return s[:idx] + replacement + s[idx+len(old):]
}

// -------------------------------------------------------------------------
// Pagination
// -------------------------------------------------------------------------

func Test_catalog_pagination(t *testing.T) {
	key := makeMLKey(t, "merchant-kid")
	// The JWK's `alg` annotation MUST match the HTTP-Message-
	// Signature alg name (`ed25519`), not the JWS alg name
	// (`EdDSA`); the makeEdKey helper defaults to `EdDSA`.
	items := sampleCatalogItems()
	page1, err := ServeCatalog(ServeCatalogOptions{
		MerchantAudience:   "https://shop.example.com",
		Items:              items,
		MerchantSigningKey: key.private,
		KeyID:              key.kid,
		Page:               1,
		PageSize:           2,
	})
	if err != nil {
		t.Fatalf("ServeCatalog page 1: %v", err)
	}
	p1page := page1["page"].(map[string]interface{})
	if intOf(p1page["total_pages"]) != 2 {
		t.Fatalf("total_pages: got %d, want 2", intOf(p1page["total_pages"]))
	}
	if intOf(p1page["total_items"]) != 4 {
		t.Fatalf("total_items: got %d, want 4", intOf(p1page["total_items"]))
	}
	if page1["next"] != "/.well-known/oid4ac-catalog?page=2" {
		t.Fatalf("next: got %v", page1["next"])
	}
	itemsList := page1["items"].([]interface{})
	if len(itemsList) != 2 {
		t.Fatalf("page 1 items length: got %d, want 2", len(itemsList))
	}

	jwks := &JWKSet{Keys: []JSONWebKey{key.publicJWK}}
	v1, err := VerifyCatalog(context.Background(), page1, jwks, VerifyCatalogOptions{ExpectedMerchant: "https://shop.example.com"})
	if err != nil {
		t.Fatalf("VerifyCatalog page 1: %v", err)
	}
	wantSKUs := []string{"demo-tote", "demo-mug-cream"}
	if len(v1.Items) != 2 || v1.Items[0].SKU != wantSKUs[0] || v1.Items[1].SKU != wantSKUs[1] {
		t.Fatalf("page 1 items mismatch: got %+v", v1.Items)
	}
	if v1.Page.Number != 1 || v1.Page.TotalPages != 2 {
		t.Fatalf("page 1 metadata: got %+v", v1.Page)
	}

	page2, err := ServeCatalog(ServeCatalogOptions{
		MerchantAudience:   "https://shop.example.com",
		Items:              items,
		MerchantSigningKey: key.private,
		KeyID:              key.kid,
		Page:               2,
		PageSize:           2,
	})
	if err != nil {
		t.Fatalf("ServeCatalog page 2: %v", err)
	}
	if page2["next"] != nil {
		t.Fatalf("page 2 next: got %v, want nil", page2["next"])
	}
	v2, err := VerifyCatalog(context.Background(), page2, jwks, VerifyCatalogOptions{ExpectedMerchant: "https://shop.example.com"})
	if err != nil {
		t.Fatalf("VerifyCatalog page 2: %v", err)
	}
	wantSKUs2 := []string{"demo-mug-cobalt", "demo-backpack"}
	if len(v2.Items) != 2 || v2.Items[0].SKU != wantSKUs2[0] || v2.Items[1].SKU != wantSKUs2[1] {
		t.Fatalf("page 2 items mismatch: got %+v", v2.Items)
	}
}

// -------------------------------------------------------------------------
// pick_cheapest_matching
// -------------------------------------------------------------------------

func Test_catalog_pick_cheapest_matching(t *testing.T) {
	items := sampleCatalogItems()
	cheapest := PickCheapestMatching(items, "mug")
	if cheapest == nil {
		t.Fatal("expected a cheapest match, got nil")
	}
	if cheapest.SKU != "demo-mug-cream" {
		t.Fatalf("cheapest SKU: got %q, want demo-mug-cream", cheapest.SKU)
	}
	if cheapest.AmountMinor != 1250 {
		t.Fatalf("cheapest amount: got %d, want 1250", cheapest.AmountMinor)
	}

	glob := PickCheapestMatching(items, "demo-back*")
	if glob == nil {
		t.Fatal("expected a glob match, got nil")
	}
	if glob.SKU != "demo-backpack" {
		t.Fatalf("glob SKU: got %q, want demo-backpack", glob.SKU)
	}

	if PickCheapestMatching(items, "nonexistent") != nil {
		t.Fatal("expected nil on no match")
	}

	inStock := PickInStock(items)
	if len(inStock) != 3 {
		t.Fatalf("in-stock count: got %d, want 3", len(inStock))
	}
	for _, item := range inStock {
		if !item.InStock {
			t.Fatalf("PickInStock returned an out-of-stock item: %+v", item)
		}
	}
}

// -------------------------------------------------------------------------
// Expired catalog rejected
// -------------------------------------------------------------------------

func Test_catalog_expired_rejected(t *testing.T) {
	key := makeMLKey(t, "merchant-kid")
	// The JWK's `alg` annotation MUST match the HTTP-Message-
	// Signature alg name (`ed25519`), not the JWS alg name
	// (`EdDSA`); the makeEdKey helper defaults to `EdDSA`.
	issuedAt := time.Now().Add(-1 * time.Hour)
	response, err := ServeCatalog(ServeCatalogOptions{
		MerchantAudience:   "https://shop.example.com",
		Items:              sampleCatalogItems(),
		MerchantSigningKey: key.private,
		KeyID:              key.kid,
		TTLSeconds:         300,
		Now:                issuedAt,
	})
	if err != nil {
		t.Fatalf("ServeCatalog: %v", err)
	}
	jwks := &JWKSet{Keys: []JSONWebKey{key.publicJWK}}
	_, err = VerifyCatalog(context.Background(), response, jwks, VerifyCatalogOptions{ExpectedMerchant: "https://shop.example.com"})
	if err == nil {
		t.Fatal("expected VerifyCatalog to fail with catalog_expired")
	}
	ve, ok := err.(*VerifyError)
	if !ok {
		t.Fatalf("expected *VerifyError, got %T: %v", err, err)
	}
	if ve.Code != "catalog_expired" {
		t.Fatalf("expected catalog_expired, got %q", ve.Code)
	}
}

// intOf reads a JSON-decoded or built page member as an int; zero when it is
// not an integer.
func intOf(v interface{}) int {
	n, _ := numberToInt64(v)
	return int(n)
}

// A catalog refused on its face (a refused algorithm, a Signature-Input
// without alg) costs no JWKS request: the URL is fetched only after the
// algorithm gate.
func Test_catalog_refused_on_its_face_makes_no_jwks_request(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "no request is expected", http.StatusInternalServerError)
	}))
	defer server.Close()

	key := makeMLKey(t, "merchant-kid")
	cases := []struct {
		name   string
		tamper func(string) string
		code   string
	}{
		{"alg ed25519", func(si string) string { return replaceFirst(si, `alg="ml-dsa-65"`, `alg="ed25519"`) }, "catalog_alg_rejected"},
		{"alg hmac-sha256", func(si string) string { return replaceFirst(si, `alg="ml-dsa-65"`, `alg="hmac-sha256"`) }, "catalog_alg_rejected"},
		{"no alg parameter", func(si string) string { return replaceFirst(si, `;alg="ml-dsa-65"`, "") }, "catalog_signature_malformed"},
	}
	for _, tc := range cases {
		for _, withCache := range []bool{false, true} {
			response, err := ServeCatalog(ServeCatalogOptions{
				MerchantAudience:   "https://shop.example.com",
				Items:              sampleCatalogItems(),
				MerchantSigningKey: key.private,
				KeyID:              key.kid,
			})
			if err != nil {
				t.Fatalf("ServeCatalog: %v", err)
			}
			si, _ := response["signature_input"].(string)
			response["signature_input"] = tc.tamper(si)
			opts := VerifyCatalogOptions{ExpectedMerchant: "https://shop.example.com"}
			if withCache {
				opts.JWKSCache = NewJWKSCache()
			}
			_, err = VerifyCatalog(context.Background(), response, server.URL+"/jwks.json", opts)
			expectCode(t, err, tc.code, "")
		}
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("the JWKS URL was requested %d times; want 0", n)
	}
}

// With an accepted algorithm the URL is fetched, and a failed fetch is
// jwks_fetch_failed with the network error as its cause.
func Test_catalog_failed_jwks_fetch_keeps_its_cause(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer server.Close()

	key := makeMLKey(t, "merchant-kid")
	response, err := ServeCatalog(ServeCatalogOptions{
		MerchantAudience:   "https://shop.example.com",
		Items:              sampleCatalogItems(),
		MerchantSigningKey: key.private,
		KeyID:              key.kid,
	})
	if err != nil {
		t.Fatalf("ServeCatalog: %v", err)
	}
	_, err = VerifyCatalog(context.Background(), response, server.URL+"/jwks.json",
		VerifyCatalogOptions{ExpectedMerchant: "https://shop.example.com"})
	expectCode(t, err, "jwks_fetch_failed", "")
	if AsNetworkError(err) == nil {
		t.Fatalf("expected a NetworkError cause, got %v", err)
	}
	if requests.Load() == 0 {
		t.Fatal("expected the JWKS URL to be requested")
	}
}
