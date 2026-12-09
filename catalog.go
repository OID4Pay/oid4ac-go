package oid4ac

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Catalog protocol pins. A merchant serves its catalog at this well-known
// path.
const (
	CatalogContextIRI        = "https://oid4pay.com/contexts/oid4ac-catalog/v1"
	CatalogType              = "OID4ACCatalog"
	CatalogVersion           = "1.0"
	DefaultCatalogTTLSeconds = 300
	DefaultCatalogPageSize   = 50
	DefaultCatalogPath       = "/.well-known/oid4ac-catalog"
	maxCatalogTTLSeconds     = 600
)

// CatalogItem is one Offer entry in a catalog body. image_url and
// description are optional.
type CatalogItem struct {
	SKU         string
	Name        string
	AmountMinor int64
	Currency    string
	InStock     bool
	OfferURL    string
	ImageURL    string
	Description string
}

// CatalogPage is the per-page metadata block.
type CatalogPage struct {
	Number     int
	Size       int
	TotalPages int
	TotalItems int
}

// VerifiedCatalog is the success return type of VerifyCatalog.
type VerifiedCatalog struct {
	Merchant    string
	Version     string
	GeneratedAt int64
	ExpiresAt   int64
	Page        CatalogPage
	Next        string
	Items       []CatalogItem
	KeyID       string
	Alg         string
}

// ServeCatalogOptions parameterises ServeCatalog.
type ServeCatalogOptions struct {
	MerchantAudience string
	Items            []CatalogItem
	// MerchantSigningKey is the merchant's ML-DSA-65 key
	// (MLDSA65KeyFromSeed or MLDSA65KeyFromPrivateJWK). The page is signed
	// RFC 9421 alg ml-dsa-65; an ML-DSA key of another size is refused.
	MerchantSigningKey *mldsa.PrivateKey
	KeyID              string
	Page               int
	PageSize           int
	CatalogURL         string
	TTLSeconds         int
	Now                time.Time
	Label              string
}

// VerifyCatalogOptions parameterises VerifyCatalog.
type VerifyCatalogOptions struct {
	// ExpectedMerchant pins the catalog's merchant member byte-for-byte. It
	// is required: an empty value fails with invalid_options before any
	// network or cryptographic work.
	ExpectedMerchant string
	// Now overrides the wall clock; zero means time.Now().
	Now time.Time
	// CreatedSkewSeconds overrides the default forward skew window of the
	// signature's created parameter.
	CreatedSkewSeconds int
	// JWKSCache memoises the fetch when VerifyCatalog is given a JWKS URL.
	JWKSCache *JWKSCache
	// HTTPClient is the client for a JWKS fetch without a JWKSCache.
	HTTPClient *http.Client
	// Observer, when set, receives the verification hooks of this call and
	// the JWKS fetch hooks of a fetch made without a JWKSCache.
	Observer Observer
}

// -------------------------------------------------------------------------
// Canonical helpers
// -------------------------------------------------------------------------

func formatIsoUtc(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05Z")
}

func parseIsoUtc(value string) (int64, error) {
	if !strings.HasSuffix(value, "Z") {
		return 0, newError(
			"catalog_signature_malformed",
			fmt.Sprintf("catalog timestamp %q must be UTC (Z suffix)", value),
		)
	}
	t, err := time.Parse("2006-01-02T15:04:05Z", value)
	if err != nil {
		return 0, newError(
			"catalog_signature_malformed",
			fmt.Sprintf("catalog timestamp %q is not ISO-8601: %v", value, err),
		)
	}
	return t.Unix(), nil
}

func itemCanonicalBody(item CatalogItem) map[string]interface{} {
	body := map[string]interface{}{
		"@type":        "Offer",
		"sku":          item.SKU,
		"name":         item.Name,
		"amount_minor": item.AmountMinor,
		"currency":     item.Currency,
		"in_stock":     item.InStock,
		"offer_url":    item.OfferURL,
	}
	if item.ImageURL != "" {
		body["image_url"] = item.ImageURL
	}
	if item.Description != "" {
		body["description"] = item.Description
	}
	return body
}

func itemDigest(item CatalogItem) (string, error) {
	canonical, err := canonicalJSON(itemCanonicalBody(item))
	if err != nil {
		return "", err
	}
	d := sha256.Sum256(canonical)
	return b64URLEncode(d[:]), nil
}

func stripSignatureFields(body map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(body))
	for k, v := range body {
		if k == "signature" || k == "signature_input" || k == "content_digest" {
			continue
		}
		out[k] = v
	}
	return out
}

// -------------------------------------------------------------------------
// ServeCatalog
// -------------------------------------------------------------------------

// ServeCatalog builds a signed OID4ACCatalog page body the merchant
// can return from a `GET /.well-known/oid4ac-catalog` handler.
func ServeCatalog(opts ServeCatalogOptions) (map[string]interface{}, error) {
	page := opts.Page
	if page == 0 {
		page = 1
	}
	if page < 1 {
		return nil, fmt.Errorf("page must be >= 1, got %d", page)
	}
	pageSize := opts.PageSize
	if pageSize == 0 {
		pageSize = DefaultCatalogPageSize
	}
	if pageSize < 1 {
		return nil, fmt.Errorf("pageSize must be >= 1, got %d", pageSize)
	}
	ttl := opts.TTLSeconds
	if ttl == 0 {
		ttl = DefaultCatalogTTLSeconds
	}
	if ttl <= 0 || ttl > maxCatalogTTLSeconds {
		return nil, fmt.Errorf(
			"ttlSeconds must be in (0, %d], got %d",
			maxCatalogTTLSeconds, ttl,
		)
	}
	label := opts.Label
	if label == "" {
		label = "catalog-sig"
	}

	totalItems := len(opts.Items)
	totalPages := 1
	if totalItems > 0 {
		totalPages = (totalItems + pageSize - 1) / pageSize
		if totalPages < 1 {
			totalPages = 1
		}
	}
	start := (page - 1) * pageSize
	end := start + pageSize
	if start > totalItems {
		start = totalItems
	}
	if end > totalItems {
		end = totalItems
	}
	pageItems := opts.Items[start:end]

	var nowUnix int64
	if !opts.Now.IsZero() {
		nowUnix = opts.Now.Unix()
	} else {
		nowUnix = time.Now().Unix()
	}
	expiresAt := nowUnix + int64(ttl)

	catalogURL := opts.CatalogURL
	if catalogURL == "" {
		catalogURL = strings.TrimRight(opts.MerchantAudience, "/") + DefaultCatalogPath
	}

	nextLink := ""
	if page < totalPages {
		parsed, err := url.Parse(catalogURL)
		if err != nil {
			return nil, fmt.Errorf("CatalogURL parse failed: %w", err)
		}
		path := parsed.Path
		if path == "" {
			path = DefaultCatalogPath
		}
		nextLink = fmt.Sprintf("%s?page=%d", path, page+1)
	}

	itemsJSON := make([]map[string]interface{}, 0, len(pageItems))
	for _, item := range pageItems {
		body := itemCanonicalBody(item)
		digest, err := itemDigest(item)
		if err != nil {
			return nil, fmt.Errorf("item digest failed for %q: %w", item.SKU, err)
		}
		body["offer_digest"] = digest
		itemsJSON = append(itemsJSON, body)
	}

	// JSON null encodes to `null`; an absent next pointer should
	// serialise as null per the wire spec.
	var nextField interface{}
	if nextLink == "" {
		nextField = nil
	} else {
		nextField = nextLink
	}

	itemsList := make([]interface{}, 0, len(itemsJSON))
	for _, body := range itemsJSON {
		itemsList = append(itemsList, body)
	}

	integrityBody := map[string]interface{}{
		"@context":     CatalogContextIRI,
		"@type":        CatalogType,
		"merchant":     opts.MerchantAudience,
		"version":      CatalogVersion,
		"catalog_url":  catalogURL,
		"generated_at": formatIsoUtc(time.Unix(nowUnix, 0).UTC()),
		"expires_at":   formatIsoUtc(time.Unix(expiresAt, 0).UTC()),
		"page": map[string]interface{}{
			"number":      int64(page),
			"size":        int64(pageSize),
			"total_pages": int64(totalPages),
			"total_items": int64(totalItems),
		},
		"next":  nextField,
		"items": itemsList,
	}

	canonical, err := canonicalJSON(integrityBody)
	if err != nil {
		return nil, fmt.Errorf("canonicalise body failed: %w", err)
	}
	bodyDigest := sha256.Sum256(canonical)
	contentDigestHeader := "sha-256=:" + base64.StdEncoding.EncodeToString(bodyDigest[:]) + ":"

	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return nil, fmt.Errorf("nonce read failed: %w", err)
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes)

	components := []string{
		"@method",
		"@target-uri",
		"@authority",
		"content-type",
		"content-digest",
	}
	componentsSerialised := make([]string, len(components))
	for i, c := range components {
		componentsSerialised[i] = fmt.Sprintf("%q", c)
	}

	if !isMLDSA65(opts.MerchantSigningKey) {
		return nil, fmt.Errorf("MerchantSigningKey must be an ML-DSA-65 key")
	}
	alg := MLDSA65HTTPSigAlg

	paramsValue := fmt.Sprintf(
		"(%s);keyid=%q;created=%d;expires=%d;alg=%q;nonce=%q",
		strings.Join(componentsSerialised, " "),
		opts.KeyID, nowUnix, expiresAt, alg, nonce,
	)
	signatureInputHeader := label + "=" + paramsValue

	signatureBase, err := buildSignatureBase(signatureBaseArgs{
		Components: components,
		Params: map[string]string{
			"keyid":   opts.KeyID,
			"created": fmt.Sprintf("%d", nowUnix),
			"expires": fmt.Sprintf("%d", expiresAt),
			"alg":     alg,
			"nonce":   nonce,
		},
		Method:              "GET",
		TargetURI:           catalogURL,
		ContentType:         "application/json",
		ContentDigestHeader: contentDigestHeader,
	})
	if err != nil {
		return nil, err
	}
	rawSig, err := signMLDSA65(opts.MerchantSigningKey, signatureBase)
	if err != nil {
		return nil, err
	}
	signatureHeader := label + "=:" + base64.StdEncoding.EncodeToString(rawSig) + ":"

	out := make(map[string]interface{}, len(integrityBody)+3)
	for k, v := range integrityBody {
		out[k] = v
	}
	out["signature_input"] = signatureInputHeader
	out["signature"] = signatureHeader
	out["content_digest"] = contentDigestHeader
	return out, nil
}

// -------------------------------------------------------------------------
// VerifyCatalog
// -------------------------------------------------------------------------

// VerifyCatalog verifies a signed catalog page: the pinned context and type,
// the merchant, the expiry, the body digest, the RFC 9421 signature over the
// page, and the item digests. opts.ExpectedMerchant is required.
//
// merchantJWKSURL is the merchant JWKS, either a *JWKSet or the https URL of
// one (a string); any other value, and an http URL that is not localhost,
// fails with invalid_options. The signature check shares its implementation
// with VerifyOffer. A nil ctx means context.Background().
func VerifyCatalog(
	ctx context.Context,
	catalog map[string]interface{},
	merchantJWKSURL interface{},
	opts VerifyCatalogOptions,
) (*VerifiedCatalog, error) {
	return observeVerify(opts.Observer, VerifyCatalogName, func() (*VerifiedCatalog, error) {
		return verifyCatalog(ctx, catalog, merchantJWKSURL, opts)
	})
}

func verifyCatalog(
	ctx context.Context,
	catalog map[string]interface{},
	merchantJWKSURL interface{},
	opts VerifyCatalogOptions,
) (*VerifiedCatalog, error) {
	if opts.ExpectedMerchant == "" {
		return nil, newOptionError(
			"ExpectedMerchant is required: pass the merchant the catalog must belong to",
		)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	switch v := merchantJWKSURL.(type) {
	case *JWKSet:
		if v == nil {
			return nil, newOptionError("merchantJWKSURL must not be a nil *JWKSet")
		}
	case JWKSet:
	case string:
	default:
		return nil, newOptionError(
			fmt.Sprintf("merchantJWKSURL must be a *JWKSet or a JWKS URL string, got %T", merchantJWKSURL),
		)
	}
	if catalog == nil {
		return nil, newError("catalog_signature_malformed", "catalog must not be nil")
	}
	for _, required := range []string{"@context", "@type", "merchant", "version", "items"} {
		if _, ok := catalog[required]; !ok {
			return nil, newError(
				"catalog_signature_malformed",
				fmt.Sprintf("catalog response missing required field %q", required),
			)
		}
	}
	if v, _ := catalog["@context"].(string); v != CatalogContextIRI {
		return nil, newError(
			"catalog_context_mismatch",
			fmt.Sprintf(
				"catalog @context %q does not match the pinned value %q",
				v, CatalogContextIRI,
			),
		)
	}
	if v, _ := catalog["@type"].(string); v != CatalogType {
		return nil, newError(
			"catalog_type_mismatch",
			fmt.Sprintf(
				"catalog @type %q does not match the pinned value %q",
				v, CatalogType,
			),
		)
	}
	for _, required := range []string{"signature", "signature_input", "content_digest", "catalog_url"} {
		if _, ok := catalog[required]; !ok {
			return nil, newError(
				"catalog_signature_malformed",
				fmt.Sprintf("catalog response missing signature member %q", required),
			)
		}
	}

	if merchant, _ := catalog["merchant"].(string); merchant != opts.ExpectedMerchant {
		return nil, newError(
			"catalog_merchant_mismatch",
			fmt.Sprintf(
				"catalog merchant %q does not match expected %q",
				merchant, opts.ExpectedMerchant,
			),
		)
	}

	generatedAtStr, _ := catalog["generated_at"].(string)
	expiresAtStr, _ := catalog["expires_at"].(string)
	generatedAt, err := parseIsoUtc(generatedAtStr)
	if err != nil {
		return nil, err
	}
	expiresAt, err := parseIsoUtc(expiresAtStr)
	if err != nil {
		return nil, err
	}

	var nowUnix int64
	if !opts.Now.IsZero() {
		nowUnix = opts.Now.Unix()
	} else {
		nowUnix = time.Now().Unix()
	}
	if expiresAt <= nowUnix {
		return nil, newError(
			"catalog_expired",
			fmt.Sprintf("catalog body expired at %d (now=%d)", expiresAt, nowUnix),
		)
	}

	integrity := stripSignatureFields(catalog)
	canonical, err := canonicalJSON(integrity)
	if err != nil {
		return nil, newError(
			"catalog_signature_malformed",
			fmt.Sprintf("canonical body failed: %v", err),
		)
	}
	bodyDigest := sha256.Sum256(canonical)
	expectedDigest := "sha-256=:" + base64.StdEncoding.EncodeToString(bodyDigest[:]) + ":"
	if got, _ := catalog["content_digest"].(string); got != expectedDigest {
		return nil, newError(
			"catalog_body_digest_mismatch",
			"content_digest field does not match the canonical body's SHA-256",
		)
	}

	// The merchant JWKS is a pre-fetched JWKSet or a URL. A URL is fetched
	// (through the cache when there is one) inside verifyOffer, after the
	// algorithm gate, so a catalog signed with a refused algorithm costs
	// no network call.
	loadJWKS := func() (*JWKSet, error) {
		switch v := merchantJWKSURL.(type) {
		case *JWKSet:
			return v, nil
		case JWKSet:
			return &v, nil
		}
		url := merchantJWKSURL.(string)
		var j *JWKSet
		var jerr error
		if opts.JWKSCache != nil {
			j, jerr = opts.JWKSCache.Get(ctx, url, false)
		} else {
			j, jerr = FetchJWKS(ctx, url, FetchJWKSOptions{Client: opts.HTTPClient, Observer: opts.Observer})
		}
		if jerr != nil {
			return nil, newErrorWithCause("jwks_fetch_failed", jerr.Error(), jerr)
		}
		return j, nil
	}

	headers := OfferSignatureHeaders{
		SignatureInput: stringOf(catalog["signature_input"]),
		Signature:      stringOf(catalog["signature"]),
		ContentDigest:  stringOf(catalog["content_digest"]),
		ContentType:    "application/json",
		Method:         "GET",
		TargetURI:      stringOf(catalog["catalog_url"]),
	}
	verifyOpts := VerifyOfferOptions{
		CreatedSkewSeconds: opts.CreatedSkewSeconds,
		maxLifetimeSeconds: maxCatalogTTLSeconds,
	}
	if !opts.Now.IsZero() {
		verifyOpts.Now = opts.Now
	}
	offerResult, err := verifyOffer(integrity, headers, loadJWKS, verifyOpts)
	if err != nil {
		var ve *VerifyError
		// Only the offer_ codes are re-tagged; jwks_fetch_failed passes
		// through with its cause.
		if errors.As(err, &ve) {
			if !strings.HasPrefix(ve.Code, "offer_") {
				return nil, err
			}
			newCode := strings.Replace(ve.Code, "offer_", "catalog_", 1)
			return nil, newError(newCode, ve.Message)
		}
		return nil, newError("catalog_signature_malformed", err.Error())
	}

	pageRaw, _ := catalog["page"].(map[string]interface{})
	if pageRaw == nil {
		return nil, newError(
			"catalog_signature_malformed",
			"page field must be an object",
		)
	}
	var page CatalogPage
	for _, member := range []struct {
		key string
		dst *int
	}{
		{"number", &page.Number},
		{"size", &page.Size},
		{"total_pages", &page.TotalPages},
		{"total_items", &page.TotalItems},
	} {
		n, ok := numberToInt64(pageRaw[member.key])
		if !ok || n < 0 || n > maxSafeInteger {
			return nil, newError(
				"catalog_signature_malformed",
				fmt.Sprintf("page.%s must be a non-negative integer, got %v", member.key, pageRaw[member.key]),
			)
		}
		*member.dst = int(n)
	}

	itemsRaw, ok := catalog["items"].([]interface{})
	if !ok {
		return nil, newError(
			"catalog_signature_malformed",
			"items field must be a list",
		)
	}
	items := make([]CatalogItem, 0, len(itemsRaw))
	for index, raw := range itemsRaw {
		entry, eok := raw.(map[string]interface{})
		if !eok {
			return nil, newError(
				"catalog_signature_malformed",
				fmt.Sprintf("items[%d] is not an object", index),
			)
		}
		item, ierr := catalogItemFromEntry(index, entry)
		if ierr != nil {
			return nil, ierr
		}
		if claimed, has := entry["offer_digest"]; has {
			recomputed, derr := itemDigest(item)
			if derr != nil {
				return nil, newError("catalog_signature_malformed", derr.Error())
			}
			if stringOf(claimed) != recomputed {
				return nil, newError(
					"catalog_item_digest_mismatch",
					fmt.Sprintf(
						"item %q carries offer_digest %q but recomputed digest is %q",
						item.SKU, stringOf(claimed), recomputed,
					),
				)
			}
		}
		items = append(items, item)
	}

	nextLink := ""
	if v, ok := catalog["next"].(string); ok {
		nextLink = v
	}

	return &VerifiedCatalog{
		Merchant:    stringOf(catalog["merchant"]),
		Version:     stringOf(catalog["version"]),
		GeneratedAt: generatedAt,
		ExpiresAt:   expiresAt,
		Page:        page,
		Next:        nextLink,
		Items:       items,
		KeyID:       offerResult.KeyID,
		Alg:         offerResult.Alg,
	}, nil
}

// catalogItemFromEntry reads one catalog item, refusing a member of the
// wrong type: sku, name, currency and offer_url are strings, amount_minor
// is an integer, in_stock is a boolean, and image_url and description are
// strings when present.
func catalogItemFromEntry(index int, entry map[string]interface{}) (CatalogItem, error) {
	var item CatalogItem
	malformed := func(key, want string) error {
		return newError(
			"catalog_signature_malformed",
			fmt.Sprintf("items[%d].%s must be %s", index, key, want),
		)
	}
	for _, member := range []struct {
		key      string
		dst      *string
		optional bool
	}{
		{"sku", &item.SKU, false},
		{"name", &item.Name, false},
		{"currency", &item.Currency, false},
		{"offer_url", &item.OfferURL, false},
		{"image_url", &item.ImageURL, true},
		{"description", &item.Description, true},
	} {
		raw, present := entry[member.key]
		if !present && member.optional {
			continue
		}
		s, ok := raw.(string)
		if !ok {
			return item, malformed(member.key, "a string")
		}
		*member.dst = s
	}
	amount, ok := numberToInt64(entry["amount_minor"])
	if !ok {
		return item, malformed("amount_minor", "an integer")
	}
	item.AmountMinor = amount
	inStock, ok := entry["in_stock"].(bool)
	if !ok {
		return item, malformed("in_stock", "a boolean")
	}
	item.InStock = inStock
	return item, nil
}

// -------------------------------------------------------------------------
// Selection helpers
// -------------------------------------------------------------------------

// PickInStock returns the subset of items currently in stock.
func PickInStock(items []CatalogItem) []CatalogItem {
	out := make([]CatalogItem, 0, len(items))
	for _, item := range items {
		if item.InStock {
			out = append(out, item)
		}
	}
	return out
}

// PickCheapestMatching returns the cheapest in-stock item whose SKU
// matches the pattern, or nil when no item qualifies. The pattern is
// a substring filter (case-insensitive); when it contains "*" the
// matcher uses a glob-to-regex conversion.
func PickCheapestMatching(items []CatalogItem, skuPattern string) *CatalogItem {
	candidates := PickInStock(items)
	if len(candidates) == 0 {
		return nil
	}
	var matcher func(string) bool
	if strings.Contains(skuPattern, "*") {
		escaped := regexp.QuoteMeta(skuPattern)
		// Restore the wildcard.
		escaped = strings.ReplaceAll(escaped, regexp.QuoteMeta("*"), ".*")
		regex, err := regexp.Compile("(?i)^" + escaped + "$")
		if err != nil {
			return nil
		}
		matcher = func(sku string) bool { return regex.MatchString(sku) }
	} else {
		needle := strings.ToLower(skuPattern)
		matcher = func(sku string) bool {
			return strings.Contains(strings.ToLower(sku), needle)
		}
	}
	matching := make([]CatalogItem, 0, len(candidates))
	for _, item := range candidates {
		if matcher(item.SKU) {
			matching = append(matching, item)
		}
	}
	if len(matching) == 0 {
		return nil
	}
	sort.SliceStable(matching, func(i, j int) bool {
		if matching[i].AmountMinor != matching[j].AmountMinor {
			return matching[i].AmountMinor < matching[j].AmountMinor
		}
		return matching[i].SKU < matching[j].SKU
	})
	winner := matching[0]
	return &winner
}

// -------------------------------------------------------------------------
// Reflective helper (catalog payloads come back from json.Unmarshal
// with type interface{}; this flattens a string member)
// -------------------------------------------------------------------------

func stringOf(v interface{}) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
