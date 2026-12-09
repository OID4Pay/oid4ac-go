# github.com/oid4pay/oid4ac-go

[![Go Reference](https://pkg.go.dev/badge/github.com/oid4pay/oid4ac-go.svg)](https://pkg.go.dev/github.com/oid4pay/oid4ac-go)
[![license](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)

The OID4Pay merchant SDK for Go. Verifies SD-JWT VC mandates and
RFC 9421 signed offers against the OID4Pay protocol surface.

Stability: beta (`0.1.x`). Semantic Versioning: additive fields ride
a minor bump; wire-version bumps land via a major release. Releases are
tagged `vX.Y.Z` (for example `v0.1.0`).

## Requirements

Go 1.27 or later. OID4Pay signs with ML-DSA-65, which this module takes
from the standard library `crypto/mldsa`; that package first ships in
Go 1.27.

## Try the verifier

`examples/try-the-verifier` mints a fresh sample mandate with a stand-in issuer,
checks it with `VerifyMandate`, and then shows what a merchant refuses: a
different order, an amount over the limit, another shop, an expired mandate and
another agent. It runs offline and makes no payment.

```sh
go run github.com/oid4pay/oid4ac-go/examples/try-the-verifier@latest
```

## Install

Inside a Go module (a directory with a `go.mod`):

```sh
go get github.com/oid4pay/oid4ac-go@v0.1.0
```

`go get` outside a module fails; run `go mod init` first. The `go run` line
above needs no module.

## Quick start

`ExpectedIssuer` and `ExpectedNonce` are required. A call without them fails
with `invalid_options` before any network or cryptographic work, and there
is no opt-out. A call that configures only `TrustedIssuers` (at least one
entry, and no AS JWKS) needs no `ExpectedIssuer`: the list is the pin. An
empty list does not satisfy the requirement, and with an AS JWKS next to
`TrustedIssuers` the `ExpectedIssuer` is required.

A signature may live at most 300 seconds for an offer and 600 seconds for a
catalog (`expires - created`); a longer one fails with
`offer_signature_lifetime_exceeded` or `catalog_signature_lifetime_exceeded`.
A KB-JWT whose payload is not a JSON object fails with
`kb_jwt_payload_invalid`.

```go
result, err := oid4ac.VerifyMandate(presentation, "https://shop.example.com",
    oid4ac.VerifyMandateOptions{JWKS: asJWKS, ExpectedIssuer: "https://as.oid4pay.com",
        ExpectedNonce: nonce, ExpectedOfferDigest: digest})
if err != nil { return err }
fmt.Println("verified mandate", result.MandateID)
```

## Network policy: retries + structured errors

`FetchJWKS` and `JWKSCache` fetch a JWKS with these rules:

- The URL must be https. `http` is accepted only for `localhost`,
  `127.0.0.1` and `::1`. Anything else fails with `*NetworkError` code
  `jwks_url_insecure` (or `jwks_url_invalid` for a URL that is not an
  absolute URL), before a request is made.
- A redirect is never followed: any 3xx fails with `jwks_redirect_refused`,
  and the redirect target is not contacted.
- The body is read up to 1 MiB (`MaxJWKSBodyBytes`); a larger body fails
  with `jwks_body_too_large`.
- 5xx responses and transport errors retry with exponential backoff and
  jitter (3 retries, base 100ms, max 5s). 4xx responses return
  `*NetworkError` immediately with `Retryable: false`. Each attempt is
  bounded by a 5 second timeout.
- `JWKSCache` keeps a document for the shorter of its `TTL` and the
  response's `Cache-Control: max-age`, never more than 300 seconds (also
  the default when there is no header), skips a response marked
  `no-store`, and refetches when a presented `kid` is missing.

Verifier failures return `*VerifyError`. When a verification call fails
because the JWKS could not be fetched, the `*VerifyError` (code
`jwks_fetch_failed`) wraps the `*NetworkError`: `errors.As` reaches it, and
`oid4ac.AsNetworkError(err)` returns it, so you can branch on `Retryable`:

```go
if ne := oid4ac.AsNetworkError(err); ne != nil && ne.Retryable {
    // the JWKS endpoint is down; serve from a cached document or retry later
}
```

## Observability

An `Observer` receives the JWKS fetch hooks and the verification hooks
(`OnVerifyStart`, then `OnVerifyOK` or `OnVerifyError` with the
`VerifyError` code). Put it in the options of `VerifyMandate`,
`VerifyOffer` or `VerifyCatalog`, on `FetchJWKSOptions`, or on a
`JWKSCache`. The SDK recovers a panic raised by a hook.

```go
type myObserver struct{ oid4ac.NoopObserver }

func (myObserver) OnVerifyError(name, code string) { log.Printf("%s failed: %s", name, code) }

result, err := oid4ac.VerifyMandate(presentation, audience, oid4ac.VerifyMandateOptions{
    JWKS:           asJWKS,
    ExpectedIssuer: "https://as.oid4pay.com",
    ExpectedNonce:  nonce,
    Observer:       myObserver{},
})
```

The default is `oid4ac.NoopObserver{}`, which adds no overhead.

### OpenTelemetry adapter

The adapter lives in its own package,
`github.com/oid4pay/oid4ac-go/otel`. The root package imports no
OpenTelemetry module (`go list -deps github.com/oid4pay/oid4ac-go` lists
none), so a merchant that does not import the subpackage builds without
them. Spans, metrics and structured logs fire only after a consumer calls
`otel.NewObserver(otel.WithProviders(...))` or installs
`otel.NewTransport(...)` on its `http.Client`.

```go
import (
    "net/http"

    sdkotel "go.opentelemetry.io/otel"

    oid4ac "github.com/oid4pay/oid4ac-go"
    "github.com/oid4pay/oid4ac-go/otel"
)

providers := otel.Providers{
    TracerProvider: sdkotel.GetTracerProvider(),
    MeterProvider:  sdkotel.GetMeterProvider(),
}

obs, err := otel.NewObserver(otel.WithProviders(providers))
if err != nil { return err }

cache := oid4ac.NewJWKSCache()
cache.Observer = obs

tr, err := otel.NewTransport(http.DefaultTransport, otel.WithProviders(providers))
if err != nil { return err }
asClient := &http.Client{Transport: tr}

// Tag the next call as a PAR / token / status-list round-trip so the
// span and histogram label carry oid4pay.endpoint=par etc.
ctx := otel.WithEndpoint(req.Context(), otel.EndpointPAR)
resp, err := asClient.Do(req.WithContext(ctx))
```

Span shape (per round trip or verification call):

| Attribute | Type | Notes |
|---|---|---|
| `oid4pay.endpoint` | string | `par`, `token`, `jwks`, `status_list`, `verify_mandate`, ... |
| `oid4pay.status_code` | int | HTTP status, transport spans |
| `oid4pay.error_code` | string | failed spans |
| `oid4pay.mandate_id` | string | status list check spans |
| `oid4pay.alg` | string | DPoP proof spans |
| `oid4pay.dpop_jti` | string | DPoP proof spans |

W3C Trace Context (`traceparent` + `tracestate`) is injected into
every outbound request the wrapped `http.Client` makes.

Metrics:

| Metric | Type | Unit | Labels |
|---|---|---|---|
| `oid4pay_sdk_request_duration_seconds` | histogram (f64) | s | `endpoint`, `outcome` |
| `oid4pay_sdk_dpop_proof_total` | counter (i64) | | |
| `oid4pay_sdk_status_list_check_total` | counter (i64) | | `outcome` |

Consumer hooks for state the SDK does not own (DPoP proof creation,
W3C VC Status List check):

```go
obs.RecordDPoPProof(ctx, jti, oid4ac.MLDSA65)
obs.RecordStatusListCheck(ctx, mandateID, otel.OutcomeOK)
```

The structured-log fields use the consumer-supplied `otel.Logger` (`Info`
and `Error` with the standard `key, value` pair shape; pass any
`log/slog.Logger` or compatible shim). A nil `Logger` means spans and
metrics only.

## Usage

### Verify a mandate

```go
import oid4ac "github.com/oid4pay/oid4ac-go"

result, err := oid4ac.VerifyMandate(presentation, "https://shop.example.com", oid4ac.VerifyMandateOptions{
    JWKSURL:             "https://as.oid4pay.com/oauth/jwks.json",
    ExpectedIssuer:      "https://as.oid4pay.com",
    ExpectedNonce:       serverMintedNonce,
    ExpectedOfferDigest: offerDigest,
})
if err != nil {
    var ve *oid4ac.VerifyError
    if errors.As(err, &ve) {
        // branch on ve.Code
    }
    return err
}
fmt.Println(result.MandateID, result.AmountMinor, result.Currency)
```

### Accept credentials from trusted issuers (AP2, Verifiable Intent)

By default `VerifyMandate` accepts only mandates issued by the OID4Pay
Authorization Server. To also accept SD-JWT VC credentials from other
issuers, such as AP2 or Verifiable Intent shaped credentials, list
each issuer explicitly:

```go
cache := oid4ac.NewJWKSCache()
amount := int64(4200)
result, err := oid4ac.VerifyMandate(presentation, "https://shop.example.com", oid4ac.VerifyMandateOptions{
    // OID4Pay mandates: the AS issuer and its JWKS.
    JWKSURL:        "https://as.oid4pay.com/oauth/jwks.json",
    ExpectedIssuer: "https://as.oid4pay.com",
    JWKSCache:      cache,
    // Every other accepted issuer: exact `iss` to its JWKS (or https JWKS URL).
    TrustedIssuers: []oid4ac.TrustedIssuer{{
        Issuer:  "https://credentials.issuer.example",
        JWKSURL: "https://credentials.issuer.example/jwks.json",
        VCT:     []string{"mandate.checkout.1"},
    }},
    ExpectedNonce:       nonceYouMintedForThisPresentation,
    ExpectedAmountMinor: &amount,
    ExpectedCurrency:    "EUR",
    ExpectedPayee:       "https://shop.example.com",
})
if err != nil {
    return err
}
if result.Profile == oid4ac.ProfileOID4AC {
    // OID4Pay mandate: MandateID, AgentClientID and PrincipalID are set.
} else {
    // Trusted-issuer credential: see result.Issuer and result.VCT.
    // MandateID, AgentClientID and PrincipalID are empty when absent.
}
```

How a presentation is routed and checked:

- A non-nil `TrustedIssuers` slice (even an empty one) turns routing
  on; nil keeps the OID4Pay-only behaviour. The credential `iss`
  selects the profile: `ExpectedIssuer` selects the OID4Pay profile
  and the AS JWKS; an entry's `Issuer` selects that entry's JWKS. Any
  other `iss` fails with `untrusted_issuer` before a key is used.
  `ExpectedIssuer` is required when the AS JWKS and `TrustedIssuers`
  are both configured (`invalid_options`); a verifier that lists only
  trusted issuers needs none.
- OID4Pay mandates keep every requirement: `ML-DSA-65`, the OID4Pay
  `vct`, `oid4ac_version`, `mandate_id`, `agent_client_id` and `sub`.
  The AS issuer cannot be listed as a trusted issuer, and an OID4Pay
  mandate type from any other issuer is refused.
- A trusted-issuer credential is checked for its signature (`EdDSA`
  or `ES256`; an entry may narrow this with `Algorithms`), `typ`,
  `vct` (present, and in the entry's `VCT` list when set), `iat` and
  `exp` (both required), `nbf`, `aud` when present, holder binding,
  the KB-JWT (`typ`, `iat`, `aud`, `nonce`, `sd_hash`), `_sd_alg`
  (`sha-256` only, on both profiles), and the shape of `amount_minor`, `currency` and
  `merchant` when present. OID4Pay-only claims are not required.
- Issuer keys come only from the configured JWKS; `jku`, `x5c` and
  embedded `jwk` headers on the issuer JWT are never used. JWKS
  members are skipped when their key type does not match the
  algorithm, they carry private material, or their `kid`, `alg`,
  `use` or `key_ops` does not permit the verification. An issuer JWT
  carrying `b64` (`invalid_mandate_format`) or `crit`
  (`invalid_mandate_signature`) is refused. A JWKS URL must be https
  (http only for localhost, 127.0.0.1 and ::1) and goes through the same cache and `kid`-miss refresh as the AS
  JWKS (an entry may carry its own `JWKSCache`).
- `ExpectedAmountMinor`, `ExpectedCurrency` and `ExpectedPayee` (the
  `merchant` claim) apply to both profiles: when set, the credential
  must carry the claim with exactly that value.

Error codes specific to this path: `untrusted_issuer` and `issuer_config_invalid` (with
`TrustedIssuers`); `holder_binding_mismatch`, `amount_mismatch`,
`currency_mismatch` and `payee_mismatch` (both profiles).

Not supported yet: verification of a Verifiable Intent delegation
chain (each presentation is verified as a single credential), nested or
recursive selective disclosure (refused, see below), and claim names
other than `amount_minor`, `currency` and `merchant` for amount,
currency and payee.

### Verify a signed offer

```go
headers := oid4ac.OfferSignatureHeaders{
    SignatureInput: resp.Header.Get("Signature-Input"),
    Signature:      resp.Header.Get("Signature"),
    ContentDigest:  resp.Header.Get("Content-Digest"),
    ContentType:    resp.Header.Get("Content-Type"),
    Method:         "GET",
    TargetURI:      resp.Request.URL.String(),
}
_, err := oid4ac.VerifyOffer(body, headers, merchantJWKS, oid4ac.VerifyOfferOptions{
    ExpectedTargetURI: resp.Request.URL.String(), // required
})
```

`ExpectedTargetURI` is required (`invalid_options` when empty): pass the URL
you requested, so a signature minted for another URL is refused.

### Verify a signed catalog

```go
catalog, err := oid4ac.VerifyCatalog(ctx, body, merchantJWKS, oid4ac.VerifyCatalogOptions{
    ExpectedMerchant: "https://shop.example.com", // required
})
```

`body` is the decoded catalog page (`map[string]interface{}`) and the third
argument is a `*oid4ac.JWKSet` or an https JWKS URL string.
`ExpectedMerchant` is required (`invalid_options` when empty).

## Wire shapes

The SDK verifies these OID4Pay wire shapes:

- SD-JWT VC mandate (issuer JWT + disclosures + KB-JWT)
- RFC 9421 HTTP Message Signature for signed offers
- RFC 8707 audience binding
- The algorithm whitelist

Accepted SD-JWT VC shapes:

- Issuer JWT header `typ`: `dc+sd-jwt` or `vc+sd-jwt` (the SD-JWT VC
  media type is moving from the second to the first; both verify the
  same way). Any other `typ` is refused.
- A KB-JWT (`typ: kb+jwt`) is always required.
- Disclosures: top-level claims and elements of top-level arrays only.
  A disclosure named `_sd` or `...`, or named like a claim already at
  the top level (including `_sd_alg`), is refused; a digest may appear
  only once in the issuer payload; an `_sd` key or a `...` array
  element below the top level, in the payload or inside a disclosed
  value, is refused rather than skipped. All of these fail with
  `invalid_mandate_format`.
- Holder binding: `cnf.jkt` (RFC 9449) or `cnf.jwk` (RFC 7800). For
  `cnf.jwk` the SDK computes the RFC 7638 thumbprint; a credential
  carrying both must have them agree (`holder_binding_mismatch`). The
  KB-JWT key is a header `jwk` whose thumbprint matches the binding, or
  the `cnf.jwk` key itself. `result.CnfJKT` is the holder key
  thumbprint either way.
- Holder keys of an OID4Pay mandate: AKP ML-DSA-65 (`{"kty":"AKP","alg":"ML-DSA-65","pub":...}`),
  in `cnf.jwk` or the KB-JWT header `jwk`. An OKP or EC key is refused where
  it enters. A trusted issuer's holders keep Ed25519 or P-256.
- Sizes: a presentation is about 14 KB (the issuer JWT about 5.3 KB, the
  KB-JWT, which carries the holder's 1952-byte public key, about 8.2 KB).
  Carry it in a request body; in a header it exceeds nginx's default 8 KB
  header buffer.

## Canonical JSON interop

Catalog and offer bodies are canonicalised before they are hashed or
signed, so a digest can be recomputed by an implementation in any
language. String fields keep non-ASCII text (accented names like `café`
or `naïve`), the characters `<`, `>`, and `&`, and the line and
paragraph separators U+2028 and U+2029 as raw UTF-8; Go's default
`encoding/json` escapes them, this SDK does not.

## Algorithm whitelist

OID4Pay signs with ML-DSA-65 (RFC 9964, FIPS 204) and nothing else. The
SDK accepts exactly these algorithms, and checks the algorithm before any
key is looked up:

| Surface | Accepted | Refused |
|---|---|---|
| SD-JWT VC issuer JWT, OID4Pay AS | `ML-DSA-65` | `EdDSA`, `ES256`, `none`, `HS256`, `RS256`, `PS256` |
| KB-JWT of an OID4Pay mandate | `ML-DSA-65` | `EdDSA`, `ES256`, `none`, `HS256`, `RS256`, `PS256` |
| Signed offer (RFC 9421) | `ml-dsa-65` | `ed25519`, `ecdsa-p256-sha256`, `hmac-sha256`, `rsa-pss-sha512` |
| Signed catalog (RFC 9421) | `ml-dsa-65` | `ed25519`, `ecdsa-p256-sha256`, `hmac-sha256`, `rsa-pss-sha512` |
| SD-JWT VC issuer JWT and KB-JWT, trusted issuer | `EdDSA`, `ES256` | `none`, `HS256`, `RS256`, `PS256` |

- A key is an AKP JWK with JOSE `alg` `ML-DSA-65` and a 1952-byte `pub`.
  The JOSE name (`ML-DSA-65`) and the RFC 9421 name (`ml-dsa-65`) do not
  stand in for each other: a JWK that says `ml-dsa-65` is refused.
- A JWKS is parsed by skipping: members that are not ML-DSA-65 signing
  keys (an X25519 `use: "enc"` key, a key for another protocol) are passed
  over; only the key a `kid` or `keyid` names is judged.
- Signatures are pure ML-DSA-65 with an empty context, 3309 bytes. Signing
  is hedged, so two signatures of one message differ.
- The trusted-issuer row is the one classical path: another party's
  credential is signed under that party's protocol. It lives in
  `trusted_issuers.go` and can be removed in one step.

Signing: `SignOffer` and `ServeCatalog` take an `*mldsa.PrivateKey`
(`oid4ac.MLDSA65KeyFromSeed`, `oid4ac.MLDSA65KeyFromPrivateJWK`, or
`oid4ac.GenerateMLDSA65Key` for a new one); `MLDSA65PublicJWK` is the key
to publish. `SignCompactJWS` and `VerifyCompactJWS` are the compact JWS
under the same rules.

## Threat model: what we verify and what we don't

The SDK is the merchant-side verifier. The merchant runs it inside
their own service, so application-local state (mandate replay store,
per-store rate limiters, shared JWKS cache) lives in merchant
infrastructure, not in the SDK.

**The SDK verifies:**

- The SD-JWT VC issuer JWT signature against the AS JWKS, with an
  explicit `ML-DSA-65`-only algorithm whitelist checked before the JWKS
  is read. `EdDSA`, `ES256`, `alg=none`, `HS256` and `RS256` are refused.
- With `TrustedIssuers`: the issuer JWT `iss` is in the configured
  list, and the signature verifies under that issuer's own JWKS
  (`EdDSA` or `ES256`).
- Every canonical SD-JWT VC claim (`iss`, `vct`, `oid4ac_version`,
  `iat`, `exp`, `cnf.jkt` or `cnf.jwk`, `mandate_id`,
  `agent_client_id`, `sub`) for OID4Pay mandates; the shared claims
  listed above for trusted-issuer credentials.
- The merchant audience appears in the mandate's `aud` claim
  (RFC 8707). A trusted-issuer credential without `aud` is bound to
  the merchant by the KB-JWT `aud` alone.
- The Key-Binding JWT: `typ`, `alg`, key bound by `cnf.jkt` or
  `cnf.jwk`, signature, `iat` window, `aud`, `nonce` (always checked against `ExpectedNonce`),
  and `sd_hash` over the SD-JWT VC bytes.
- The RFC 9421 signed offer / catalog: `expires > now`, `created`
  skew, mandatory components (`@method`, `@target-uri`,
  `@authority`, `content-type`, `content-digest`), `Content-Digest`
  matches the canonical SHA-256 of the body, signature verifies
  under the merchant's per-store JWKS key.
- The optional disclosed `offer_digest` claim against the digest
  the caller pins via `ExpectedOfferDigest`.

**The SDK does NOT verify:**

- **Single-use of the mandate's `mandate_id`.** A presented mandate
  could be replayed against the merchant; the SDK has no per-call
  state. Merchants MUST persist `mandate_id` (with TTL = `exp`) and
  refuse a second presentation. A trusted-issuer credential may have
  no `mandate_id`: key the store on its `jti` when present, else on
  the SHA-256 of the issuer JWT payload segment. Never key it on the
  signature or the whole presentation string: ECDSA signatures are
  malleable, so one credential can be presented with different
  signature bytes.
- **First-use of the `nonce`.** The merchant mints a fresh nonce
  per pending presentation and passes it as `ExpectedNonce`. The
  SDK checks equality. The merchant MUST persist the nonce so a
  KB-JWT minted against a captured nonce cannot replay.
- **JWKS cache invalidation across processes.** The `JWKSCache` is
  per-process. A multi-replica Go merchant SHOULD share a JWKS
  cache via Redis or pass a pre-fetched JWKS to the verifier from
  a central refresh goroutine.
- **Rate-limiting / abuse detection.** A merchant SHOULD wrap the
  verifier call in a per-`AgentClientID` rate limiter so a brute-
  force agent cannot exhaust the JWKS-fetch budget.

## Error semantics

Verifier paths return a `*VerifyError`. Branch on `(*VerifyError).Code` to
discriminate the failure mode; the codes are stable strings. Malformed input
(a bad presentation, header, catalog member or option) returns a
`*VerifyError` too; the SDK does not panic on it. A missing or contradictory
option returns code `invalid_options` and its message names the option.

`*VerifyError` has an `Unwrap` method. A failed JWKS fetch surfaces as code
`jwks_fetch_failed` wrapping the `*NetworkError`, which `errors.As` and
`oid4ac.AsNetworkError` reach.

## Version compatibility

| SDK version | OID4AC wire version | Signatures |
|---|---|---|
| 0.1.x | 1.0 | ML-DSA-65 only; requires Go 1.27 (`crypto/mldsa`) |

Wire-version bumps land via a major SDK release; additive fields
ride a minor bump.

## Licence

MIT
