# Changelog

All notable changes to `github.com/oid4pay/oid4ac-go` are documented
here. This file follows the [Keep a Changelog](https://keepachangelog.com/)
format and the module follows [Semantic Versioning](https://semver.org/).

## 0.1.0 - Initial public release

The OID4Pay merchant SDK for Go: it verifies OID4Pay protocol artifacts on
the merchant side and signs the merchant's own offers and catalogs.

- Requires Go 1.27 or later: ML-DSA-65 comes from the standard library
  `crypto/mldsa`.
- ML-DSA-65 only (RFC 9964, FIPS 204). Every OID4Pay signature uses one
  algorithm; EdDSA, ES256, HS256, RS256, PS256 and `alg=none` are refused
  at the header, before a key is looked up. Keys are AKP JWKs with `alg`
  `ML-DSA-65`; an OKP or EC key is refused wherever a key enters. A JWKS is
  parsed by skipping members that are not ML-DSA-65 signing keys.
- `VerifyMandate` verifies SD-JWT VC mandates: issuer JWT (`typ`
  `dc+sd-jwt` or `vc+sd-jwt`) against the Authorization Server JWKS, every
  mandate claim, the merchant audience (RFC 8707), and the Key-Binding JWT
  (holder proof, `sd_hash`, nonce, audience). Holder binding through
  `cnf.jkt` (RFC 9449) or `cnf.jwk` (RFC 7800, RFC 7638 thumbprint).
  `ExpectedIssuer` and `ExpectedNonce` are required: a missing or empty
  value fails with `invalid_options` before any network or cryptographic
  work, and there is no opt-out.
  A call that configures only trusted issuers (at least one entry, and no AS
  JWKS) needs no expected issuer, since the list is the pin; an empty list
  does not satisfy the requirement, and an AS JWKS next to trusted issuers
  needs the expected issuer. A mandate whose `iss` differs from `ExpectedIssuer`, or
  whose `_sd_alg` is not `sha-256`, is refused. Setting both `JWKS` and
  `JWKSURL` is `invalid_options`. Optional pins: `ExpectedOfferDigest`,
  `ExpectedAmountMinor`, `ExpectedCurrency`, `ExpectedPayee`.
- Strict SD-JWT disclosure handling: reserved or colliding disclosure names,
  repeated digests and nested or recursive selective disclosure are refused
  with `invalid_mandate_format`.
- Trusted third-party issuers through `VerifyMandateOptions.TrustedIssuers`:
  SD-JWT VC credentials from explicitly listed issuers (AP2 or Verifiable
  Intent shaped) verify under that issuer's own algorithm (`EdDSA` or
  `ES256`). This is the one classical-signature path; it lives in
  `trusted_issuers.go`, and an OID4Pay mandate never verifies on it.
- `VerifyOffer`, `VerifyCatalog`, `SignOffer` and `ServeCatalog`: RFC 9421
  HTTP Message Signatures with `alg="ml-dsa-65"`, covering `@method`,
  `@target-uri`, `@authority`, `content-type` and `content-digest`, with
  `created`, `expires`, `nonce` and `keyid`; `Content-Digest` over the
  canonical body; a lifetime capped at 300 seconds for offers and 600 seconds
  for catalogs (`offer_signature_lifetime_exceeded`,
  `catalog_signature_lifetime_exceeded`). A KB-JWT payload that is not a
  JSON object is `kb_jwt_payload_invalid`.
  `VerifyOfferOptions.ExpectedTargetURI` and
  `VerifyCatalogOptions.ExpectedMerchant` are required (`invalid_options`).
  Catalog members of the wrong type fail with `catalog_signature_malformed`.
  Selection helpers `PickCheapestMatching` and `PickInStock`.
- Key and JWS helpers: `GenerateMLDSA65Key`, `MLDSA65KeyFromSeed`,
  `MLDSA65KeyFromPrivateJWK`, `MLDSA65PublicJWK`, `MLDSA65PrivateJWK`,
  `MLDSA65PublicKeyFromJWK`, `MLDSA65Thumbprint`, `SignCompactJWS` and
  `VerifyCompactJWS`. The RFC 9964 Appendix A vector is reproduced in the
  tests.
- Errors: `*VerifyError` with a stable string `Code` for verification
  failures and `*NetworkError` (with `Retryable`) for JWKS fetch failures.
  `*VerifyError` has `Unwrap`, so `errors.As` and `AsNetworkError` reach the
  `*NetworkError` behind a `jwks_fetch_failed` error from `VerifyMandate` or
  `VerifyCatalog`. Malformed input returns a typed error, never a panic.
- JWKS fetch: https only (http is accepted for `localhost`, `127.0.0.1` and
  `::1`; `jwks_url_insecure`, `jwks_url_invalid`), no redirect ever followed
  (`jwks_redirect_refused`), a 1 MiB body cap (`jwks_body_too_large`), a
  5 second per-attempt timeout, retry with exponential backoff
  and jitter on 5xx and transport errors (4xx surfaces immediately), and a
  thread-safe in-process `JWKSCache` that keeps a document for the shorter
  of its TTL and the response `max-age` (300 seconds is the default and the
  ceiling), skips `no-store`, and
  refetches on a `kid` miss.
- Observability: an `Observer` hook interface (no-op by default). The
  verification hooks fire from `VerifyMandate`, `VerifyOffer` and
  `VerifyCatalog` (set `Observer` in their options) and the JWKS hooks fire
  from every fetch. An opt-in OpenTelemetry adapter lives in the subpackage
  `github.com/oid4pay/oid4ac-go/otel` (`NewObserver`, `NewTransport`); the
  root package imports no OpenTelemetry module. W3C Trace Context
  propagation and three named metrics.
- `examples/try-the-verifier`: mints a sample mandate with a stand-in issuer
  and shows what a merchant accepts and refuses. Offline, no payment.

[Keep a Changelog]: https://keepachangelog.com/
[Semantic Versioning]: https://semver.org/
