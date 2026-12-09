// Package oid4ac is the OID4Pay merchant SDK for Go.
//
// It verifies the artifacts an OID4Pay merchant receives and signs the ones
// it publishes. It needs Go 1.27 or later, because ML-DSA-65 comes from the
// standard library package crypto/mldsa.
//
// # Verifying a mandate
//
// [VerifyMandate] checks an SD-JWT VC mandate presentation: the issuer JWT
// against the Authorization Server JWKS, every mandate claim, the merchant
// audience, and the Key-Binding JWT (holder proof, sd_hash, nonce and
// audience). Two options are required, and a call without them fails with
// code invalid_options before any network or cryptographic work:
//
//   - ExpectedIssuer, the exact iss the mandate must carry. A verifier never
//     accepts an iss outside its configured list: with TrustedIssuers the
//     list is ExpectedIssuer plus those entries, and the trusted-issuer list
//     alone satisfies the requirement when no Authorization Server JWKS is
//     configured.
//   - ExpectedNonce, the nonce the merchant minted for this presentation. The
//     Key-Binding JWT must echo it. The merchant must also remember the
//     nonce so a captured one cannot be replayed.
//
// OID4Pay signs with ML-DSA-65 only. A credential from another party's
// issuer verifies only when that issuer is listed in TrustedIssuers, under
// the algorithms of that issuer (EdDSA or ES256); an OID4Pay mandate never
// verifies on that path.
//
// # Verifying offers and catalogs
//
// [VerifyOffer] verifies an RFC 9421 HTTP Message Signature over an offer
// body. VerifyOfferOptions.ExpectedTargetURI is required (invalid_options
// when empty), so a signature minted for one URL is not accepted for
// another. [VerifyCatalog] verifies a signed catalog page;
// VerifyCatalogOptions.ExpectedMerchant is required. [SignOffer] and
// [ServeCatalog] produce the signed forms.
//
// # JWKS fetching
//
// [FetchJWKS] and [JWKSCache] fetch a JWKS document with a timeout, retries
// with exponential backoff and jitter on 5xx and transport errors, and a
// 1 MiB body cap. The URL must be https; http is accepted only for
// localhost, 127.0.0.1 and ::1. A redirect is never followed. [JWKSCache]
// keeps a document for the shorter of its TTL and the max-age of the
// response, never more than 300 seconds (also the default), refetches when
// a presented kid is missing, and does not cache a response marked
// no-store.
//
// # Errors
//
// Verification failures are *[VerifyError] with a stable string Code, which
// a caller can branch on. JWKS transport and HTTP failures are
// *[NetworkError], which carries Retryable and the HTTP status. When a
// verification call fails because the JWKS could not be fetched, the
// *VerifyError (code jwks_fetch_failed) wraps the *NetworkError, so
// errors.As and [AsNetworkError] reach it. Malformed input returns one of
// these typed errors; the SDK does not panic on it.
//
// # Observability
//
// An [Observer] receives JWKS fetch hooks and verification hooks. Set it in
// the options of the verification call, on [FetchJWKSOptions] or on a
// [JWKSCache]. The default is [NoopObserver]. This package imports no
// OpenTelemetry module; the opt-in adapter lives in the subpackage
// github.com/oid4pay/oid4ac-go/otel.
package oid4ac
