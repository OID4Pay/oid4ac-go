package oid4ac

import "errors"

// Names the verification hooks of an Observer receive: the first argument of
// OnVerifyStart, OnVerifyOK and OnVerifyError.
const (
	// VerifyMandateName is the hook name of VerifyMandate and
	// VerifyMandateContext.
	VerifyMandateName = "verify_mandate"
	// VerifyOfferName is the hook name of VerifyOffer.
	VerifyOfferName = "verify_offer"
	// VerifyCatalogName is the hook name of VerifyCatalog.
	VerifyCatalogName = "verify_catalog"
)

// Observer is the pluggable telemetry hook.
//
// The JWKS hooks fire from every JWKS fetch the SDK makes for a consumer who
// installs the Observer on FetchJWKSOptions or a JWKSCache, and for the
// fetches VerifyMandate and VerifyCatalog make when their options carry
// one. The verification hooks fire once per VerifyMandate,
// VerifyMandateContext, VerifyOffer and VerifyCatalog call that carries the
// Observer in its options: OnVerifyStart when the call begins, then exactly
// one of OnVerifyOK or OnVerifyError with the VerifyError code.
//
// Every method is best-effort. The SDK recovers a panic raised by a hook, so
// a faulty observer cannot break the verifier path. Hooks must not log the
// presentation, an Authorization header or signature bytes.
type Observer interface {
	// OnJWKSFetchStart runs before each fetch attempt; attempt counts from
	// zero.
	OnJWKSFetchStart(jwksURL string, attempt int)
	// OnJWKSFetchOK runs when an attempt returns a usable JWKS.
	OnJWKSFetchOK(jwksURL string, attempt int)
	// OnJWKSFetchError runs when an attempt fails; err is the message.
	OnJWKSFetchError(jwksURL string, attempt int, err string)
	// OnJWKSRetry runs before the backoff sleep ahead of a retry.
	OnJWKSRetry(jwksURL string, attempt int, delayMs int)
	// OnVerifyStart runs when a verification call begins; name is one of
	// VerifyMandateName, VerifyOfferName and VerifyCatalogName.
	OnVerifyStart(name string)
	// OnVerifyOK runs when the verification call succeeds.
	OnVerifyOK(name string)
	// OnVerifyError runs when the verification call fails; code is the
	// VerifyError code, or "error" for an error of another type.
	OnVerifyError(name string, code string)
}

// NoopObserver is the default observer. Every method is a no-op.
type NoopObserver struct{}

// OnJWKSFetchStart is a no-op.
func (NoopObserver) OnJWKSFetchStart(string, int) {}

// OnJWKSFetchOK is a no-op.
func (NoopObserver) OnJWKSFetchOK(string, int) {}

// OnJWKSFetchError is a no-op.
func (NoopObserver) OnJWKSFetchError(string, int, string) {}

// OnJWKSRetry is a no-op.
func (NoopObserver) OnJWKSRetry(string, int, int) {}

// OnVerifyStart is a no-op.
func (NoopObserver) OnVerifyStart(string) {}

// OnVerifyOK is a no-op.
func (NoopObserver) OnVerifyOK(string) {}

// OnVerifyError is a no-op.
func (NoopObserver) OnVerifyError(string, string) {}

// guardedObserver wraps an Observer so a panic in a hook is recovered.
type guardedObserver struct{ inner Observer }

// guard returns obs behind the recover wrapper, or NoopObserver for nil.
func guard(obs Observer) Observer {
	if obs == nil {
		return NoopObserver{}
	}
	if g, ok := obs.(guardedObserver); ok {
		return g
	}
	return guardedObserver{inner: obs}
}

func (g guardedObserver) OnJWKSFetchStart(url string, attempt int) {
	defer func() { _ = recover() }()
	g.inner.OnJWKSFetchStart(url, attempt)
}

func (g guardedObserver) OnJWKSFetchOK(url string, attempt int) {
	defer func() { _ = recover() }()
	g.inner.OnJWKSFetchOK(url, attempt)
}

func (g guardedObserver) OnJWKSFetchError(url string, attempt int, err string) {
	defer func() { _ = recover() }()
	g.inner.OnJWKSFetchError(url, attempt, err)
}

func (g guardedObserver) OnJWKSRetry(url string, attempt int, delayMs int) {
	defer func() { _ = recover() }()
	g.inner.OnJWKSRetry(url, attempt, delayMs)
}

func (g guardedObserver) OnVerifyStart(name string) {
	defer func() { _ = recover() }()
	g.inner.OnVerifyStart(name)
}

func (g guardedObserver) OnVerifyOK(name string) {
	defer func() { _ = recover() }()
	g.inner.OnVerifyOK(name)
}

func (g guardedObserver) OnVerifyError(name string, code string) {
	defer func() { _ = recover() }()
	g.inner.OnVerifyError(name, code)
}

// observeVerify runs fn between the OnVerifyStart hook and the matching OK
// or error hook.
func observeVerify[T any](obs Observer, name string, fn func() (T, error)) (T, error) {
	obs = guard(obs)
	obs.OnVerifyStart(name)
	result, err := fn()
	if err != nil {
		obs.OnVerifyError(name, errorCode(err))
		var zero T
		return zero, err
	}
	obs.OnVerifyOK(name)
	return result, nil
}

// errorCode is the stable code of a verification failure.
func errorCode(err error) string {
	var ve *VerifyError
	if errors.As(err, &ve) {
		return ve.Code
	}
	return "error"
}
