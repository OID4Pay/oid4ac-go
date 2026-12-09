package oid4ac

import "fmt"

// VerifyError is the error the SDK returns on a verification failure and on
// invalid options.
//
// Code is a stable string (for example "invalid_mandate_signature",
// "audience_mismatch", "offer_signature_expired" or "invalid_options") so a
// caller can branch on the failure mode without parsing the message.
//
// When the failure has an underlying cause, such as a JWKS fetch that
// returned a *NetworkError, Unwrap returns it, so errors.As reaches the
// cause through the *VerifyError.
type VerifyError struct {
	// Code is the stable failure code.
	Code string
	// Message describes the failure for a human reader.
	Message string
	// cause is the underlying error, when there is one.
	cause error
}

// Error implements the error interface.
func (e *VerifyError) Error() string {
	return e.Code + ": " + e.Message
}

// Unwrap returns the underlying cause, or nil when the failure has none.
func (e *VerifyError) Unwrap() error {
	return e.cause
}

// newError returns a VerifyError with the given code and message.
func newError(code, message string) *VerifyError {
	return &VerifyError{Code: code, Message: message}
}

// newErrorWithCause returns a VerifyError that wraps cause.
func newErrorWithCause(code, message string, cause error) *VerifyError {
	return &VerifyError{Code: code, Message: message, cause: cause}
}

// newOptionError returns the invalid_options error for a missing or
// contradictory option; the message names the option.
func newOptionError(message string) *VerifyError {
	return newError("invalid_options", message)
}

// NetworkError is returned on JWKS fetch transport and HTTP failures.
//
// It is distinct from *VerifyError so a caller can apply network-aware
// policy (a circuit breaker, a fallback to a cached JWKS document) without
// confusing it with a signature failure.
type NetworkError struct {
	// Code is the stable failure code, for example "jwks_fetch_5xx",
	// "jwks_fetch_4xx", "jwks_fetch_transport_error", "jwks_invalid_json",
	// "jwks_body_too_large", "jwks_redirect_refused", "jwks_url_insecure" or
	// "jwks_url_invalid".
	Code string
	// Message describes the failure for a human reader.
	Message string
	// Retryable is true for 5xx and transport errors, once the SDK has
	// exhausted its retry budget, and false for 4xx, redirects, malformed or
	// oversized bodies and rejected URLs.
	Retryable bool
	// StatusCode is the HTTP status when there was one; zero for transport
	// failures and body-shape errors.
	StatusCode int
}

// Error implements the error interface.
func (e *NetworkError) Error() string {
	if e.StatusCode != 0 {
		return fmt.Sprintf("%s: %s (http=%d)", e.Code, e.Message, e.StatusCode)
	}
	return e.Code + ": " + e.Message
}
