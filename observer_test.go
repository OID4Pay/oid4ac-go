package oid4ac

import (
	"context"
	"fmt"
	"sync"
	"testing"
)

// recordingObserver notes every hook it receives, in order.
type recordingObserver struct {
	mu     sync.Mutex
	events []string
}

func (r *recordingObserver) note(format string, args ...interface{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, fmt.Sprintf(format, args...))
}

func (r *recordingObserver) OnJWKSFetchStart(_ string, attempt int) {
	r.note("fetch_start:%d", attempt)
}
func (r *recordingObserver) OnJWKSFetchOK(_ string, attempt int) { r.note("fetch_ok:%d", attempt) }
func (r *recordingObserver) OnJWKSFetchError(_ string, attempt int, _ string) {
	r.note("fetch_error:%d", attempt)
}
func (r *recordingObserver) OnJWKSRetry(_ string, attempt int, _ int) {
	r.note("fetch_retry:%d", attempt)
}
func (r *recordingObserver) OnVerifyStart(name string)       { r.note("start:%s", name) }
func (r *recordingObserver) OnVerifyOK(name string)          { r.note("ok:%s", name) }
func (r *recordingObserver) OnVerifyError(name, code string) { r.note("error:%s:%s", name, code) }

func (r *recordingObserver) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.events...)
}

func expectEvents(t *testing.T, got []string, want ...string) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("observer events: want %v, got %v", want, got)
	}
}

func TestObserver_VerifyMandateOKAndError(t *testing.T) {
	asKey := makeMLKey(t, "as-observer-kid")
	holderKey := makeMLKey(t, "holder-observer-kid")
	presentation, _ := buildPresentation(t, buildPresentationOptions{
		asKey: asKey, holderKey: holderKey, nonce: "observer-nonce",
	})
	jwks := &JWKSet{Keys: []JSONWebKey{asKey.publicJWK}}

	obs := &recordingObserver{}
	if _, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		JWKS: jwks, ExpectedIssuer: DefaultASIssuer, ExpectedNonce: "observer-nonce", Observer: obs,
	}); err != nil {
		t.Fatalf("verify: %v", err)
	}
	expectEvents(t, obs.snapshot(), "start:verify_mandate", "ok:verify_mandate")

	obs = &recordingObserver{}
	_, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		JWKS: jwks, ExpectedIssuer: DefaultASIssuer, ExpectedNonce: "another-nonce", Observer: obs,
	})
	if err == nil {
		t.Fatal("expected a nonce mismatch")
	}
	expectEvents(t, obs.snapshot(), "start:verify_mandate", "error:verify_mandate:kb_jwt_nonce_mismatch")
}

func TestObserver_VerifyOfferAndCatalog(t *testing.T) {
	obs := &recordingObserver{}
	_, err := VerifyOffer(defaultOfferBody(), OfferSignatureHeaders{}, nil,
		VerifyOfferOptions{ExpectedTargetURI: "https://shop.example.com/offer", Observer: obs})
	if err == nil {
		t.Fatal("expected an error without signature headers")
	}
	expectEvents(t, obs.snapshot(), "start:verify_offer", "error:verify_offer:offer_signature_malformed")

	obs = &recordingObserver{}
	_, err = VerifyCatalog(context.Background(), nil, &JWKSet{}, VerifyCatalogOptions{
		ExpectedMerchant: "https://shop.example.com", Observer: obs,
	})
	if err == nil {
		t.Fatal("expected an error for a nil catalog")
	}
	expectEvents(t, obs.snapshot(), "start:verify_catalog", "error:verify_catalog:catalog_signature_malformed")
}

// A verification call that makes a JWKS fetch reports the fetch hooks to the
// same observer, between the start and end hooks.
func TestObserver_JWKSFetchHooksFromVerifyMandate(t *testing.T) {
	asKey := makeMLKey(t, "as-observer-fetch-kid")
	holderKey := makeMLKey(t, "holder-observer-fetch-kid")
	presentation, _ := buildPresentation(t, buildPresentationOptions{
		asKey: asKey, holderKey: holderKey, nonce: "fetch-nonce",
	})
	srv := newSequenceServer([]int{200}, []string{`{"keys":[]}`})
	defer srv.Close()
	obs := &recordingObserver{}
	_, err := VerifyMandate(presentation, DefaultMerchantAudience, VerifyMandateOptions{
		JWKSURL: srv.URL, ExpectedIssuer: DefaultASIssuer, ExpectedNonce: "fetch-nonce", Observer: obs,
	})
	if err == nil {
		t.Fatal("expected a failure: the served JWKS holds no key")
	}
	expectEvents(t, obs.snapshot(),
		"start:verify_mandate", "fetch_start:0", "fetch_ok:0", "error:verify_mandate:invalid_mandate_signature")
}

// panicObserver panics in every hook.
type panicObserver struct{ NoopObserver }

func (panicObserver) OnVerifyStart(string)         { panic("start") }
func (panicObserver) OnVerifyOK(string)            { panic("ok") }
func (panicObserver) OnVerifyError(string, string) { panic("error") }
func (panicObserver) OnJWKSFetchStart(string, int) { panic("fetch") }
func (panicObserver) OnJWKSFetchOK(string, int)    { panic("fetch") }

func TestObserver_PanickingObserverDoesNotBreakVerification(t *testing.T) {
	merchantKey := makeMLKey(t, "merchant-panic-kid")
	jwks := &JWKSet{Keys: []JSONWebKey{merchantKey.publicJWK}}
	bundle := signMLDSAOffer(t, merchantKey, defaultOfferBody(), signOfferOptions{})
	headers := OfferSignatureHeaders{
		SignatureInput: bundle.SignatureInput, Signature: bundle.Signature,
		ContentDigest: bundle.ContentDigest, ContentType: bundle.ContentType,
		Method: bundle.Method, TargetURI: bundle.TargetURI,
	}
	if _, err := VerifyOffer(defaultOfferBody(), headers, jwks, VerifyOfferOptions{
		ExpectedTargetURI: bundle.TargetURI, Observer: panicObserver{},
	}); err != nil {
		t.Fatalf("a panicking observer must not fail the verification: %v", err)
	}
	srv := newSequenceServer([]int{200}, []string{`{"keys":[]}`})
	defer srv.Close()
	if _, err := FetchJWKS(context.Background(), srv.URL, FetchJWKSOptions{Observer: panicObserver{}, Sleep: noSleep}); err != nil {
		t.Fatalf("a panicking observer must not fail the fetch: %v", err)
	}
}
