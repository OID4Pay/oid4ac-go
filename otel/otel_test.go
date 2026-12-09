// Tests for the OpenTelemetry adapter.
//
// Without the adapter, zero OTel spans and metrics fire for any SDK call.
// With it wired, a JWKS fetch produces one span per attempt, the duration
// histogram records a sample, the verification hooks open and close a span,
// RecordDPoPProof and RecordStatusListCheck bump their counters, and the
// Transport wraps an outbound POST so round trips surface as client spans.
package otel

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	oid4ac "github.com/oid4pay/oid4ac-go"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func newSequenceServer(statuses []int, bodies []string) *httptest.Server {
	var i int64
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		idx := int(atomic.AddInt64(&i, 1)) - 1
		if idx >= len(statuses) {
			idx = len(statuses) - 1
		}
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(statuses[idx])
		if idx < len(bodies) {
			fmt.Fprint(w, bodies[idx])
		}
	}))
}

func noSleep(time.Duration) {}

// otelHarness bundles the test-side providers + exporters.
type otelHarness struct {
	spanExporter *tracetest.InMemoryExporter
	tracerProv   *sdktrace.TracerProvider
	manualReader *metric.ManualReader
	meterProv    *metric.MeterProvider
}

func newOTelHarness() *otelHarness {
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithSyncer(exporter),
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
	)
	reader := metric.NewManualReader()
	mp := metric.NewMeterProvider(metric.WithReader(reader))
	return &otelHarness{
		spanExporter: exporter,
		tracerProv:   tp,
		manualReader: reader,
		meterProv:    mp,
	}
}

func (h *otelHarness) providers() Providers {
	return Providers{TracerProvider: h.tracerProv, MeterProvider: h.meterProv}
}

func (h *otelHarness) collect(t *testing.T) metricdata.ResourceMetrics {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := h.manualReader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("ManualReader.Collect: %v", err)
	}
	return rm
}

// findHistogramPoint returns the float64 histogram for metricName
// filtered to the {endpoint, outcome} pair, or fails the test.
func findHistogramPoint(
	t *testing.T,
	rm metricdata.ResourceMetrics,
	metricName, endpoint, outcome string,
) metricdata.HistogramDataPoint[float64] {
	t.Helper()
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != metricName {
				continue
			}
			h, ok := m.Data.(metricdata.Histogram[float64])
			if !ok {
				t.Fatalf("metric %s is not a float64 histogram (got %T)", metricName, m.Data)
			}
			for _, dp := range h.DataPoints {
				if attrEquals(dp.Attributes, attrEndpoint, endpoint) &&
					attrEquals(dp.Attributes, attrOutcome, outcome) {
					return dp
				}
			}
		}
	}
	t.Fatalf("histogram %s with endpoint=%s outcome=%s not found", metricName, endpoint, outcome)
	return metricdata.HistogramDataPoint[float64]{}
}

func findCounterSum(
	t *testing.T,
	rm metricdata.ResourceMetrics,
	metricName string,
	filter func(attribute.Set) bool,
) int64 {
	t.Helper()
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != metricName {
				continue
			}
			s, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				t.Fatalf("metric %s is not an int64 sum (got %T)", metricName, m.Data)
			}
			var total int64
			matched := false
			for _, dp := range s.DataPoints {
				if filter == nil || filter(dp.Attributes) {
					total += dp.Value
					matched = true
				}
			}
			if !matched && filter != nil {
				return 0
			}
			return total
		}
	}
	t.Fatalf("counter %s not found", metricName)
	return 0
}

func attrEquals(set attribute.Set, key, want string) bool {
	v, ok := set.Value(attribute.Key(key))
	if !ok {
		return false
	}
	return v.AsString() == want
}

// Scenario 1: without the adapter, no spans/metrics escape into a
// provider, because no provider is wired. We assert this by using a
// no-op Observer (the default), running a JWKS fetch end-to-end,
// then confirming the OTel harness sees nothing.
func TestAdapter_OffByDefault(t *testing.T) {
	h := newOTelHarness()
	defer func() {
		_ = h.tracerProv.Shutdown(context.Background())
		_ = h.meterProv.Shutdown(context.Background())
	}()

	srv := newSequenceServer([]int{200}, []string{`{"keys":[]}`})
	defer srv.Close()

	// Default FetchJWKSOptions => NoopObserver. The OTel harness
	// providers are constructed but never wired into the SDK.
	doc, err := oid4ac.FetchJWKS(context.Background(), srv.URL, oid4ac.FetchJWKSOptions{Sleep: noSleep})
	if err != nil {
		t.Fatalf("FetchJWKS: %v", err)
	}
	if doc == nil {
		t.Fatalf("expected JWKS doc")
	}
	if len(h.spanExporter.GetSpans()) != 0 {
		t.Fatalf("expected 0 spans without WithOTel, got %d", len(h.spanExporter.GetSpans()))
	}
	rm := h.collect(t)
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if strings.HasPrefix(m.Name, "oid4pay_sdk_") {
				t.Fatalf("expected zero oid4pay_sdk_* metrics off by default, found %s", m.Name)
			}
		}
	}
}

// Scenario 2: with the adapter, FetchJWKS emits one client span +
// one duration histogram sample under endpoint=jwks outcome=ok.
func TestAdapter_JWKSFetchEmitsSpanAndMetric(t *testing.T) {
	h := newOTelHarness()
	defer func() {
		_ = h.tracerProv.Shutdown(context.Background())
		_ = h.meterProv.Shutdown(context.Background())
	}()

	obs, err := NewObserver(WithProviders(h.providers()))
	if err != nil {
		t.Fatalf("NewObserver: %v", err)
	}
	srv := newSequenceServer([]int{200}, []string{`{"keys":[]}`})
	defer srv.Close()

	doc, err := oid4ac.FetchJWKS(context.Background(), srv.URL, oid4ac.FetchJWKSOptions{
		Sleep:    noSleep,
		Observer: obs,
	})
	if err != nil {
		t.Fatalf("FetchJWKS: %v", err)
	}
	if doc == nil {
		t.Fatalf("expected JWKS doc")
	}

	// Force span flush.
	if err := h.tracerProv.ForceFlush(context.Background()); err != nil {
		t.Fatalf("ForceFlush: %v", err)
	}
	spans := h.spanExporter.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	if spans[0].Name != spanPrefix+EndpointJWKS {
		t.Fatalf("expected span name %s, got %s", spanPrefix+EndpointJWKS, spans[0].Name)
	}
	if !hasAttr(spans[0].Attributes, attrEndpoint, EndpointJWKS) {
		t.Fatalf("span missing endpoint=%s attribute, got %+v", EndpointJWKS, spans[0].Attributes)
	}
	if !hasAttr(spans[0].Attributes, attrJWKSURL, srv.URL) {
		t.Fatalf("span missing jwks_url attribute")
	}

	rm := h.collect(t)
	dp := findHistogramPoint(t, rm, MetricRequestDuration, EndpointJWKS, OutcomeOK)
	if dp.Count != 1 {
		t.Fatalf("expected histogram count 1, got %d", dp.Count)
	}
}

// Scenario 2b: a 5xx-then-200 retry path closes the first span as
// error and opens a fresh span for the retry. Final outcome is ok
// with attempt=1 on the success span.
func TestAdapter_JWKSFetchRetryPath(t *testing.T) {
	h := newOTelHarness()
	defer func() {
		_ = h.tracerProv.Shutdown(context.Background())
		_ = h.meterProv.Shutdown(context.Background())
	}()
	obs, err := NewObserver(WithProviders(h.providers()))
	if err != nil {
		t.Fatalf("NewObserver: %v", err)
	}
	srv := newSequenceServer([]int{503, 200}, []string{`{}`, `{"keys":[]}`})
	defer srv.Close()

	if _, err := oid4ac.FetchJWKS(context.Background(), srv.URL, oid4ac.FetchJWKSOptions{
		Sleep:    noSleep,
		Observer: obs,
	}); err != nil {
		t.Fatalf("FetchJWKS retry path: %v", err)
	}
	if err := h.tracerProv.ForceFlush(context.Background()); err != nil {
		t.Fatalf("ForceFlush: %v", err)
	}
	spans := h.spanExporter.GetSpans()
	if len(spans) != 2 {
		t.Fatalf("expected 2 spans (one error, one ok), got %d", len(spans))
	}
	rm := h.collect(t)
	dpOK := findHistogramPoint(t, rm, MetricRequestDuration, EndpointJWKS, OutcomeOK)
	dpErr := findHistogramPoint(t, rm, MetricRequestDuration, EndpointJWKS, OutcomeError)
	if dpOK.Count != 1 {
		t.Fatalf("expected 1 ok histogram sample, got %d", dpOK.Count)
	}
	if dpErr.Count != 1 {
		t.Fatalf("expected 1 error histogram sample, got %d", dpErr.Count)
	}
}

// Scenario 3: RecordDPoPProof and RecordStatusListCheck bump their
// respective counters.
func TestAdapter_DPoPAndStatusListCounters(t *testing.T) {
	h := newOTelHarness()
	defer func() {
		_ = h.tracerProv.Shutdown(context.Background())
		_ = h.meterProv.Shutdown(context.Background())
	}()
	obs, err := NewObserver(WithProviders(h.providers()))
	if err != nil {
		t.Fatalf("NewObserver: %v", err)
	}
	ctx := context.Background()
	obs.RecordDPoPProof(ctx, "jti-1", "EdDSA")
	obs.RecordDPoPProof(ctx, "jti-2", "EdDSA")
	obs.RecordStatusListCheck(ctx, "mandate-abc", OutcomeOK)
	obs.RecordStatusListCheck(ctx, "mandate-def", OutcomeError)

	rm := h.collect(t)
	total := findCounterSum(t, rm, MetricDPoPProofTotal, nil)
	if total != 2 {
		t.Fatalf("expected dpop counter 2, got %d", total)
	}
	okTotal := findCounterSum(t, rm, MetricStatusListTotal, func(set attribute.Set) bool {
		return attrEquals(set, attrOutcome, OutcomeOK)
	})
	if okTotal != 1 {
		t.Fatalf("expected status-list ok=1, got %d", okTotal)
	}
	errTotal := findCounterSum(t, rm, MetricStatusListTotal, func(set attribute.Set) bool {
		return attrEquals(set, attrOutcome, OutcomeError)
	})
	if errTotal != 1 {
		t.Fatalf("expected status-list error=1, got %d", errTotal)
	}
}

// Scenario 4: OTelTransport wraps an outbound POST and produces a
// client span + duration sample tagged with the right endpoint. We
// drive the transport through a custom http.Client so the test does
// not require touching the SDK's own HTTP code path.
func TestAdapter_TransportWrapsRoundTrip(t *testing.T) {
	h := newOTelHarness()
	defer func() {
		_ = h.tracerProv.Shutdown(context.Background())
		_ = h.meterProv.Shutdown(context.Background())
	}()

	var receivedTraceparent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedTraceparent = r.Header.Get("traceparent")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{}`)
	}))
	defer srv.Close()

	tr, err := NewTransport(http.DefaultTransport, WithProviders(h.providers()))
	if err != nil {
		t.Fatalf("NewTransport: %v", err)
	}
	client := &http.Client{Transport: tr}

	// Mark this request as a PAR call. The transport should emit a
	// span named oid4pay.sdk.par and metric label endpoint=par.
	ctx := WithEndpoint(context.Background(), EndpointPAR)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/oauth/par", strings.NewReader("body"))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	_ = resp.Body.Close()

	if receivedTraceparent == "" {
		t.Fatalf("traceparent header was not injected by OTelTransport")
	}

	if err := h.tracerProv.ForceFlush(context.Background()); err != nil {
		t.Fatalf("ForceFlush: %v", err)
	}
	spans := h.spanExporter.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("expected 1 transport span, got %d", len(spans))
	}
	if spans[0].Name != spanPrefix+EndpointPAR {
		t.Fatalf("expected span %s, got %s", spanPrefix+EndpointPAR, spans[0].Name)
	}
	if !hasAttr(spans[0].Attributes, attrStatusCode, "200") {
		t.Fatalf("expected status_code=200 attribute, got %+v", spans[0].Attributes)
	}

	rm := h.collect(t)
	dp := findHistogramPoint(t, rm, MetricRequestDuration, EndpointPAR, OutcomeOK)
	if dp.Count != 1 {
		t.Fatalf("expected histogram count 1, got %d", dp.Count)
	}
}

// Scenario 5: construction without WithOTel returns an error. This
// keeps the "OFF by default" guarantee enforceable at the type
// system level: a consumer must explicitly inject providers.
func TestAdapter_RequiresWithProviders(t *testing.T) {
	if _, err := NewObserver(); err == nil {
		t.Fatal("expected NewObserver without WithOTel to error")
	}
	if _, err := NewTransport(nil); err == nil {
		t.Fatal("expected NewTransport without WithOTel to error")
	}
}

// hasAttr is a slice-of-KV scan helper for span attribute
// assertions. Attribute lookup on a sdktrace.ReadOnlySpan returns
// []attribute.KeyValue rather than an attribute.Set.
func hasAttr(kvs []attribute.KeyValue, key, want string) bool {
	for _, kv := range kvs {
		if string(kv.Key) != key {
			continue
		}
		switch kv.Value.Type() {
		case attribute.STRING:
			return kv.Value.AsString() == want
		case attribute.INT64:
			return fmt.Sprintf("%d", kv.Value.AsInt64()) == want
		case attribute.BOOL:
			return fmt.Sprintf("%t", kv.Value.AsBool()) == want
		default:
			return false
		}
	}
	return false
}

// The verification hooks of a VerifyOffer call open and close one span that
// carries the error code of the failure.
func TestAdapter_VerifyHooksEmitSpanWithErrorCode(t *testing.T) {
	h := newOTelHarness()
	defer func() {
		_ = h.tracerProv.Shutdown(context.Background())
		_ = h.meterProv.Shutdown(context.Background())
	}()
	obs, err := NewObserver(WithProviders(h.providers()))
	if err != nil {
		t.Fatalf("NewObserver: %v", err)
	}
	_, verr := oid4ac.VerifyOffer(map[string]interface{}{}, oid4ac.OfferSignatureHeaders{}, nil,
		oid4ac.VerifyOfferOptions{ExpectedTargetURI: "https://shop.example.com/offer", Observer: obs})
	if verr == nil {
		t.Fatal("expected an error for an offer without signature headers")
	}
	if err := h.tracerProv.ForceFlush(context.Background()); err != nil {
		t.Fatalf("ForceFlush: %v", err)
	}
	spans := h.spanExporter.GetSpans()
	if len(spans) != 1 {
		t.Fatalf("expected 1 span, got %d", len(spans))
	}
	if spans[0].Name != spanPrefix+EndpointVerifyOffer {
		t.Fatalf("span name %q", spans[0].Name)
	}
	if !hasAttr(spans[0].Attributes, attrErrorCode, "offer_signature_malformed") {
		t.Fatalf("span missing the error code, got %+v", spans[0].Attributes)
	}
	dp := findHistogramPoint(t, h.collect(t), MetricRequestDuration, EndpointVerifyOffer, OutcomeError)
	if dp.Count != 1 {
		t.Fatalf("expected histogram count 1, got %d", dp.Count)
	}
}
