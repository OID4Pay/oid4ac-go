// Package otel is the opt-in OpenTelemetry adapter for the OID4Pay merchant
// SDK (github.com/oid4pay/oid4ac-go).
//
// The root package never imports OpenTelemetry. A consumer that wants
// traces and metrics imports this package and installs the adapter against
// its own providers; a consumer that does not import it pulls in no
// OpenTelemetry module.
//
// [NewObserver] returns an [oid4ac.Observer] for the JWKS fetch hooks and
// the verification hooks. Install it on a [oid4ac.JWKSCache], on
// [oid4ac.FetchJWKSOptions], or on the Observer field of
// [oid4ac.VerifyMandateOptions], [oid4ac.VerifyOfferOptions] and
// [oid4ac.VerifyCatalogOptions]. [NewTransport] wraps an [http.RoundTripper]
// so each outbound request becomes a client span carrying W3C Trace Context
// headers.
//
// Span shape (one span per round trip or verification):
//
//	name: oid4pay.sdk.<endpoint>
//	attrs:
//	    oid4pay.endpoint     string, for example "jwks", "verify_mandate"
//	    oid4pay.jwks_url     string, JWKS fetch spans
//	    oid4pay.attempt      int, JWKS fetch spans
//	    oid4pay.status_code  int, transport spans
//	    oid4pay.error_code   string, failed spans
//	    oid4pay.mandate_id   string, status list check spans
//	    oid4pay.alg          string, DPoP proof spans
//	    oid4pay.dpop_jti     string, DPoP proof spans
//
// Metrics (histogram unit is seconds):
//
//	oid4pay_sdk_request_duration_seconds   histogram f64  {endpoint, outcome}
//	oid4pay_sdk_dpop_proof_total           counter   i64  (no labels)
//	oid4pay_sdk_status_list_check_total    counter   i64  {outcome}
//
// The SDK does not mint DPoP proofs or query a status list, so those two
// counters move only when the consumer calls [Observer.RecordDPoPProof] and
// [Observer.RecordStatusListCheck].
package otel

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	oid4ac "github.com/oid4pay/oid4ac-go"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// Stable span / attribute / metric names. Pinning these here keeps
// dashboards and alerts stable across SDK minor versions.
const (
	tracerName = "github.com/oid4pay/oid4ac-go"
	meterName  = "github.com/oid4pay/oid4ac-go"

	// Span name prefix; concrete spans append the endpoint.
	spanPrefix = "oid4pay.sdk."

	// Attribute keys for request correlation IDs.
	attrMandateID     = "oid4pay.mandate_id"
	attrAgentClientID = "oid4pay.agent_client_id"
	attrEndpoint      = "oid4pay.endpoint"
	attrStatusCode    = "oid4pay.status_code"
	attrAlg           = "oid4pay.alg"
	attrDPoPJTI       = "oid4pay.dpop_jti"
	attrOutcome       = "oid4pay.outcome"
	attrJWKSURL       = "oid4pay.jwks_url"
	attrAttempt       = "oid4pay.attempt"
	attrErrorCode     = "oid4pay.error_code"

	// EndpointPAR labels a pushed authorization request round trip.
	EndpointPAR = "par"
	// EndpointToken labels a token endpoint round trip.
	EndpointToken = "token"
	// EndpointJWKS labels a JWKS fetch.
	EndpointJWKS = "jwks"
	// EndpointStatusList labels a status list check.
	EndpointStatusList = "status_list"
	// EndpointIntrospect labels a token introspection round trip.
	EndpointIntrospect = "introspect"
	// EndpointRevoke labels a token revocation round trip.
	EndpointRevoke = "revoke"
	// EndpointVerifyMandate labels a VerifyMandate call.
	EndpointVerifyMandate = oid4ac.VerifyMandateName
	// EndpointVerifyOffer labels a VerifyOffer call.
	EndpointVerifyOffer = oid4ac.VerifyOfferName
	// EndpointVerifyCatalog labels a VerifyCatalog call.
	EndpointVerifyCatalog = oid4ac.VerifyCatalogName

	// MetricRequestDuration is the duration histogram, in seconds.
	MetricRequestDuration = "oid4pay_sdk_request_duration_seconds"
	// MetricDPoPProofTotal counts DPoP proofs the consumer reports.
	MetricDPoPProofTotal = "oid4pay_sdk_dpop_proof_total"
	// MetricStatusListTotal counts status list checks the consumer reports.
	MetricStatusListTotal = "oid4pay_sdk_status_list_check_total"

	// OutcomeOK is the outcome label of a successful call.
	OutcomeOK = "ok"
	// OutcomeError is the outcome label of a failed call.
	OutcomeError = "error"
	// OutcomeRetry is the outcome label of a retried JWKS fetch attempt.
	OutcomeRetry = "retry"
)

// Logger is the minimal structured-log surface the adapter calls into. The
// adapter does not import a logging library; pass a *slog.Logger or any
// compatible shim. Info and Error take a message and alternating key and
// value pairs.
type Logger interface {
	Info(msg string, fields ...any)
	Error(msg string, fields ...any)
}

var _ oid4ac.Observer = (*Observer)(nil)

// Providers is the constructor-injection surface for the adapter. Both
// providers are required; pass the OpenTelemetry global providers or your
// own SDK-backed ones.
type Providers struct {
	// TracerProvider creates the spans. Required.
	TracerProvider trace.TracerProvider
	// MeterProvider creates the metric instruments. Required.
	MeterProvider metric.MeterProvider
	// Propagators is the W3C Trace Context (+ Baggage) propagator
	// used by Transport. Defaults to a TraceContext + Baggage
	// composite when nil.
	Propagators propagation.TextMapPropagator
	// Logger is optional; a nil Logger means spans and metrics only.
	Logger Logger
}

// Option configures the OpenTelemetry adapter.
type Option func(*Providers)

// WithProviders returns an Option that pins the providers. The
// constructor returns an error if the providers are not set, so
// passing WithProviders is mandatory at construction.
func WithProviders(providers Providers) Option {
	return func(p *Providers) {
		*p = providers
	}
}

// WithLogger overrides the Logger on an already-constructed
// Providers.
func WithLogger(l Logger) Option {
	return func(p *Providers) {
		p.Logger = l
	}
}

// core is the shared state every adapter component reads from:
// the constructed Tracer + Meter + Propagators + the three pinned
// metric instruments. Construction is one-shot (NewObserver /
// NewTransport build the core in their constructor); after
// construction, every method is safe for concurrent use.
//
// Memory layout note: the core is heap-allocated once per consumer
// configuration; the hot path reads through a *core pointer and
// never re-allocates. Atomic counters are not needed because the
// OTel SDK's own instruments are thread-safe.
type core struct {
	tracer      trace.Tracer
	propagators propagation.TextMapPropagator
	logger      Logger
	requestDur  metric.Float64Histogram
	dpopProof   metric.Int64Counter
	statusList  metric.Int64Counter
}

func newCore(p Providers) (*core, error) {
	if p.TracerProvider == nil {
		return nil, errors.New("otel: Providers.TracerProvider is required")
	}
	if p.MeterProvider == nil {
		return nil, errors.New("otel: Providers.MeterProvider is required")
	}
	propagators := p.Propagators
	if propagators == nil {
		propagators = propagation.NewCompositeTextMapPropagator(
			propagation.TraceContext{},
			propagation.Baggage{},
		)
	}
	meter := p.MeterProvider.Meter(meterName)

	requestDur, err := meter.Float64Histogram(
		MetricRequestDuration,
		metric.WithUnit("s"),
		metric.WithDescription(
			"Duration of OID4Pay SDK AS round-trips and verification calls in seconds.",
		),
	)
	if err != nil {
		return nil, fmt.Errorf("otel: register %s: %w", MetricRequestDuration, err)
	}
	dpopProof, err := meter.Int64Counter(
		MetricDPoPProofTotal,
		metric.WithDescription(
			"Count of DPoP proofs the SDK has been asked to record (consumer-driven).",
		),
	)
	if err != nil {
		return nil, fmt.Errorf("otel: register %s: %w", MetricDPoPProofTotal, err)
	}
	statusList, err := meter.Int64Counter(
		MetricStatusListTotal,
		metric.WithDescription(
			"Count of W3C Status List checks the SDK has been asked to record.",
		),
	)
	if err != nil {
		return nil, fmt.Errorf("otel: register %s: %w", MetricStatusListTotal, err)
	}

	return &core{
		tracer:      p.TracerProvider.Tracer(tracerName),
		propagators: propagators,
		logger:      p.Logger,
		requestDur:  requestDur,
		dpopProof:   dpopProof,
		statusList:  statusList,
	}, nil
}

// Observer wires the existing Observer hook surface into
// OpenTelemetry. It is safe to share a single Observer across
// JWKSCache, FetchJWKSOptions and the verification options; the per-fetch
// state is keyed on the JWKS URL via an internal sync.Map of active spans.
//
// Use NewObserver to construct.
type Observer struct {
	core *core

	// active maps a "url|attempt" key to the parent fetch span and
	// its start time. Per-fetch state is reaped on OK or terminal
	// error.
	active sync.Map // map[string]*fetchState

	// verifyStack maps the verifier name ("verify_mandate" and so on)
	// to its open spans, innermost last. The Observer interface carries
	// no call identity, so under concurrent calls with the same name
	// the end of one call may close the span another call opened. The
	// spans still all end and every call still counts once.
	verifyMu    sync.Mutex
	verifyStack map[string][]*verifyState
}

type fetchState struct {
	span  trace.Span
	start time.Time
	ctx   context.Context
}

type verifyState struct {
	span  trace.Span
	start time.Time
	ctx   context.Context
}

// NewObserver constructs an Observer that emits spans and metrics for
// every JWKS fetch attempt and every verification call.
//
// Returns an error if WithProviders is not passed or required providers
// are nil.
func NewObserver(opts ...Option) (*Observer, error) {
	var p Providers
	for _, opt := range opts {
		opt(&p)
	}
	core, err := newCore(p)
	if err != nil {
		return nil, err
	}
	return &Observer{
		core:        core,
		verifyStack: make(map[string][]*verifyState),
	}, nil
}

// OnJWKSFetchStart opens a fetch span for one attempt. The span ends on
// OnJWKSFetchOK or OnJWKSFetchError.
func (o *Observer) OnJWKSFetchStart(jwksURL string, attempt int) {
	if o == nil || o.core == nil {
		return
	}
	defer recoverObserver(o.core.logger, "OnJWKSFetchStart")
	// Use a fresh background context; the SDK does not pass one
	// through. Consumers that want trace propagation should wrap
	// http.Transport via NewTransport instead.
	ctx, span := o.core.tracer.Start(
		context.Background(),
		spanPrefix+EndpointJWKS,
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			attribute.String(attrEndpoint, EndpointJWKS),
			attribute.String(attrJWKSURL, jwksURL),
			attribute.Int(attrAttempt, attempt),
		),
	)
	o.active.Store(fetchKey(jwksURL), &fetchState{span: span, start: time.Now(), ctx: ctx})
	if o.core.logger != nil {
		o.core.logger.Info("oid4pay: JWKS fetch start",
			"endpoint", EndpointJWKS,
			"jwks_url", jwksURL,
			"attempt", attempt,
		)
	}
}

// OnJWKSFetchOK closes the active fetch span as success and records
// the duration histogram with outcome=ok.
func (o *Observer) OnJWKSFetchOK(jwksURL string, attempt int) {
	if o == nil || o.core == nil {
		return
	}
	defer recoverObserver(o.core.logger, "OnJWKSFetchOK")
	state := o.pop(jwksURL)
	if state == nil {
		return
	}
	state.span.SetAttributes(attribute.Int(attrAttempt, attempt))
	state.span.SetStatus(codes.Ok, "")
	state.span.End()
	o.core.requestDur.Record(
		state.ctx, time.Since(state.start).Seconds(),
		metric.WithAttributes(
			attribute.String(attrEndpoint, EndpointJWKS),
			attribute.String(attrOutcome, OutcomeOK),
		),
	)
	if o.core.logger != nil {
		o.core.logger.Info("oid4pay: JWKS fetch ok",
			"endpoint", EndpointJWKS,
			"jwks_url", jwksURL,
			"attempt", attempt,
		)
	}
}

// OnJWKSFetchError closes the active fetch span as error and records a
// duration sample with outcome=error. A retry opens a new span through
// OnJWKSFetchStart.
func (o *Observer) OnJWKSFetchError(jwksURL string, attempt int, errMsg string) {
	if o == nil || o.core == nil {
		return
	}
	defer recoverObserver(o.core.logger, "OnJWKSFetchError")
	state := o.pop(jwksURL)
	if state == nil {
		return
	}
	state.span.SetAttributes(
		attribute.Int(attrAttempt, attempt),
		attribute.String(attrErrorCode, errMsg),
	)
	state.span.SetStatus(codes.Error, errMsg)
	state.span.End()
	o.core.requestDur.Record(
		state.ctx, time.Since(state.start).Seconds(),
		metric.WithAttributes(
			attribute.String(attrEndpoint, EndpointJWKS),
			attribute.String(attrOutcome, OutcomeError),
		),
	)
	if o.core.logger != nil {
		o.core.logger.Error("oid4pay: JWKS fetch error",
			"endpoint", EndpointJWKS,
			"jwks_url", jwksURL,
			"attempt", attempt,
			"error", errMsg,
		)
	}
}

// OnJWKSRetry records a retry event with the backoff delay attached.
func (o *Observer) OnJWKSRetry(jwksURL string, attempt int, delayMs int) {
	if o == nil || o.core == nil {
		return
	}
	defer recoverObserver(o.core.logger, "OnJWKSRetry")
	o.core.requestDur.Record(
		context.Background(), 0,
		metric.WithAttributes(
			attribute.String(attrEndpoint, EndpointJWKS),
			attribute.String(attrOutcome, OutcomeRetry),
		),
	)
	if o.core.logger != nil {
		o.core.logger.Info("oid4pay: JWKS fetch retry",
			"endpoint", EndpointJWKS,
			"jwks_url", jwksURL,
			"attempt", attempt,
			"delay_ms", delayMs,
		)
	}
}

// OnVerifyStart opens a span for a VerifyMandate, VerifyOffer or
// VerifyCatalog call.
func (o *Observer) OnVerifyStart(name string) {
	if o == nil || o.core == nil {
		return
	}
	defer recoverObserver(o.core.logger, "OnVerifyStart")
	ctx, span := o.core.tracer.Start(
		context.Background(),
		spanPrefix+name,
		trace.WithSpanKind(trace.SpanKindInternal),
		trace.WithAttributes(attribute.String(attrEndpoint, name)),
	)
	o.verifyMu.Lock()
	o.verifyStack[name] = append(o.verifyStack[name], &verifyState{span: span, start: time.Now(), ctx: ctx})
	o.verifyMu.Unlock()
}

// OnVerifyOK closes the most recent open span of that name as success.
func (o *Observer) OnVerifyOK(name string) {
	if o == nil || o.core == nil {
		return
	}
	defer recoverObserver(o.core.logger, "OnVerifyOK")
	state := o.popVerify(name)
	if state == nil {
		return
	}
	state.span.SetStatus(codes.Ok, "")
	state.span.End()
	o.core.requestDur.Record(
		state.ctx, time.Since(state.start).Seconds(),
		metric.WithAttributes(
			attribute.String(attrEndpoint, name),
			attribute.String(attrOutcome, OutcomeOK),
		),
	)
}

// OnVerifyError closes the most recent open span of that name as error
// and records the error code as a span attribute.
func (o *Observer) OnVerifyError(name string, errorCode string) {
	if o == nil || o.core == nil {
		return
	}
	defer recoverObserver(o.core.logger, "OnVerifyError")
	state := o.popVerify(name)
	if state == nil {
		return
	}
	state.span.SetAttributes(attribute.String(attrErrorCode, errorCode))
	state.span.SetStatus(codes.Error, errorCode)
	state.span.End()
	o.core.requestDur.Record(
		state.ctx, time.Since(state.start).Seconds(),
		metric.WithAttributes(
			attribute.String(attrEndpoint, name),
			attribute.String(attrOutcome, OutcomeError),
		),
	)
	if o.core.logger != nil {
		o.core.logger.Error("oid4pay: verify failed",
			"endpoint", name,
			"error_code", errorCode,
		)
	}
}

// RecordDPoPProof increments oid4pay_sdk_dpop_proof_total. Consumers
// that mint DPoP proofs (the SDK does not) call this once per proof.
// jti and alg are recorded on a one-shot synthetic span for the
// audit trail; both default to omitted when empty.
func (o *Observer) RecordDPoPProof(ctx context.Context, jti, alg string) {
	if o == nil || o.core == nil {
		return
	}
	defer recoverObserver(o.core.logger, "RecordDPoPProof")
	o.core.dpopProof.Add(ctx, 1)
	if jti != "" || alg != "" {
		_, span := o.core.tracer.Start(
			ctx,
			spanPrefix+"dpop_proof",
			trace.WithSpanKind(trace.SpanKindInternal),
		)
		if jti != "" {
			span.SetAttributes(attribute.String(attrDPoPJTI, jti))
		}
		if alg != "" {
			span.SetAttributes(attribute.String(attrAlg, alg))
		}
		span.End()
	}
}

// RecordStatusListCheck increments oid4pay_sdk_status_list_check_total
// with the supplied outcome label. The SDK does not query a status
// list, so this is a consumer hook. mandateID and outcome are attached
// as span attributes.
func (o *Observer) RecordStatusListCheck(ctx context.Context, mandateID, outcome string) {
	if o == nil || o.core == nil {
		return
	}
	defer recoverObserver(o.core.logger, "RecordStatusListCheck")
	if outcome == "" {
		outcome = OutcomeOK
	}
	o.core.statusList.Add(
		ctx, 1,
		metric.WithAttributes(attribute.String(attrOutcome, outcome)),
	)
	_, span := o.core.tracer.Start(
		ctx,
		spanPrefix+EndpointStatusList,
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			attribute.String(attrEndpoint, EndpointStatusList),
			attribute.String(attrOutcome, outcome),
		),
	)
	if mandateID != "" {
		span.SetAttributes(attribute.String(attrMandateID, mandateID))
	}
	if outcome == OutcomeError {
		span.SetStatus(codes.Error, "status_list_check_failed")
	} else {
		span.SetStatus(codes.Ok, "")
	}
	span.End()
}

func (o *Observer) pop(jwksURL string) *fetchState {
	key := fetchKey(jwksURL)
	v, ok := o.active.LoadAndDelete(key)
	if !ok {
		return nil
	}
	state, ok := v.(*fetchState)
	if !ok {
		return nil
	}
	return state
}

func (o *Observer) popVerify(name string) *verifyState {
	o.verifyMu.Lock()
	defer o.verifyMu.Unlock()
	stack := o.verifyStack[name]
	if len(stack) == 0 {
		return nil
	}
	top := stack[len(stack)-1]
	o.verifyStack[name] = stack[:len(stack)-1]
	return top
}

func fetchKey(url string) string { return url }

// recoverObserver is the panic guard a hook needs: a panicking observer
// must not break the verifier path. Recovered panics are logged at error
// level when a Logger is wired; otherwise they are dropped.
func recoverObserver(logger Logger, hook string) {
	r := recover()
	if r == nil {
		return
	}
	if logger != nil {
		logger.Error("otel: observer panic recovered",
			"hook", hook,
			"recover", fmt.Sprintf("%v", r),
		)
	}
}

// Transport wraps an http.RoundTripper so each request becomes
// a CLIENT-kind span with W3C Trace Context propagation injected
// into the outbound headers. Pair this with the OID4Pay AS HTTP
// client (PAR, token exchange, status-list, introspect, revoke) and
// every round-trip surfaces as a span tagged with oid4pay.endpoint.
//
// Endpoint resolution: the wrapper checks (in order) the request
// context value WithEndpoint(...), the X-Oid4Pay-Endpoint request
// header, then the URL path heuristic. Unknown paths fall back to
// the literal request URL path so dashboards stay legible.
type Transport struct {
	core *core
	base http.RoundTripper
}

// NewTransport wraps base with OpenTelemetry instrumentation.
// Pass http.DefaultTransport as base when the consumer does not
// have a custom transport. The adapter is OFF by default; the
// consumer's http.Client must explicitly install this transport.
//
// Returns an error if WithProviders is not passed or required providers
// are nil.
func NewTransport(base http.RoundTripper, opts ...Option) (*Transport, error) {
	if base == nil {
		base = http.DefaultTransport
	}
	var p Providers
	for _, opt := range opts {
		opt(&p)
	}
	core, err := newCore(p)
	if err != nil {
		return nil, err
	}
	return &Transport{core: core, base: base}, nil
}

// endpointContextKey is the typed key used by WithEndpoint. Defined
// as a struct{} per Go context-key idiom to avoid collisions.
type endpointContextKey struct{}

// WithEndpoint returns a context that carries the OID4Pay endpoint
// label. Consumers wrap their request context before calling
// http.Client.Do so the Transport stamps the right label on the
// span and metric.
func WithEndpoint(ctx context.Context, endpoint string) context.Context {
	return context.WithValue(ctx, endpointContextKey{}, endpoint)
}

// endpointFromContext returns the endpoint label or "" when unset.
func endpointFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(endpointContextKey{}).(string)
	return v
}

// RoundTrip implements http.RoundTripper.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t == nil || t.core == nil {
		return http.DefaultTransport.RoundTrip(req)
	}
	endpoint := endpointFromContext(req.Context())
	if endpoint == "" {
		endpoint = req.Header.Get("X-Oid4Pay-Endpoint")
	}
	if endpoint == "" {
		endpoint = endpointFromPath(req.URL.Path)
	}

	ctx, span := t.core.tracer.Start(
		req.Context(),
		spanPrefix+endpoint,
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			attribute.String(attrEndpoint, endpoint),
			attribute.String("http.method", req.Method),
			attribute.String("http.url", req.URL.String()),
		),
	)

	// Inject W3C Trace Context (+ Baggage) into outbound headers.
	// The propagator mutates req.Header in place.
	req = req.WithContext(ctx)
	t.core.propagators.Inject(ctx, propagation.HeaderCarrier(req.Header))

	start := time.Now()
	resp, err := t.base.RoundTrip(req)
	dur := time.Since(start)

	outcome := OutcomeOK
	if err != nil {
		outcome = OutcomeError
		span.SetStatus(codes.Error, err.Error())
		span.SetAttributes(attribute.String(attrErrorCode, err.Error()))
	} else if resp != nil {
		span.SetAttributes(attribute.Int(attrStatusCode, resp.StatusCode))
		if resp.StatusCode >= 500 {
			outcome = OutcomeError
			span.SetStatus(codes.Error, "server_error")
		} else if resp.StatusCode >= 400 {
			outcome = OutcomeError
			span.SetStatus(codes.Error, "client_error")
		} else {
			span.SetStatus(codes.Ok, "")
		}
	}

	t.core.requestDur.Record(
		ctx, dur.Seconds(),
		metric.WithAttributes(
			attribute.String(attrEndpoint, endpoint),
			attribute.String(attrOutcome, outcome),
		),
	)
	if t.core.logger != nil {
		level := t.core.logger.Info
		if outcome == OutcomeError {
			level = t.core.logger.Error
		}
		statusCode := 0
		if resp != nil {
			statusCode = resp.StatusCode
		}
		level("oid4pay: AS round-trip",
			"endpoint", endpoint,
			"method", req.Method,
			"status_code", statusCode,
			"outcome", outcome,
			"duration_ms", strconv.FormatInt(dur.Milliseconds(), 10),
		)
	}

	span.End()
	return resp, err
}

// endpointFromPath maps the AS path to a canonical endpoint label.
// Returns the raw path when no match is found so the span name
// stays useful.
func endpointFromPath(path string) string {
	switch {
	case path == "" || path == "/":
		return "unknown"
	case path == "/oauth/par" || path == "/par":
		return EndpointPAR
	case path == "/oauth/token" || path == "/token":
		return EndpointToken
	case path == "/oauth/introspect":
		return EndpointIntrospect
	case path == "/oauth/revoke":
		return EndpointRevoke
	case path == "/oauth/jwks.json" || path == "/.well-known/jwks.json" || path == "/jwks.json":
		return EndpointJWKS
	case path == "/oauth/status-list" || path == "/status-list" ||
		strings.HasPrefix(path, "/oauth/status-list/") || strings.HasPrefix(path, "/status-list/"):
		return EndpointStatusList
	default:
		return path
	}
}
