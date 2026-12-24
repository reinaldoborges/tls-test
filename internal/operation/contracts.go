// Package operation defines backend-neutral contracts for HTTPS tests and
// server capability discovery.
package operation

import (
	"context"
	"net/http"
)

// TLSVersion identifies a TLS protocol version without depending on a TLS
// implementation.
type TLSVersion string

const (
	// TLS10 identifies TLS 1.0.
	TLS10 TLSVersion = "TLS 1.0"
	// TLS11 identifies TLS 1.1.
	TLS11 TLSVersion = "TLS 1.1"
	// TLS12 identifies TLS 1.2.
	TLS12 TLSVersion = "TLS 1.2"
	// TLS13 identifies TLS 1.3.
	TLS13 TLSVersion = "TLS 1.3"
)

// Group identifies a key-exchange group by its protocol name.
type Group string

// CipherSuite identifies a cipher suite by its protocol name.
type CipherSuite string

// SignatureScheme identifies a signature scheme by its protocol name.
type SignatureScheme string

// Offer describes exact protocol values requested by an operation. Empty
// selections do not imply backend defaults, local capabilities, or an
// exhaustive offer.
type Offer struct {
	Versions         []TLSVersion
	CipherSuites     []CipherSuite
	Groups           []Group
	SignatureSchemes []SignatureScheme
}

// TrustPolicy describes how certificate trust is requested.
type TrustPolicy string

const (
	// TrustSystem requests system trust roots.
	TrustSystem TrustPolicy = "system"
	// TrustSystemAndCustom requests system roots and supplied custom roots.
	TrustSystemAndCustom TrustPolicy = "system-and-custom"
	// TrustCustomOnly requests only supplied custom roots.
	TrustCustomOnly TrustPolicy = "custom-only"
	// TrustUnverified requests no certificate verification.
	TrustUnverified TrustPolicy = "unverified"
)

// HTTPSRequest contains backend-neutral inputs for one HTTPS test.
type HTTPSRequest struct {
	URL             string
	Trust           TrustPolicy
	AdditionalCAPEM []byte
	Offer           Offer
}

// ObservationState qualifies what an operation established about a value.
type ObservationState string

const (
	// ObservationNegotiated confirms that the value was negotiated.
	ObservationNegotiated ObservationState = "negotiated"
	// ObservationObserved means the value was seen but not confirmed negotiated.
	ObservationObserved ObservationState = "observed"
	// ObservationNotNegotiated confirms the value was not negotiated.
	ObservationNotNegotiated ObservationState = "not negotiated"
	// ObservationUnavailable means the operation could not determine the value.
	ObservationUnavailable ObservationState = "unavailable"
	// ObservationInapplicable means the value does not apply.
	ObservationInapplicable ObservationState = "inapplicable"
	// ObservationNotObserved means the value has not been observed.
	ObservationNotObserved ObservationState = "not observed"
)

// Observation records a protocol-neutral value and the certainty of the
// observation.
type Observation struct {
	Parameter string
	Value     string
	State     ObservationState
	Reason    string
}

// FailureStage identifies the stage at which an HTTPS test failed.
type FailureStage string

const (
	// FailureInput identifies invalid operation input.
	FailureInput FailureStage = "input"
	// FailureConnection identifies a connection failure.
	FailureConnection FailureStage = "connection"
	// FailureTLS identifies a TLS-stage failure.
	FailureTLS FailureStage = "TLS"
	// FailureVerification identifies a certificate verification failure.
	FailureVerification FailureStage = "verification"
	// FailureHTTP identifies an HTTP request or response failure.
	FailureHTTP FailureStage = "HTTP"
	// FailureResponse identifies a response-reading failure.
	FailureResponse FailureStage = "response"
)

// Failure describes an unsuccessful stage without assigning backend-specific
// meaning to the error.
type Failure struct {
	Stage   FailureStage
	Message string
}

// HTTPSResult contains observations and the HTTP response, when one exists.
type HTTPSResult struct {
	TLSObservations []Observation
	Verification    Observation
	HTTP            HTTPResponse
	Failure         *Failure
	Warnings        []string
}

// HTTPResponse contains response metadata and any body bytes retained by the
// operation. Header names are interpreted case-insensitively.
type HTTPResponse struct {
	StatusCode    int
	Headers       http.Header
	Body          []byte
	BodyTruncated bool
}

// HTTPSOperation performs one HTTPS test.
type HTTPSOperation interface {
	Run(context.Context, HTTPSRequest) HTTPSResult
}

// HTTPSOperationFunc adapts a function to HTTPSOperation.
type HTTPSOperationFunc func(context.Context, HTTPSRequest) HTTPSResult

// Run invokes f with the supplied context and request.
func (f HTTPSOperationFunc) Run(ctx context.Context, request HTTPSRequest) HTTPSResult {
	return f(ctx, request)
}

// DiscoveryRequest contains the shared HTTPS inputs and exact offers to
// evaluate. An empty offer list does not imply a backend-default offer.
type DiscoveryRequest struct {
	HTTPS  HTTPSRequest
	Offers []Offer
}

// DiscoveryOutcome classifies one discovery observation.
type DiscoveryOutcome string

const (
	// DiscoveryAccepted means the evaluated offer was accepted.
	DiscoveryAccepted DiscoveryOutcome = "accepted"
	// DiscoveryRejected means the evaluated offer was rejected.
	DiscoveryRejected DiscoveryOutcome = "rejected"
	// DiscoveryInconclusive means the observation established neither acceptance nor rejection.
	DiscoveryInconclusive DiscoveryOutcome = "inconclusive"
	// DiscoveryLocalLimit means operation-local constraints prevented evaluation.
	DiscoveryLocalLimit DiscoveryOutcome = "local limitation"
	// DiscoveryInapplicable means the offer does not apply to the requested protocol.
	DiscoveryInapplicable DiscoveryOutcome = "inapplicable"
	// DiscoveryMismatch means observed parameters differed from the evaluated offer.
	DiscoveryMismatch DiscoveryOutcome = "actual-parameter mismatch"
	// DiscoveryUnattempted means planned work was not evaluated.
	DiscoveryUnattempted DiscoveryOutcome = "unattempted"
)

// DiscoveryObservation records the outcome of evaluating one exact offer.
type DiscoveryObservation struct {
	Offer        Offer
	Outcome      DiscoveryOutcome
	Observations []Observation
	Detail       string
}

// DiscoveryResult contains completed observations and any known plan size.
type DiscoveryResult struct {
	Observations []DiscoveryObservation
	Attempted    int
	Planned      int
	PlannedKnown bool
	Stopped      string
}

// DiscoveryOperation performs server capability discovery.
type DiscoveryOperation interface {
	Discover(context.Context, DiscoveryRequest) DiscoveryResult
}

// DiscoveryOperationFunc adapts a function to DiscoveryOperation.
type DiscoveryOperationFunc func(context.Context, DiscoveryRequest) DiscoveryResult

// Discover invokes f with the supplied context and request.
func (f DiscoveryOperationFunc) Discover(ctx context.Context, request DiscoveryRequest) DiscoveryResult {
	return f(ctx, request)
}
