// Package operation defines backend-neutral contracts for HTTPS tests and
// server capability discovery.
package operation

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/reinaldoborges/tls-test/internal/urlpolicy"
)

const (
	// DiscoveryMaxAttempts bounds the number of handshakes in one discovery.
	DiscoveryMaxAttempts = 32
	// DiscoveryMaxDuration bounds the time spent in one discovery.
	DiscoveryMaxDuration = 30 * time.Second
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
	Versions          []TLSVersion      `json:"versions,omitempty"`
	CipherSuites      []CipherSuite     `json:"cipher_suites,omitempty"`
	TLS13CipherSuites []CipherSuite     `json:"tls13_cipher_suites,omitempty"`
	Groups            []Group           `json:"groups,omitempty"`
	SignatureSchemes  []SignatureScheme `json:"signature_schemes,omitempty"`
}

// VersionParseError retains the malformed version token.
type VersionParseError struct {
	Kind          VersionParseErrorKind
	OriginalToken string
	TrimmedToken  string
}

func (err *VersionParseError) Error() string {
	return fmt.Sprintf("%s TLS version %q", err.Kind, err.TrimmedToken)
}

type VersionParseErrorKind string

const (
	VersionInvalid   VersionParseErrorKind = "invalid"
	VersionDuplicate VersionParseErrorKind = "duplicate"
)

// ParseTLSVersions parses protocol version names without using a TLS
// implementation or implying support by any implementation.
func ParseTLSVersions(value string) ([]TLSVersion, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	versions := make([]TLSVersion, 0)
	seen := make(map[TLSVersion]bool)
	for _, original := range strings.Split(value, ",") {
		token := strings.TrimSpace(original)
		version := TLSVersion("TLS " + token)
		switch token {
		case "1.0", "1.1", "1.2", "1.3":
		default:
			return nil, &VersionParseError{Kind: VersionInvalid, OriginalToken: original, TrimmedToken: token}
		}
		if seen[version] {
			return nil, &VersionParseError{Kind: VersionDuplicate, OriginalToken: original, TrimmedToken: token}
		}
		seen[version] = true
		versions = append(versions, version)
	}
	return versions, nil
}

// KnownTLSVersions is a small editable vocabulary, not an exhaustive
// inventory, backend default, or promise of executability.
func KnownTLSVersions() []TLSVersion {
	return []TLSVersion{TLS10, TLS11, TLS12, TLS13}
}

var offerNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

// ParseOfferNames parses a comma-separated draft list. "default" and "none"
// represent empty selections; no local capability is inferred.
func ParseOfferNames(value string) ([]string, error) {
	value = strings.TrimSpace(value)
	if value == "" || strings.EqualFold(value, "default") || strings.EqualFold(value, "none") {
		return nil, nil
	}
	names := make([]string, 0)
	seen := make(map[string]bool)
	for _, original := range strings.Split(value, ",") {
		name := strings.TrimSpace(original)
		if !offerNamePattern.MatchString(name) {
			return nil, fmt.Errorf("invalid offer name %q", name)
		}
		key := strings.ToUpper(name)
		if seen[key] {
			return nil, fmt.Errorf("duplicate offer name %q", name)
		}
		seen[key] = true
		names = append(names, name)
	}
	return names, nil
}

// These choice lists are conveniences for editing; they are not exhaustive
// inventories, backend defaults, or claims that a backend can execute them.
func KnownLegacyCipherSuites() []CipherSuite {
	return []CipherSuite{
		"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
		"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
		"TLS_RSA_WITH_AES_128_GCM_SHA256",
		"TLS_RSA_WITH_AES_256_GCM_SHA384",
	}
}

func KnownTLS13CipherSuites() []CipherSuite {
	return []CipherSuite{
		"TLS_AES_128_GCM_SHA256",
		"TLS_AES_256_GCM_SHA384",
		"TLS_CHACHA20_POLY1305_SHA256",
	}
}

func KnownGroups() []Group {
	return []Group{
		"X25519", "CurveP256", "CurveP384", "CurveP521",
		"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024",
	}
}

func KnownSignatureSchemes() []SignatureScheme {
	return []SignatureScheme{"rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "ecdsa_secp256r1_sha256", "ed25519"}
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
	URL                  string
	Trust                TrustPolicy
	AdditionalCAPEM      []byte
	Offer                Offer
	AllowLegacy          bool
	AllowInsecureCiphers bool
	DisableHybrid        bool
	MaxResponseBytes     int64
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
	Available bool
}

// Status describes the outcome of an individual operation stage.
type Status string

const (
	StatusNotAttempted Status = "not attempted"
	StatusSucceeded    Status = "succeeded"
	StatusFailed       Status = "failed"
	StatusUnverified   Status = "unverified"
	StatusRedirect     Status = "redirect"
	StatusHTTPError    Status = "HTTP error"
)

// ObservedValue carries a value and its observation qualification.
type ObservedValue = Observation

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
	TLSObservations         []Observation
	TLS                     TLSHandshake
	Verification            Observation
	CertificateVerification Verification
	HTTP                    HTTPResponse
	Failure                 *Failure
	Warnings                []string
}

// TLSHandshake contains protocol-neutral TLS observations and certificate
// metadata retained by an operation.
type TLSHandshake struct {
	Status                      Status
	Observations                []Observation
	Version                     string
	VersionObservation          Observation
	CipherSuite                 string
	CipherSuiteObservation      Observation
	CipherAlgorithm             Observation
	CipherKeyLength             Observation
	CipherMode                  Observation
	SuiteHash                   Observation
	NegotiatedGroup             Observation
	GroupDetails                Observation
	ExchangeClass               string
	ExchangeComponents          []string
	HandshakeSignature          Observation
	ALPN                        string
	ALPNObservation             Observation
	Resumption                  Observation
	PeerCertificates            []Certificate
	VerifiedChains              [][]Certificate
	PeerCertificatesObservation Observation
	VerifiedChainsObservation   Observation
	RevocationChecked           bool
}

// Certificate carries reportable peer-certificate metadata without exposing a
// crypto/x509 certificate or backend execution object.
type Certificate struct {
	Subject   string
	Issuer    string
	DNSNames  []string
	NotBefore time.Time
	NotAfter  time.Time
	Signature string
	PublicKey string
}

type Verification struct {
	Status Status
	Reason string
}

// HTTPResponse contains response metadata and any body bytes retained by the
// operation. Header names are interpreted case-insensitively.
type HTTPResponse struct {
	Status        Status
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
	HTTPS       HTTPSRequest
	Offers      []Offer
	MaxAttempts int
	MaxDuration time.Duration
	Progress    func(DiscoveryProgress)
}

// DiscoveryProgress describes completed work during one discovery operation.
type DiscoveryProgress struct {
	Attempted int
	Completed int
	Planned   int
	Elapsed   time.Duration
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
	Offer            Offer
	Version          TLSVersion
	CipherSuite      CipherSuite
	TLS13CipherSuite CipherSuite
	Group            Group
	SignatureScheme  SignatureScheme
	Actual           TLSHandshake
	Verification     Verification
	FailureStage     FailureStage
	Outcome          DiscoveryOutcome
	Observations     []Observation
	Detail           string
}

// DiscoveryResult contains completed observations and any known plan size.
type DiscoveryResult struct {
	Observations            []DiscoveryObservation
	Stopped                 string
	Warnings                []string
	MaxAttempts             int
	MaxDuration             time.Duration
	DisableHybrid           bool
	Attempted               int
	Planned                 int
	PlannedKnown            bool
	Unattempted             int
	Elapsed                 time.Duration
	UnattemptedCombinations []DiscoveryObservation
	UnattemptedTruncated    bool
	OutcomeCounts           map[DiscoveryOutcome]int
}

// ValidateHTTPSRequest checks request syntax and trust inputs without
// inspecting local TLS implementation capabilities or applying defaults.
func ValidateHTTPSRequest(request HTTPSRequest) error {
	_, reason := urlpolicy.Parse(request.URL)
	if reason != urlpolicy.ReasonNone {
		return fmt.Errorf("invalid HTTPS URL: %s", reason)
	}
	switch request.Trust {
	case TrustSystem, TrustUnverified:
		if len(request.AdditionalCAPEM) > 0 {
			return ValidateCAPEM(request.AdditionalCAPEM)
		}
	case TrustSystemAndCustom, TrustCustomOnly:
		if err := ValidateCAPEM(request.AdditionalCAPEM); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported trust policy %q", request.Trust)
	}
	return ValidateOffer(request.Offer)
}

// ValidateOffer checks that protocol-name lists are syntactically valid and
// do not contain duplicates. It does not claim that a value is executable.
func ValidateOffer(offer Offer) error {
	versions := make(map[TLSVersion]bool, len(offer.Versions))
	for _, version := range offer.Versions {
		switch version {
		case TLS10, TLS11, TLS12, TLS13:
		default:
			return fmt.Errorf("unsupported TLS version %q; SSL is not a TLS version", version)
		}
		if versions[version] {
			return fmt.Errorf("duplicate TLS version %q", version)
		}
		versions[version] = true
	}
	for _, list := range []struct {
		label string
		names []string
	}{
		{"cipher suite", toStrings(offer.CipherSuites)},
		{"TLS 1.3 cipher suite", toStrings(offer.TLS13CipherSuites)},
		{"key exchange group", toStrings(offer.Groups)},
		{"signature scheme", toStrings(offer.SignatureSchemes)},
	} {
		names, err := ParseOfferNames(strings.Join(list.names, ","))
		if err != nil {
			return fmt.Errorf("invalid %s offer: %w", list.label, err)
		}
		if len(names) != len(list.names) {
			return fmt.Errorf("invalid %s offer", list.label)
		}
	}
	return nil
}

// ValidateCAPEM checks that data contains only CA certificates. It does not
// create a trust pool or perform certificate verification.
func ValidateCAPEM(data []byte) error {
	if len(data) == 0 {
		return fmt.Errorf("custom trust policy requires CA certificates")
	}
	if len(data) > 1024*1024 {
		return fmt.Errorf("CA input exceeds the 1048576-byte size limit")
	}
	rest := bytes.TrimSpace(data)
	count := 0
	for len(rest) > 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			if bytes.Contains(rest, []byte("PRIVATE KEY")) {
				return fmt.Errorf("private key material is not allowed in a test configuration")
			}
			return fmt.Errorf("CA input must contain only PEM certificates")
		}
		block, remaining := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return fmt.Errorf("CA input must contain only PEM certificates")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("invalid CA certificate: %w", err)
		}
		if !certificate.IsCA || !certificate.BasicConstraintsValid ||
			certificate.KeyUsage != 0 && certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
			return fmt.Errorf("certificate is not a usable CA: %s", certificate.Subject)
		}
		now := time.Now()
		if now.Before(certificate.NotBefore) || now.After(certificate.NotAfter) {
			return fmt.Errorf("CA certificate is not currently valid: %s", certificate.Subject)
		}
		count++
		rest = bytes.TrimSpace(remaining)
	}
	if count == 0 {
		return fmt.Errorf("CA input must contain at least one PEM certificate")
	}
	return nil
}

func toStrings[T ~string](values []T) []string {
	out := make([]string, len(values))
	for index, value := range values {
		out[index] = string(value)
	}
	return out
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
