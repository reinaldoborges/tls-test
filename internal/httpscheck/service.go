package httpscheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/reinaldoborges/tls-test/internal/urlpolicy"
)

const (
	// DefaultMaxResponseBytes is the default limit for retained response bodies.
	DefaultMaxResponseBytes int64 = 64 * 1024
	// MaxAllowedResponseBytes is the largest response-body limit a caller can request.
	MaxAllowedResponseBytes int64 = 1024 * 1024
	// DefaultRequestTimeout is the maximum duration of an HTTPS request.
	DefaultRequestTimeout = 15 * time.Second
)

// Status describes the outcome of an individual test stage.
type Status string

const (
	// StatusNotAttempted indicates that a stage was not attempted.
	StatusNotAttempted Status = "not attempted"
	// StatusSucceeded indicates that a stage completed successfully.
	StatusSucceeded Status = "succeeded"
	// StatusFailed indicates that a stage failed.
	StatusFailed Status = "failed"
	// StatusUnverified indicates that the connection was not verified.
	StatusUnverified Status = "unverified"
	// StatusRedirect indicates that the response was a redirect.
	StatusRedirect Status = "redirect"
	// StatusHTTPError indicates that the server returned an HTTP error status.
	StatusHTTPError Status = "HTTP error"
)

// Stage identifies the part of an HTTPS test where a failure occurred.
type Stage string

const (
	// StageInput identifies invalid test input.
	StageInput Stage = "input"
	// StageConnection identifies a failure establishing a network connection.
	StageConnection Stage = "connection"
	// StageTLS identifies a TLS handshake failure.
	StageTLS Stage = "TLS"
	// StageVerification identifies a certificate verification failure.
	StageVerification Stage = "verification"
	// StageHTTP identifies a failure making or receiving the HTTP request.
	StageHTTP Stage = "HTTP"
	// StageResponse identifies a failure reading the HTTP response.
	StageResponse Stage = "response"
)

// Config contains the inputs for an HTTPS test.
type Config struct {
	URL                  string
	Backend              Backend
	AdditionalCAPEM      []byte
	CustomCARequested    bool
	TrustOnlyCustomRoots bool
	SkipVerification     bool
	MaxResponseBytes     int64
	TLS                  TLSOptions
}

// Service runs bounded HTTPS tests.
type Service struct {
	timeout time.Duration
}

// Result contains the observations and outcome of an HTTPS test.
type Result struct {
	Backend      Backend
	TLS          TLSResult
	Verification VerificationResult
	HTTP         HTTPResult
	Failure      *Failure
	Warnings     []string
}

// TLSResult contains the TLS handshake observations.
type TLSResult struct {
	Status                      Status
	Version                     string
	VersionObservation          ObservedValue
	CipherSuite                 string
	CipherSuiteObservation      ObservedValue
	CipherAlgorithm             ObservedValue
	CipherKeyLength             ObservedValue
	CipherMode                  ObservedValue
	SuiteHash                   ObservedValue
	NegotiatedGroup             ObservedValue
	GroupDetails                ObservedValue
	ExchangeClass               string
	ExchangeComponents          []string
	HandshakeSignature          ObservedValue
	ALPN                        string
	ALPNObservation             ObservedValue
	Resumption                  ObservedValue
	PeerCertificates            []CertificateInfo
	VerifiedChains              [][]CertificateInfo
	PeerCertificatesObservation ObservedValue
	VerifiedChainsObservation   ObservedValue
	RevocationChecked           bool
}

// VerificationResult contains the certificate verification outcome.
type VerificationResult struct {
	Status Status
	Reason string
}

// HTTPResult contains the HTTP response status, headers, and retained body.
type HTTPResult struct {
	Status        Status
	StatusCode    int
	Headers       http.Header
	Body          []byte
	BodyTruncated bool
}

// Failure identifies the failed test stage and its error message.
type Failure struct {
	Stage   Stage
	Message string
}

// ObservationState qualifies whether a TLS parameter was negotiated, unavailable,
// inapplicable, or not yet observed.
type ObservationState string

const (
	// ObservationNegotiated indicates that the parameter was confirmed as negotiated.
	ObservationNegotiated ObservationState = "negotiated"
	// ObservationObserved indicates that the parameter was observed but not confirmed as negotiated.
	ObservationObserved ObservationState = "observed, not confirmed negotiated"
	// ObservationPresent indicates that the parameter was observed.
	ObservationPresent ObservationState = "observed"
	// ObservationNotNegotiated indicates that the parameter was not negotiated.
	ObservationNotNegotiated ObservationState = "not negotiated"
	// ObservationUnavailable indicates that the parameter could not be determined.
	ObservationUnavailable ObservationState = "unavailable"
	// ObservationInapplicable indicates that the parameter does not apply.
	ObservationInapplicable ObservationState = "inapplicable"
	// ObservationUnobserved indicates that the parameter has not yet been observed.
	ObservationUnobserved ObservationState = "not yet observed"
)

// ObservedValue represents a TLS parameter and why it may not be available.
type ObservedValue struct {
	State     ObservationState
	Value     string
	Available bool
	Reason    string
}

// CertificateInfo contains the reported details of a peer certificate.
type CertificateInfo struct {
	Subject   string
	Issuer    string
	DNSNames  []string
	NotBefore time.Time
	NotAfter  time.Time
	Signature string
	PublicKey string
}

// NewService creates a service with the default request timeout.
func NewService() *Service {
	return &Service{timeout: DefaultRequestTimeout}
}

// Run performs one HTTPS request and reports its TLS, verification, and HTTP results.
func (s *Service) Run(ctx context.Context, config Config) Result {
	result := Result{
		Backend:      SelectedBackend(config.Backend),
		TLS:          initialTLSResult(config.Backend),
		Verification: VerificationResult{Status: StatusNotAttempted},
		HTTP:         HTTPResult{Status: StatusNotAttempted},
	}

	if err := ValidateBackend(config.Backend); err != nil {
		markTLSBackendUnavailable(&result.TLS, err.Error())
		result.Failure = &Failure{Stage: StageInput, Message: err.Error()}
		return result
	}
	if result.Backend == BackendOpenSSL {
		return s.runOpenSSL(ctx, config, result)
	}
	target, err := validateURL(config.URL)
	if err != nil {
		result.Failure = &Failure{Stage: StageInput, Message: err.Error()}
		return result
	}

	minVersion, maxVersion, warnings, err := config.TLS.versionRange()
	if err != nil {
		result.Failure = &Failure{Stage: StageInput, Message: err.Error()}
		return result
	}
	activeVersions := make([]uint16, 0, int(maxVersion-minVersion)+1)
	for version := minVersion; version <= maxVersion; version++ {
		activeVersions = append(activeVersions, version)
	}
	if err := config.TLS.ValidateTLS13CipherSuites(config.Backend, activeVersions); err != nil {
		result.Failure = &Failure{Stage: StageInput, Message: err.Error()}
		return result
	}
	result.Warnings = warnings
	options := config.TLS
	if minVersion >= tls.VersionTLS13 {
		options.CipherSuites = nil
	}
	if err := options.validateSignatureSchemes(maxVersion); err != nil {
		result.Failure = &Failure{Stage: StageInput, Message: err.Error()}
		return result
	}
	groups, suites, err := options.keyExchangeSettings(maxVersion)
	if err != nil {
		result.Failure = &Failure{Stage: StageInput, Message: err.Error()}
		return result
	}
	cipherWarnings, err := options.validateCiphers(minVersion, maxVersion)
	if err != nil {
		result.Failure = &Failure{Stage: StageInput, Message: err.Error()}
		return result
	}
	result.Warnings = append(result.Warnings, cipherWarnings...)

	maxResponseBytes := config.MaxResponseBytes
	if maxResponseBytes == 0 {
		maxResponseBytes = DefaultMaxResponseBytes
	}
	if maxResponseBytes < 0 || maxResponseBytes > MaxAllowedResponseBytes {
		result.Failure = &Failure{
			Stage:   StageInput,
			Message: fmt.Sprintf("response limit must be between 1 and %d bytes", MaxAllowedResponseBytes),
		}
		return result
	}

	roots, err := makeRootPool(config)
	if err != nil {
		result.Failure = &Failure{Stage: StageVerification, Message: err.Error()}
		result.Verification.Status = StatusFailed
		result.Verification.Reason = err.Error()
		return result
	}
	if config.SkipVerification {
		result.Verification = VerificationResult{Status: StatusUnverified, Reason: "certificate and hostname verification disabled by configuration; verification was not attempted"}
	}

	var handshakeState tls.ConnectionState
	var handshakeErr error
	verification := result.Verification
	handshakeObserved := false
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		result.Failure = &Failure{Stage: StageInput, Message: err.Error()}
		return result
	}

	dialer := &net.Dialer{}
	tlsConfig := &tls.Config{
		MinVersion:         minVersion,
		MaxVersion:         maxVersion,
		CipherSuites:       suites,
		CurvePreferences:   groups,
		RootCAs:            roots,
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: true,
	}
	// Explicit verification retains peer certificates when the chain or name is rejected.
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		handshakeState = state
		if config.SkipVerification {
			verification = VerificationResult{Status: StatusUnverified, Reason: "certificate and hostname verification disabled"}
			return nil
		}
		if len(state.PeerCertificates) == 0 {
			err := fmt.Errorf("server did not present a certificate")
			verification = VerificationResult{Status: StatusFailed, Reason: err.Error()}
			return err
		}
		intermediates := x509.NewCertPool()
		for _, cert := range state.PeerCertificates[1:] {
			intermediates.AddCert(cert)
		}
		chains, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{
			DNSName:       target.Hostname(),
			Roots:         roots,
			Intermediates: intermediates,
		})
		if err != nil {
			verification = VerificationResult{Status: StatusFailed, Reason: err.Error()}
			return err
		}
		handshakeState.VerifiedChains = chains
		verification.Status = StatusSucceeded
		return nil
	}
	transport := &http.Transport{
		Proxy:             nil,
		TLSClientConfig:   tlsConfig,
		ForceAttemptHTTP2: true,
		DisableKeepAlives: true,
		DialTLSContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			rawConn, err := dialer.DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			config := tlsConfig.Clone()
			config.ServerName = serverName(address)
			tlsConn := tls.Client(rawConn, config)
			handshakeErr = tlsConn.HandshakeContext(ctx)
			verifiedChains := handshakeState.VerifiedChains
			peerCertificates := handshakeState.PeerCertificates
			handshakeState = tlsConn.ConnectionState()
			if len(handshakeState.PeerCertificates) == 0 {
				handshakeState.PeerCertificates = peerCertificates
			}
			handshakeState.VerifiedChains = verifiedChains
			handshakeObserved = true
			if handshakeErr != nil {
				_ = tlsConn.Close()
				return nil, handshakeErr
			}
			return tlsConn, nil
		},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   s.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer transport.CloseIdleConnections()

	response, err := client.Do(request)
	if handshakeObserved {
		populateTLSResult(&result.TLS, handshakeState)
		result.Verification = verification
		if handshakeErr == nil && handshakeState.HandshakeComplete {
			result.TLS.Status = StatusSucceeded
		} else if handshakeErr != nil {
			result.TLS.Status = StatusFailed
		}
		populateCertificateObservations(&result.TLS, verification)
	}
	if err != nil {
		stage := classifyFailure(err, handshakeObserved, handshakeErr)
		if verification.Status == StatusFailed {
			stage = StageVerification
		}
		result.Failure = &Failure{Stage: stage, Message: usefulError(err)}
		if stage == StageVerification {
			result.TLS.Status = StatusFailed
			result.Verification.Status = StatusFailed
		}
		return result
	}
	defer response.Body.Close()

	result.HTTP.StatusCode = response.StatusCode
	result.HTTP.Headers = response.Header.Clone()
	switch {
	case response.StatusCode >= http.StatusBadRequest:
		result.HTTP.Status = StatusHTTPError
	case response.StatusCode >= http.StatusMultipleChoices && response.StatusCode < http.StatusBadRequest && response.Header.Get("Location") != "":
		result.HTTP.Status = StatusRedirect
	default:
		result.HTTP.Status = StatusSucceeded
	}

	body, readErr := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if int64(len(body)) > maxResponseBytes {
		result.HTTP.Body = body[:maxResponseBytes]
		result.HTTP.BodyTruncated = true
	} else {
		result.HTTP.Body = body
	}
	if readErr != nil {
		result.Failure = &Failure{Stage: StageResponse, Message: readErr.Error()}
	}
	return result
}

func validateURL(raw string) (*url.URL, error) {
	parsed, reason := urlpolicy.Parse(raw)
	switch reason {
	case urlpolicy.ReasonNone:
		return parsed, nil
	case urlpolicy.ReasonMalformedURL:
		return nil, fmt.Errorf("invalid HTTPS URL")
	case urlpolicy.ReasonHTTPSRequired, urlpolicy.ReasonAbsoluteURLRequired:
		return nil, fmt.Errorf("URL must be an absolute HTTPS URL with a host")
	case urlpolicy.ReasonUserInfoNotAllowed:
		return nil, fmt.Errorf("URL user information is not allowed")
	case urlpolicy.ReasonInvalidPort:
		return nil, fmt.Errorf("URL port must be between 1 and 65535")
	}
	panic("unhandled URL policy rejection reason")
}

func serverName(address string) string {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return ""
	}
	return strings.Trim(host, "[]")
}

func populateTLSResult(result *TLSResult, state tls.ConnectionState) {
	if version := tlsVersionName(state.Version); version != "" {
		result.Version = version
		result.VersionObservation = tlsObservation(version, state.HandshakeComplete)
	} else if state.HandshakeComplete {
		result.VersionObservation = unavailableValue("Go crypto/tls did not expose a protocol version for this completed handshake")
	}
	if state.CipherSuite != 0 {
		result.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
		result.CipherSuiteObservation = tlsObservation(result.CipherSuite, state.HandshakeComplete)
	} else if state.HandshakeComplete {
		result.CipherSuiteObservation = unavailableValue("Go crypto/tls did not expose a cipher suite for this completed handshake")
	}
	if state.CurveID != 0 {
		result.NegotiatedGroup = tlsObservation(state.CurveID.String(), state.HandshakeComplete)
		if group, ok := groupInfo(state.CurveID); ok {
			result.ExchangeClass = group.class
			result.ExchangeComponents = append([]string(nil), group.components...)
		}
	} else if state.CipherSuite != 0 && isRSASuite(state.CipherSuite) {
		result.NegotiatedGroup = ObservedValue{
			State:  ObservationInapplicable,
			Reason: "RSA key exchange has no negotiated group",
		}
		result.ExchangeClass = "RSA key exchange"
	} else if state.HandshakeComplete {
		result.NegotiatedGroup = unavailableValue("Go crypto/tls did not expose a negotiated group for this completed handshake")
	}
	populateDetailResult(result, state)
	result.ALPN = state.NegotiatedProtocol
	if state.NegotiatedProtocol != "" {
		result.ALPNObservation = tlsObservation(state.NegotiatedProtocol, state.HandshakeComplete)
	}
	if state.HandshakeComplete {
		if state.NegotiatedProtocol == "" {
			result.ALPNObservation = ObservedValue{
				State: ObservationNotNegotiated, Value: "not negotiated", Available: true,
			}
		}
		result.Resumption = tlsObservation("not resumed", true)
		if state.DidResume {
			result.Resumption.Value = "resumed"
		}
	}
	for _, cert := range state.PeerCertificates {
		result.PeerCertificates = append(result.PeerCertificates, certificateInfo(cert))
	}
	for _, chain := range state.VerifiedChains {
		verified := make([]CertificateInfo, 0, len(chain))
		for _, cert := range chain {
			verified = append(verified, certificateInfo(cert))
		}
		result.VerifiedChains = append(result.VerifiedChains, verified)
	}
}

func initialTLSResult(backend Backend) TLSResult {
	result := TLSResult{
		Status:                      StatusNotAttempted,
		VersionObservation:          unobservedValue("TLS handshake has not been observed"),
		CipherSuiteObservation:      unobservedValue("TLS handshake has not been observed"),
		CipherAlgorithm:             unobservedValue("cipher suite has not been observed"),
		CipherKeyLength:             unobservedValue("cipher suite has not been observed"),
		CipherMode:                  unobservedValue("cipher suite has not been observed"),
		SuiteHash:                   unobservedValue("cipher suite has not been observed"),
		NegotiatedGroup:             unobservedValue("TLS key exchange has not been observed"),
		GroupDetails:                unobservedValue("TLS key exchange has not been observed"),
		ALPNObservation:             unobservedValue("TLS handshake has not been observed"),
		Resumption:                  unobservedValue("TLS handshake has not been observed"),
		PeerCertificatesObservation: unobservedValue("peer certificates have not yet been observed"),
		VerifiedChainsObservation:   unobservedValue("certificate verification has not yet been attempted"),
	}
	result.HandshakeSignature = ObservedValue{
		State:  ObservationUnavailable,
		Reason: "Go crypto/tls does not expose the peer handshake signature scheme",
	}
	if SelectedBackend(backend) == BackendOpenSSL {
		result.HandshakeSignature = unobservedValue("peer handshake signature has not yet been observed")
	}
	return result
}

func markTLSBackendUnavailable(result *TLSResult, reason string) {
	result.VersionObservation = unavailableValue(reason)
	result.CipherSuiteObservation = unavailableValue(reason)
	result.CipherAlgorithm = unavailableValue(reason)
	result.CipherKeyLength = unavailableValue(reason)
	result.CipherMode = unavailableValue(reason)
	result.SuiteHash = unavailableValue(reason)
	result.NegotiatedGroup = unavailableValue(reason)
	result.GroupDetails = unavailableValue(reason)
	result.HandshakeSignature = unavailableValue(reason)
	result.ALPNObservation = unavailableValue(reason)
	result.Resumption = unavailableValue(reason)
	result.PeerCertificatesObservation = unavailableValue(reason)
	result.VerifiedChainsObservation = unavailableValue(reason)
}

func populateCertificateObservations(result *TLSResult, verification VerificationResult) {
	if len(result.PeerCertificates) > 0 {
		result.PeerCertificatesObservation = ObservedValue{State: ObservationPresent, Available: true}
	} else if result.Status == StatusSucceeded {
		result.PeerCertificatesObservation = unavailableValue("the completed handshake exposed no peer certificates")
	}
	switch verification.Status {
	case StatusSucceeded:
		if len(result.VerifiedChains) > 0 {
			result.VerifiedChainsObservation = ObservedValue{State: ObservationPresent, Available: true}
		} else {
			result.VerifiedChainsObservation = unavailableValue("verification exposed no chains")
		}
	case StatusFailed:
		result.VerifiedChainsObservation = ObservedValue{State: ObservationInapplicable, Reason: "certificate verification failed"}
	case StatusUnverified:
		result.VerifiedChainsObservation = ObservedValue{State: ObservationInapplicable, Reason: "certificate verification was disabled"}
	}
}

func tlsObservation(value string, complete bool) ObservedValue {
	state := ObservationObserved
	reason := "handshake did not complete; parameter is not confirmed negotiated"
	if complete {
		state = ObservationNegotiated
		reason = ""
	}
	return ObservedValue{State: state, Value: value, Available: true, Reason: reason}
}

func unobservedValue(reason string) ObservedValue {
	return ObservedValue{State: ObservationUnobserved, Reason: reason}
}

func unavailableValue(reason string) ObservedValue {
	return ObservedValue{State: ObservationUnavailable, Reason: reason}
}

func certificateInfo(cert *x509.Certificate) CertificateInfo {
	return CertificateInfo{
		Subject:   cert.Subject.String(),
		Issuer:    cert.Issuer.String(),
		DNSNames:  append([]string(nil), cert.DNSNames...),
		NotBefore: cert.NotBefore,
		NotAfter:  cert.NotAfter,
		Signature: cert.SignatureAlgorithm.String(),
		PublicKey: certificatePublicKey(cert),
	}
}

func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return ""
	}
}

func isVerificationError(err error) bool {
	var verificationError *tls.CertificateVerificationError
	if errors.As(err, &verificationError) {
		return true
	}
	var unknownAuthority x509.UnknownAuthorityError
	var hostnameError x509.HostnameError
	var invalidCertificate x509.CertificateInvalidError
	var rootsError x509.SystemRootsError
	return errors.As(err, &unknownAuthority) ||
		errors.As(err, &hostnameError) ||
		errors.As(err, &invalidCertificate) ||
		errors.As(err, &rootsError)
}

func classifyFailure(err error, handshakeObserved bool, handshakeErr error) Stage {
	if isVerificationError(err) || isVerificationError(handshakeErr) {
		return StageVerification
	}
	if handshakeObserved && handshakeErr != nil {
		return StageTLS
	}
	var operationError *net.OpError
	if errors.As(err, &operationError) {
		return StageConnection
	}
	return StageHTTP
}

func usefulError(err error) string {
	var urlError *url.Error
	if errors.As(err, &urlError) && urlError.Err != nil {
		return urlError.Err.Error()
	}
	return err.Error()
}
