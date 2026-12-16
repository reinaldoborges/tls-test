package httpscheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultMaxResponseBytes int64 = 64 * 1024
	MaxAllowedResponseBytes int64 = 1024 * 1024
	DefaultRequestTimeout         = 15 * time.Second
)

type Status string

const (
	StatusNotAttempted Status = "not attempted"
	StatusSucceeded    Status = "succeeded"
	StatusFailed       Status = "failed"
	StatusRedirect     Status = "redirect"
	StatusHTTPError    Status = "HTTP error"
)

type Stage string

const (
	StageInput        Stage = "input"
	StageConnection   Stage = "connection"
	StageTLS          Stage = "TLS"
	StageVerification Stage = "verification"
	StageHTTP         Stage = "HTTP"
	StageResponse     Stage = "response"
)

type Config struct {
	URL                  string
	AdditionalCAPEM      []byte
	TrustOnlyCustomRoots bool
	MaxResponseBytes     int64
	TLS                  TLSOptions
}

type Service struct {
	timeout time.Duration
}

type Result struct {
	TLS          TLSResult
	Verification VerificationResult
	HTTP         HTTPResult
	Failure      *Failure
	Warnings     []string
}

type TLSResult struct {
	Status             Status
	Version            string
	CipherSuite        string
	NegotiatedGroup    ObservedValue
	ExchangeClass      string
	ExchangeComponents []string
	HandshakeSignature ObservedValue
	ALPN               string
	PeerCertificates   []CertificateInfo
	VerifiedChains     [][]CertificateInfo
	RevocationChecked  bool
}

type VerificationResult struct {
	Status Status
}

type HTTPResult struct {
	Status        Status
	StatusCode    int
	Headers       http.Header
	Body          []byte
	BodyTruncated bool
}

type Failure struct {
	Stage   Stage
	Message string
}

type ObservedValue struct {
	Value     string
	Available bool
	Reason    string
}

type CertificateInfo struct {
	Subject   string
	Issuer    string
	DNSNames  []string
	NotBefore time.Time
	NotAfter  time.Time
	Signature string
	PublicKey string
}

func NewService() *Service {
	return &Service{timeout: DefaultRequestTimeout}
}

func (s *Service) Run(ctx context.Context, config Config) Result {
	result := Result{
		TLS: TLSResult{
			Status: StatusNotAttempted,
			NegotiatedGroup: ObservedValue{
				Available: false,
				Reason:    "no exchange observed",
			},
			HandshakeSignature: ObservedValue{Reason: "Go crypto/tls does not expose the handshake signature scheme"},
		},
		Verification: VerificationResult{Status: StatusNotAttempted},
		HTTP:         HTTPResult{Status: StatusNotAttempted},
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
	result.Warnings = warnings
	groups, suites, err := config.TLS.keyExchangeSettings(maxVersion)
	if err != nil {
		result.Failure = &Failure{Stage: StageInput, Message: err.Error()}
		return result
	}
	cipherWarnings, err := config.TLS.validateCiphers(minVersion, maxVersion)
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
		return result
	}

	var handshakeState tls.ConnectionState
	var handshakeErr error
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
		if len(state.PeerCertificates) == 0 {
			return fmt.Errorf("server did not present a certificate")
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
			return err
		}
		handshakeState.VerifiedChains = chains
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
		if handshakeErr == nil && handshakeState.HandshakeComplete {
			result.TLS.Status = StatusSucceeded
			result.Verification.Status = StatusSucceeded
		} else if handshakeErr != nil {
			result.TLS.Status = StatusFailed
			if isVerificationError(handshakeErr) {
				result.Verification.Status = StatusFailed
			}
		}
	}
	if err != nil {
		stage := classifyFailure(err, handshakeObserved, handshakeErr)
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
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid HTTPS URL")
	}
	if parsed.Scheme != "https" || parsed.Opaque != "" || parsed.Hostname() == "" {
		return nil, fmt.Errorf("URL must be an absolute HTTPS URL with a host")
	}
	if parsed.User != nil {
		return nil, fmt.Errorf("URL user information is not allowed")
	}
	if port := parsed.Port(); port != "" {
		value, err := strconv.ParseUint(port, 10, 16)
		if err != nil || value == 0 {
			return nil, fmt.Errorf("URL port must be between 1 and 65535")
		}
	}
	return parsed, nil
}

func serverName(address string) string {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return ""
	}
	return strings.Trim(host, "[]")
}

func makeRootPool(config Config) (*x509.CertPool, error) {
	if len(config.AdditionalCAPEM) == 0 && !config.TrustOnlyCustomRoots {
		return nil, nil
	}

	var roots *x509.CertPool
	if config.TrustOnlyCustomRoots {
		roots = x509.NewCertPool()
	} else {
		var err error
		roots, err = x509.SystemCertPool()
		if err != nil || roots == nil {
			return nil, fmt.Errorf("could not load system trust roots")
		}
	}
	if len(config.AdditionalCAPEM) == 0 {
		return roots, nil
	}
	remaining := config.AdditionalCAPEM
	added := 0
	for len(remaining) > 0 {
		block, rest := pem.Decode(remaining)
		if block == nil {
			break
		}
		remaining = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid CA certificate: %w", err)
		}
		roots.AddCert(cert)
		added++
	}
	if added == 0 || len(strings.TrimSpace(string(remaining))) > 0 {
		return nil, fmt.Errorf("CA input must contain at least one valid PEM certificate")
	}
	return roots, nil
}

func populateTLSResult(result *TLSResult, state tls.ConnectionState) {
	result.Version = tlsVersionName(state.Version)
	result.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	if state.CurveID != 0 {
		result.NegotiatedGroup = ObservedValue{Value: state.CurveID.String(), Available: true}
		if group, ok := groupInfo(state.CurveID); ok {
			result.ExchangeClass = group.class
			result.ExchangeComponents = append([]string(nil), group.components...)
		}
	} else if state.HandshakeComplete && isRSASuite(state.CipherSuite) {
		result.NegotiatedGroup = ObservedValue{Reason: "RSA key exchange has no negotiated group"}
		result.ExchangeClass = "RSA key exchange"
	}
	result.ALPN = state.NegotiatedProtocol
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

func certificateInfo(cert *x509.Certificate) CertificateInfo {
	return CertificateInfo{
		Subject:   cert.Subject.String(),
		Issuer:    cert.Issuer.String(),
		DNSNames:  append([]string(nil), cert.DNSNames...),
		NotBefore: cert.NotBefore,
		NotAfter:  cert.NotAfter,
		Signature: cert.SignatureAlgorithm.String(),
		PublicKey: cert.PublicKeyAlgorithm.String(),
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
