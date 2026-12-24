package report_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/operation"
	"github.com/reinaldoborges/tls-test/internal/report"
)

func TestHTTPSMasksQueriesAndHeadersInErrors(t *testing.T) {
	cfg := operation.HTTPSRequest{URL: "https://example.test/a?token=secret"}
	result := operation.HTTPSResult{
		HTTP: operation.HTTPResponse{Status: operation.StatusRedirect, Headers: http.Header{
			"Location":   {"https://other.test/?key=private"},
			"Set-Cookie": {"session=hidden"},
		}},
		Failure: &operation.Failure{Stage: operation.FailureHTTP, Message: "redirect https://other.test/?key=private session=hidden"},
	}

	output, err := report.HTTPS(cfg, result, report.Options{})
	if err != nil {
		t.Fatal(err)
	}

	for _, secret := range []string{"token=secret", "key=private", "session=hidden"} {
		if strings.Contains(output, secret) {
			t.Fatalf("report leaked %q: %s", secret, output)
		}
	}

	if !strings.Contains(output, "[query masked]") || !strings.Contains(output, "[header value masked]") || !strings.Contains(output, "redirect") {
		t.Fatalf("missing masks or outcome: %s", output)
	}
}

func TestHTTPSExportStartsWithOutcomeSummaryAndUnverifiedWarning(t *testing.T) {
	result := operation.HTTPSResult{
		CertificateVerification: operation.Verification{Status: operation.StatusUnverified},
		Failure:                 &operation.Failure{Stage: operation.FailureTLS, Message: "fixture failure"},
	}

	output, err := report.HTTPS(operation.HTTPSRequest{URL: "https://example.test", Trust: operation.TrustUnverified}, result, report.Options{})
	if err != nil {
		t.Fatal(err)
	}
	summary := strings.Index(output, "## Outcome summary")
	details := strings.Index(output, "## Outcome and observations")
	inputs := strings.Index(output, "## Inputs")
	if summary < 0 || details < summary || inputs < details {
		t.Fatalf("report must present summary, outcome details, then inputs: %s", output)
	}
	if !strings.Contains(output[:details], "WARNING: UNVERIFIED") {
		t.Fatalf("unverified result was not prominent in the summary: %s", output)
	}
}

func TestExportWarnsOtherDetailsMayBeSensitive(t *testing.T) {
	output, err := report.Discovery(operation.DiscoveryRequest{}, operation.DiscoveryResult{}, report.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output, "certificate and test details may still contain sensitive data") {
		t.Fatalf("missing sensitivity warning: %s", output)
	}
}

func TestHTTPSExportIncludesRequestedTLS13CipherSuites(t *testing.T) {
	output, err := report.HTTPS(operation.HTTPSRequest{
		URL: "https://example.test/",
		Offer: operation.Offer{TLS13CipherSuites: []operation.CipherSuite{
			"TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256",
		}},
	}, operation.HTTPSResult{}, report.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output, `"tls13_cipher_suites": [`) ||
		!strings.Contains(output, "TLS_AES_128_GCM_SHA256") ||
		!strings.Contains(output, "TLS_CHACHA20_POLY1305_SHA256") {
		t.Fatalf("report omitted the exact TLS 1.3 suite selection: %s", output)
	}
}

func TestHTTPSExportExplainsCertificateRolesAndVerification(t *testing.T) {
	result := operation.HTTPSResult{
		CertificateVerification: operation.Verification{Status: operation.StatusFailed, Reason: "unknown authority"},
		TLS: operation.TLSHandshake{
			PeerCertificates:          []operation.Certificate{{Subject: "CN=peer", PublicKey: "RSA (2048-bit modulus)", Signature: "ECDSA-SHA256"}},
			VerifiedChainsObservation: operation.ObservedValue{State: operation.ObservationInapplicable, Reason: "certificate verification failed"},
		},
	}
	output, err := report.HTTPS(operation.HTTPSRequest{URL: "https://example.test"}, result, report.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"unknown authority", "issuer signature", "handshake signature", "revocation: not checked", "RSA (2048-bit modulus)", "ECDSA-SHA256"} {
		if !strings.Contains(strings.ToLower(output), strings.ToLower(expected)) {
			t.Errorf("export omitted %q: %s", expected, output)
		}
	}
}

func TestHTTPSExportRedactsVerificationReason(t *testing.T) {
	result := operation.HTTPSResult{
		CertificateVerification: operation.Verification{Status: operation.StatusFailed, Reason: "rejected https://example.test/?token=secret and session=private"},
		HTTP:                    operation.HTTPResponse{Headers: http.Header{"Set-Cookie": {"session=private"}}},
	}
	output, err := report.HTTPS(operation.HTTPSRequest{URL: "https://example.test/?token=secret"}, result, report.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output, "token=secret") || strings.Contains(output, "session=private") {
		t.Fatalf("verification reason leaked sensitive values: %s", output)
	}
}

func TestHTTPSExportQualifiesTLSObservationsAndRetainsFailureStage(t *testing.T) {
	result := operation.HTTPSResult{
		TLS: operation.TLSHandshake{
			Status:  operation.StatusSucceeded,
			Version: "TLS 1.3", VersionObservation: operation.ObservedValue{
				State: operation.ObservationNegotiated, Value: "TLS 1.3", Available: true,
			},
			CipherSuite: "TLS_AES_128_GCM_SHA256", CipherSuiteObservation: operation.ObservedValue{
				State: operation.ObservationNegotiated, Value: "TLS_AES_128_GCM_SHA256", Available: true,
			},
			CipherAlgorithm: operation.ObservedValue{State: operation.ObservationNegotiated, Value: "AES", Available: true},
			CipherKeyLength: operation.ObservedValue{State: operation.ObservationNegotiated, Value: "128 bits", Available: true},
			CipherMode:      operation.ObservedValue{State: operation.ObservationNegotiated, Value: "GCM (AEAD)", Available: true},
			SuiteHash:       operation.ObservedValue{State: operation.ObservationNegotiated, Value: "SHA-256 (TLS 1.3 HKDF and transcript)", Available: true},
			GroupDetails:    operation.ObservedValue{State: operation.ObservationObserved, Value: "X25519 (255-bit field); ML-KEM-768 (parameter set)", Available: true},
			NegotiatedGroup: operation.ObservedValue{
				State: operation.ObservationNegotiated, Value: "X25519", Available: true,
			},
			HandshakeSignature: operation.ObservedValue{
				State: operation.ObservationUnavailable, Reason: "operation did not expose the peer handshake signature scheme",
			},
			ALPNObservation: operation.ObservedValue{
				State: operation.ObservationNegotiated, Value: "h2", Available: true,
			},
			Resumption: operation.ObservedValue{
				State: operation.ObservationNegotiated, Value: "not resumed", Available: true,
			},
		},
		Failure: &operation.Failure{Stage: operation.FailureResponse, Message: "malformed response"},
	}
	output, err := report.HTTPS(operation.HTTPSRequest{URL: "https://example.test/"}, result, report.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"TLS version: TLS 1.3", "Cipher suite: TLS_AES_128_GCM_SHA256",
		"Key exchange group: X25519", "Handshake signature: unavailable",
		"ALPN: h2", "Session resumption: not resumed", "response stage",
		`"State": "negotiated"`,
		"Cipher algorithm: AES", "Cipher key length: 128 bits", "Cipher mode: GCM (AEAD)",
		"Suite hash: SHA-256 (TLS 1.3 HKDF and transcript)",
		"Group details: observed, not confirmed negotiated: X25519 (255-bit field); ML-KEM-768 (parameter set)",
	} {
		if !strings.Contains(output, expected) {
			t.Errorf("HTTPS export omitted %q: %s", expected, output)
		}
	}
}
