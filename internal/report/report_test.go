package report_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/report"
)

func TestHTTPSMasksQueriesAndHeadersInErrors(t *testing.T) {
	cfg := httpscheck.Config{URL: "https://example.test/a?token=secret"}
	result := httpscheck.Result{
		HTTP: httpscheck.HTTPResult{Status: httpscheck.StatusRedirect, Headers: http.Header{
			"Location":   {"https://other.test/?key=private"},
			"Set-Cookie": {"session=hidden"},
		}},
		Failure: &httpscheck.Failure{Stage: httpscheck.StageHTTP, Message: "redirect https://other.test/?key=private session=hidden"},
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
	result := httpscheck.Result{
		Verification: httpscheck.VerificationResult{Status: httpscheck.StatusUnverified},
		Failure:      &httpscheck.Failure{Stage: httpscheck.StageTLS, Message: "fixture failure"},
	}

	output, err := report.HTTPS(httpscheck.Config{URL: "https://example.test", SkipVerification: true}, result, report.Options{})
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
	output, err := report.Discovery(httpscheck.DiscoveryConfig{}, httpscheck.DiscoveryResult{}, report.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output, "certificate and test details may still contain sensitive data") {
		t.Fatalf("missing sensitivity warning: %s", output)
	}
}

func TestHTTPSExportIncludesRequestedTLS13CipherSuites(t *testing.T) {
	output, err := report.HTTPS(httpscheck.Config{
		URL: "https://example.test/",
		TLS: httpscheck.TLSOptions{TLS13CipherSuites: []uint16{0x1301, 0x1303}},
	}, httpscheck.Result{}, report.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output, `"TLS13CipherSuites": [`) ||
		!strings.Contains(output, "4865") || !strings.Contains(output, "4867") {
		t.Fatalf("report omitted the exact TLS 1.3 suite selection: %s", output)
	}
}

func TestHTTPSExportExplainsCertificateRolesAndVerification(t *testing.T) {
	result := httpscheck.Result{
		Verification: httpscheck.VerificationResult{Status: httpscheck.StatusFailed, Reason: "unknown authority"},
		TLS: httpscheck.TLSResult{
			PeerCertificates:          []httpscheck.CertificateInfo{{Subject: "CN=peer", PublicKey: "RSA (2048-bit modulus)", Signature: "ECDSA-SHA256"}},
			VerifiedChainsObservation: httpscheck.ObservedValue{State: httpscheck.ObservationInapplicable, Reason: "certificate verification failed"},
		},
	}
	output, err := report.HTTPS(httpscheck.Config{URL: "https://example.test"}, result, report.Options{})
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
	result := httpscheck.Result{
		Verification: httpscheck.VerificationResult{Status: httpscheck.StatusFailed, Reason: "rejected https://example.test/?token=secret and session=private"},
		HTTP:         httpscheck.HTTPResult{Headers: http.Header{"Set-Cookie": {"session=private"}}},
	}
	output, err := report.HTTPS(httpscheck.Config{URL: "https://example.test/?token=secret"}, result, report.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output, "token=secret") || strings.Contains(output, "session=private") {
		t.Fatalf("verification reason leaked sensitive values: %s", output)
	}
}

func TestHTTPSExportQualifiesTLSObservationsAndRetainsFailureStage(t *testing.T) {
	result := httpscheck.Result{
		Backend: httpscheck.BackendGo,
		TLS: httpscheck.TLSResult{
			Status:  httpscheck.StatusSucceeded,
			Version: "TLS 1.3", VersionObservation: httpscheck.ObservedValue{
				State: httpscheck.ObservationNegotiated, Value: "TLS 1.3", Available: true,
			},
			CipherSuite: "TLS_AES_128_GCM_SHA256", CipherSuiteObservation: httpscheck.ObservedValue{
				State: httpscheck.ObservationNegotiated, Value: "TLS_AES_128_GCM_SHA256", Available: true,
			},
			CipherAlgorithm: httpscheck.ObservedValue{State: httpscheck.ObservationNegotiated, Value: "AES", Available: true},
			CipherKeyLength: httpscheck.ObservedValue{State: httpscheck.ObservationNegotiated, Value: "128 bits", Available: true},
			CipherMode:      httpscheck.ObservedValue{State: httpscheck.ObservationNegotiated, Value: "GCM (AEAD)", Available: true},
			SuiteHash:       httpscheck.ObservedValue{State: httpscheck.ObservationNegotiated, Value: "SHA-256 (TLS 1.3 HKDF and transcript)", Available: true},
			GroupDetails:    httpscheck.ObservedValue{State: httpscheck.ObservationObserved, Value: "X25519 (255-bit field); ML-KEM-768 (parameter set)", Available: true},
			NegotiatedGroup: httpscheck.ObservedValue{
				State: httpscheck.ObservationNegotiated, Value: "X25519", Available: true,
			},
			HandshakeSignature: httpscheck.ObservedValue{
				State: httpscheck.ObservationUnavailable, Reason: "Go crypto/tls does not expose the peer handshake signature scheme",
			},
			ALPNObservation: httpscheck.ObservedValue{
				State: httpscheck.ObservationNegotiated, Value: "h2", Available: true,
			},
			Resumption: httpscheck.ObservedValue{
				State: httpscheck.ObservationNegotiated, Value: "not resumed", Available: true,
			},
		},
		Failure: &httpscheck.Failure{Stage: httpscheck.StageResponse, Message: "malformed response"},
	}
	output, err := report.HTTPS(httpscheck.Config{URL: "https://example.test/"}, result, report.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"Backend: go", "TLS version: TLS 1.3", "Cipher suite: TLS_AES_128_GCM_SHA256",
		"Key exchange group: X25519", "Handshake signature: unavailable (Go crypto/tls",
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
