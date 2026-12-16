package httpscheck

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRunGETReportsNegotiatedHTTPAndBoundsBody(t *testing.T) {
	const body = "response body larger than the requested cap"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/health" || r.URL.RawQuery != "check=1" {
			t.Errorf("request = %s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery)
		}
		w.Header().Set("X-Endpoint", "controlled")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()

	proxy := "http://127.0.0.1:1"
	t.Setenv("HTTPS_PROXY", proxy)
	t.Setenv("https_proxy", proxy)

	result := NewService().Run(context.Background(), Config{
		URL:              server.URL + "/health?check=1",
		AdditionalCAPEM:  serverCertificatePEM(t, server),
		MaxResponseBytes: 8,
	})
	if result.Failure != nil {
		t.Fatalf("unexpected failure: %+v", result.Failure)
	}
	if result.TLS.Status != StatusSucceeded || result.Verification.Status != StatusSucceeded {
		t.Fatalf("TLS and verification should succeed: TLS=%+v verification=%+v", result.TLS, result.Verification)
	}
	if result.HTTP.Status != StatusSucceeded || result.HTTP.StatusCode != http.StatusAccepted {
		t.Fatalf("HTTP result = %+v", result.HTTP)
	}
	if got := result.HTTP.Headers.Get("X-Endpoint"); got != "controlled" {
		t.Fatalf("response header = %q", got)
	}
	if string(result.HTTP.Body) != body[:8] || !result.HTTP.BodyTruncated {
		t.Fatalf("bounded body = %q, truncated = %v", result.HTTP.Body, result.HTTP.BodyTruncated)
	}
	if result.TLS.Version == "" || result.TLS.CipherSuite == "" || len(result.TLS.PeerCertificates) == 0 {
		t.Fatalf("available TLS details were not retained: %+v", result.TLS)
	}
	if len(result.TLS.VerifiedChains) == 0 {
		t.Fatalf("verified certificate chains were not retained: %+v", result.TLS)
	}
	if !result.TLS.NegotiatedGroup.Available || result.TLS.HandshakeSignature.Available || result.TLS.HandshakeSignature.Reason == "" {
		t.Fatalf("negotiated group or unavailable signature scheme: %+v", result.TLS)
	}
}

func TestRunDoesNotFollowRedirects(t *testing.T) {
	var destinationRequests atomic.Int32
	destination := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		destinationRequests.Add(1)
	}))
	defer destination.Close()
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusFound)
	}))
	defer source.Close()

	result := NewService().Run(context.Background(), Config{
		URL:             source.URL,
		AdditionalCAPEM: serverCertificatePEM(t, source),
	})
	if result.Failure != nil {
		t.Fatalf("unexpected failure: %+v", result.Failure)
	}
	if result.HTTP.Status != StatusRedirect || result.HTTP.StatusCode != http.StatusFound {
		t.Fatalf("redirect response = %+v", result.HTTP)
	}
	if got := destinationRequests.Load(); got != 0 {
		t.Fatalf("redirect destination received %d requests", got)
	}
	if got := result.HTTP.Headers.Get("Location"); got != destination.URL {
		t.Fatalf("Location = %q", got)
	}
}

func TestRunRejectsCredentialsAndReportsCertificateVerificationFailure(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("request must not reach an untrusted endpoint")
	}))
	defer server.Close()

	service := NewService()
	invalid := service.Run(context.Background(), Config{URL: "https://user:secret@example.test/"})
	if invalid.Failure == nil || invalid.Failure.Stage != StageInput {
		t.Fatalf("credential URL failure = %+v", invalid.Failure)
	}

	untrustedURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	untrustedURL.Host = strings.Replace(untrustedURL.Host, "127.0.0.1", "localhost", 1)
	untrusted := service.Run(context.Background(), Config{URL: untrustedURL.String()})
	if untrusted.Failure == nil || untrusted.Failure.Stage != StageVerification {
		t.Fatalf("verification failure = %+v", untrusted.Failure)
	}
	if untrusted.TLS.Status != StatusFailed || untrusted.Verification.Status != StatusFailed {
		t.Fatalf("failed TLS/verification outcomes were not distinguished: %+v", untrusted)
	}
	if len(untrusted.TLS.PeerCertificates) == 0 {
		t.Fatalf("peer certificate details were lost on verification failure: %+v", untrusted.TLS)
	}
	if untrusted.HTTP.Status != StatusNotAttempted {
		t.Fatalf("HTTP status = %q, want not attempted", untrusted.HTTP.Status)
	}
	if strings.Contains(untrusted.Failure.Message, "secret") {
		t.Fatalf("failure leaked URL user information: %q", untrusted.Failure.Message)
	}
}

func TestRunRejectsTrustedCertificateForWrongHostname(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("request must not reach a server with a mismatched certificate name")
	}))
	defer server.Close()

	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	target.Host = strings.Replace(target.Host, "127.0.0.1", "localhost", 1)
	result := NewService().Run(context.Background(), Config{
		URL:             target.String(),
		AdditionalCAPEM: serverCertificatePEM(t, server),
	})
	if result.Failure == nil || result.Failure.Stage != StageVerification {
		t.Fatalf("hostname verification failure = %+v", result.Failure)
	}
	if result.Verification.Status != StatusFailed || len(result.TLS.PeerCertificates) == 0 {
		t.Fatalf("hostname failure did not retain verification and peer details: %+v", result)
	}
}

func TestHTTPErrorIsNotReportedAsTLSFailure(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()

	result := NewService().Run(context.Background(), Config{
		URL:             server.URL,
		AdditionalCAPEM: serverCertificatePEM(t, server),
	})
	if result.TLS.Status != StatusSucceeded || result.Verification.Status != StatusSucceeded {
		t.Fatalf("HTTP error was confused with TLS failure: %+v", result)
	}
	if result.HTTP.Status != StatusHTTPError || result.HTTP.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("HTTP error result = %+v", result.HTTP)
	}
	if result.Failure != nil {
		t.Fatalf("HTTP status error should not be a transport failure: %+v", result.Failure)
	}
}

func TestRunRejectsInvalidURLs(t *testing.T) {
	for _, test := range []struct {
		rawURL  string
		wantErr string
	}{
		{rawURL: "http://example.test/", wantErr: "URL must be an absolute HTTPS URL with a host"},
		{rawURL: "https://", wantErr: "URL must be an absolute HTTPS URL with a host"},
		{rawURL: "https://example.test:0/", wantErr: "URL port must be between 1 and 65535"},
		{rawURL: "https://example.test:not-a-port/", wantErr: "invalid HTTPS URL"},
	} {
		t.Run(test.rawURL, func(t *testing.T) {
			result := NewService().Run(context.Background(), Config{URL: test.rawURL})
			if result.Failure == nil || result.Failure.Stage != StageInput || result.Failure.Message != test.wantErr {
				t.Fatalf("failure = %+v", result.Failure)
			}
		})
	}
}

func serverCertificatePEM(t *testing.T, server *httptest.Server) []byte {
	t.Helper()
	cert := server.Certificate()
	parsed, err := x509.ParseCertificate(cert.Raw)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: parsed.Raw})
}
