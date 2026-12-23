package httpscheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOpenSSLHTTPSServiceTimeout(t *testing.T) {
	if err := ValidateBackend(BackendOpenSSL); err != nil {
		t.Skipf("OpenSSL backend unavailable: %v", err)
	}
	for _, protocol := range []string{"http/1.1", "h2"} {
		t.Run(protocol, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS.NegotiatedProtocol != protocol {
					t.Errorf("server ALPN = %q", r.TLS.NegotiatedProtocol)
				}
				<-r.Context().Done()
			}))
			server.EnableHTTP2 = protocol == "h2"
			server.TLS = &tls.Config{NextProtos: []string{protocol}}
			server.StartTLS()
			defer server.Close()
			dir := t.TempDir()
			path := filepath.Join(dir, "root.pem")
			if err := os.WriteFile(path, serverCertificatePEM(t, server), 0600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestOpenSSLHTTPSServiceTimeoutChild$")
			cmd.Env = append(os.Environ(), "TLS_TEST_TIMEOUT_URL="+server.URL,
				"TLS_TEST_TIMEOUT_PROTOCOL="+protocol, "SSL_CERT_FILE="+path, "SSL_CERT_DIR="+dir)
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("child: %v\n%s", err, output)
			}
		})
	}
}

func TestOpenSSLHTTPSServiceTimeoutChild(t *testing.T) {
	target := os.Getenv("TLS_TEST_TIMEOUT_URL")
	if target == "" {
		t.Skip("controlled peer is provided by parent")
	}
	service := NewService()
	service.timeout = 200 * time.Millisecond
	result := service.Run(context.Background(), Config{Backend: BackendOpenSSL, URL: target})
	if result.Backend != BackendOpenSSL || result.TLS.Status != StatusSucceeded ||
		result.Verification.Status != StatusSucceeded || result.TLS.ALPN != os.Getenv("TLS_TEST_TIMEOUT_PROTOCOL") ||
		result.Failure == nil || result.Failure.Stage != StageHTTP || !strings.Contains(result.Failure.Message, "deadline") {
		t.Fatalf("service timeout: %+v failure=%+v", result, result.Failure)
	}
}

func TestGoHTTPSProtocolOutcomes(t *testing.T) {
	for _, protocol := range []string{"http/1.1", "h2"} {
		t.Run(protocol, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.TLS.NegotiatedProtocol != protocol || (protocol == "h2") != (r.ProtoMajor == 2) {
					t.Errorf("unexpected request protocol: %s ALPN=%q", r.Proto, r.TLS.NegotiatedProtocol)
				}
				switch r.URL.Path {
				case "/redirect":
					http.Redirect(w, r, "/unexpected", http.StatusFound)
				case "/truncated":
					w.Header().Set("Content-Length", "20")
					_, _ = w.Write([]byte("short"))
				case "/delay", "/cancel":
					<-r.Context().Done()
				default:
					_, _ = w.Write([]byte("123456789"))
				}
			}))
			server.EnableHTTP2 = protocol == "h2"
			server.TLS = &tls.Config{NextProtos: []string{protocol}}
			server.StartTLS()
			defer server.Close()
			for _, scenario := range []string{"limit", "redirect", "truncated", "delay", "cancel", "service-timeout"} {
				t.Run(scenario, func(t *testing.T) {
					ctx := context.Background()
					if scenario == "delay" {
						var cancel context.CancelFunc
						ctx, cancel = context.WithTimeout(ctx, 200*time.Millisecond)
						defer cancel()
					}
					if scenario == "cancel" {
						var cancel context.CancelFunc
						ctx, cancel = context.WithCancel(ctx)
						timer := time.AfterFunc(200*time.Millisecond, cancel)
						defer timer.Stop()
						defer cancel()
					}
					config := Config{URL: server.URL + "/" + scenario, AdditionalCAPEM: serverCertificatePEM(t, server)}
					if scenario == "limit" {
						config.MaxResponseBytes = 4
					}
					service := NewService()
					if scenario == "service-timeout" {
						service.timeout = 200 * time.Millisecond
						config.URL = server.URL + "/delay"
					}
					result := service.Run(ctx, config)
					if result.Backend != BackendGo || result.TLS.Status != StatusSucceeded ||
						result.Verification.Status != StatusSucceeded || result.TLS.ALPN != protocol {
						t.Fatalf("TLS observations: %+v", result)
					}
					switch scenario {
					case "limit":
						if result.Failure != nil || !result.HTTP.BodyTruncated || string(result.HTTP.Body) != "1234" {
							t.Fatalf("limit: %+v", result)
						}
					case "redirect":
						if result.Failure != nil || result.HTTP.Status != StatusRedirect || result.HTTP.StatusCode != 302 {
							t.Fatalf("redirect: %+v", result)
						}
					case "truncated":
						if result.Failure == nil || result.Failure.Stage != StageResponse {
							t.Fatalf("truncated: %+v", result)
						}
					case "delay", "cancel", "service-timeout":
						if result.Failure == nil || result.Failure.Stage != StageHTTP {
							t.Fatalf("deadline: %+v", result)
						}
					}
				})
			}
			if requests.Load() != 6 {
				t.Fatalf("requests = %d, want six without following redirect", requests.Load())
			}
		})
	}
}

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

func TestRunReportsVerificationReasonAndRetainsRejectedPeer(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()

	result := NewService().Run(context.Background(), Config{URL: server.URL})
	if result.Failure == nil || result.Failure.Stage != StageVerification ||
		result.Verification.Status != StatusFailed || result.Verification.Reason == "" {
		t.Fatalf("verification failure and reason = %+v, %+v", result.Failure, result.Verification)
	}
	if len(result.TLS.PeerCertificates) == 0 || len(result.TLS.VerifiedChains) != 0 {
		t.Fatalf("rejected peer and verified chains = %+v", result.TLS)
	}
}

func TestRunRetainsObservedTLSParametersWhenHTTPResponseReadFails(t *testing.T) {
	serverState := make(chan *tls.ConnectionState, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state := *r.TLS
		serverState <- &state
		conn, buffered, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("hijack HTTP connection: %v", err)
			return
		}
		defer conn.Close()
		_, _ = fmt.Fprint(buffered, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nZ\r\n")
		_ = buffered.Flush()
	}))
	server.EnableHTTP2 = false
	server.StartTLS()
	defer server.Close()

	result := NewService().Run(context.Background(), Config{
		URL:             server.URL,
		AdditionalCAPEM: serverCertificatePEM(t, server),
	})
	if result.Failure == nil || result.Failure.Stage != StageResponse {
		t.Fatalf("malformed HTTP response failure = %+v", result.Failure)
	}
	peer := <-serverState
	if result.TLS.Status != StatusSucceeded {
		t.Fatalf("TLS handshake was lost after HTTP response failure: %+v", result.TLS)
	}
	if result.TLS.Version != tlsVersionName(peer.Version) ||
		result.TLS.CipherSuite != tls.CipherSuiteName(peer.CipherSuite) {
		t.Fatalf("reported TLS version/suite = %q/%q; peer observed %q/%q",
			result.TLS.Version, result.TLS.CipherSuite,
			tlsVersionName(peer.Version), tls.CipherSuiteName(peer.CipherSuite))
	}
	for name, observation := range map[string]ObservedValue{
		"version":    result.TLS.VersionObservation,
		"suite":      result.TLS.CipherSuiteObservation,
		"group":      result.TLS.NegotiatedGroup,
		"ALPN":       result.TLS.ALPNObservation,
		"resumption": result.TLS.Resumption,
	} {
		if observation.State != ObservationNegotiated {
			t.Errorf("%s observation state = %q, want negotiated: %+v", name, observation.State, observation)
		}
	}
	if result.TLS.NegotiatedGroup.Value != peer.CurveID.String() {
		t.Errorf("reported group = %q; peer observed %q", result.TLS.NegotiatedGroup.Value, peer.CurveID)
	}
	if result.TLS.CipherAlgorithm.State != ObservationNegotiated || result.TLS.SuiteHash.State != ObservationNegotiated ||
		result.TLS.GroupDetails.State != ObservationNegotiated {
		t.Errorf("HTTP failure lost negotiated cipher or group details: %+v", result.TLS)
	}
	if result.TLS.ALPNObservation.Value != peer.NegotiatedProtocol {
		t.Errorf("reported ALPN = %q; peer observed %q", result.TLS.ALPNObservation.Value, peer.NegotiatedProtocol)
	}
	if result.TLS.Resumption.Value != "not resumed" || peer.DidResume {
		t.Errorf("resumption report = %+v; peer resumed = %t", result.TLS.Resumption, peer.DidResume)
	}
	if result.TLS.HandshakeSignature.State != ObservationUnavailable ||
		!strings.Contains(result.TLS.HandshakeSignature.Reason, "Go") {
		t.Errorf("Go handshake-signature limitation not explicit: %+v", result.TLS.HandshakeSignature)
	}
}

func TestRunReportsCipherAndGroupDetailsFromPeerSelection(t *testing.T) {
	peer := make(chan tls.ConnectionState, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer <- *r.TLS
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		CipherSuites:     []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	}
	server.StartTLS()
	defer server.Close()
	result := NewService().Run(context.Background(), Config{
		URL: server.URL, AdditionalCAPEM: serverCertificatePEM(t, server),
	})
	if result.Failure != nil {
		t.Fatal(result.Failure)
	}
	state := <-peer
	if state.CipherSuite != tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 || state.CurveID != tls.CurveP256 {
		t.Fatalf("unexpected peer selection: %+v", state)
	}
	for label, tc := range map[string]struct {
		got  ObservedValue
		want string
	}{
		"algorithm":     {result.TLS.CipherAlgorithm, "AES"},
		"key length":    {result.TLS.CipherKeyLength, "128 bits"},
		"mode":          {result.TLS.CipherMode, "GCM (AEAD)"},
		"suite hash":    {result.TLS.SuiteHash, "SHA-256 (TLS 1.2 PRF)"},
		"group details": {result.TLS.GroupDetails, "P-256 (256-bit curve)"},
	} {
		if tc.got.State != ObservationNegotiated || tc.got.Value != tc.want {
			t.Errorf("%s = %+v, want negotiated %q", label, tc.got, tc.want)
		}
	}
}

func TestRunReportsSuiteHashRolesAcrossProtocols(t *testing.T) {
	for _, tt := range []struct {
		name     string
		version  uint16
		suite    uint16
		legacy   bool
		wantHash string
	}{
		{"TLS12 CBC", tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, false, "SHA-1 (record MAC); SHA-256 (TLS 1.2 PRF)"},
		{"TLS10 CBC", tls.VersionTLS10, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, true, "SHA-1 (record MAC); MD5/SHA-1 (TLS 1.0/1.1 PRF)"},
		{"TLS13", tls.VersionTLS13, 0, false, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			peer := make(chan tls.ConnectionState, 1)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				peer <- *r.TLS
			}))
			server.TLS = &tls.Config{MinVersion: tt.version, MaxVersion: tt.version}
			options := TLSOptions{MinVersion: tt.version, MaxVersion: tt.version, AllowLegacy: tt.legacy}
			if tt.suite != 0 {
				server.TLS.CipherSuites = []uint16{tt.suite}
				options.CipherSuites = []uint16{tt.suite}
			}
			server.StartTLS()
			defer server.Close()
			result := NewService().Run(context.Background(), Config{
				URL: server.URL, AdditionalCAPEM: serverCertificatePEM(t, server), TLS: options,
			})
			if result.Failure != nil {
				t.Fatal(result.Failure)
			}
			state := <-peer
			want := tt.wantHash
			if tt.version == tls.VersionTLS13 {
				var algorithm, keyLength, mode string
				switch state.CipherSuite {
				case tls.TLS_AES_128_GCM_SHA256:
					want = "SHA-256 (TLS 1.3 HKDF and transcript)"
					algorithm, keyLength, mode = "AES", "128 bits", "GCM (AEAD)"
				case tls.TLS_CHACHA20_POLY1305_SHA256:
					want = "SHA-256 (TLS 1.3 HKDF and transcript)"
					algorithm, keyLength, mode = "ChaCha20", "256 bits", "Poly1305 (AEAD)"
				case tls.TLS_AES_256_GCM_SHA384:
					want = "SHA-384 (TLS 1.3 HKDF and transcript)"
					algorithm, keyLength, mode = "AES", "256 bits", "GCM (AEAD)"
				default:
					t.Fatalf("unexpected peer cipher suite %#04x", state.CipherSuite)
				}
				if result.TLS.CipherAlgorithm.Value != algorithm || result.TLS.CipherKeyLength.Value != keyLength ||
					result.TLS.CipherMode.Value != mode {
					t.Fatalf("peer suite %s; cipher details %+v", tls.CipherSuiteName(state.CipherSuite), result.TLS)
				}
			} else if state.CipherSuite != tt.suite {
				t.Fatalf("peer cipher suite = %#04x", state.CipherSuite)
			}
			if result.TLS.SuiteHash.State != ObservationNegotiated || result.TLS.SuiteHash.Value != want {
				t.Fatalf("peer suite %s; suite hash %+v, want %q", tls.CipherSuiteName(state.CipherSuite), result.TLS.SuiteHash, want)
			}
		})
	}
}

func TestTLSObservationsDistinguishPartialAndUnobservedParameters(t *testing.T) {
	unobserved := NewService().Run(context.Background(), Config{URL: "not-an-https-url"})
	if unobserved.TLS.VersionObservation.State != ObservationUnobserved ||
		unobserved.TLS.CipherSuiteObservation.State != ObservationUnobserved ||
		unobserved.TLS.CipherAlgorithm.State != ObservationUnobserved ||
		unobserved.TLS.GroupDetails.State != ObservationUnobserved ||
		unobserved.TLS.ALPNObservation.State != ObservationUnobserved ||
		unobserved.TLS.Resumption.State != ObservationUnobserved {
		t.Fatalf("pre-handshake values should remain unobserved: %+v", unobserved.TLS)
	}

	partial := initialTLSResult(BackendGo)
	populateTLSResult(&partial, tls.ConnectionState{
		Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256,
		CurveID: tls.X25519, NegotiatedProtocol: "h2",
	})
	for name, observation := range map[string]ObservedValue{
		"version": partial.VersionObservation, "suite": partial.CipherSuiteObservation,
		"group": partial.NegotiatedGroup, "ALPN": partial.ALPNObservation,
	} {
		if observation.State != ObservationObserved || observation.Reason == "" {
			t.Errorf("partial %s was claimed as negotiated: %+v", name, observation)
		}
	}
	if partial.ALPNObservation.Value != "h2" || partial.Resumption.State != ObservationUnobserved {
		t.Errorf("partial ALPN should be retained, but resumption must remain unobserved: %+v", partial)
	}
	for name, detail := range map[string]ObservedValue{
		"cipher algorithm": partial.CipherAlgorithm, "key length": partial.CipherKeyLength,
		"mode": partial.CipherMode, "suite hash": partial.SuiteHash, "group details": partial.GroupDetails,
	} {
		if detail.State != ObservationObserved || detail.Reason == "" {
			t.Errorf("partial %s = %+v, want observed but unconfirmed", name, detail)
		}
	}

	completed := initialTLSResult(BackendGo)
	populateTLSResult(&completed, tls.ConnectionState{HandshakeComplete: true})
	if completed.ALPNObservation.State != ObservationNotNegotiated ||
		completed.ALPNObservation.Value != "not negotiated" {
		t.Errorf("completed handshake without ALPN should report the observed absence: %+v", completed.ALPNObservation)
	}
	if completed.CipherAlgorithm.State != ObservationUnavailable || completed.GroupDetails.State != ObservationUnavailable {
		t.Errorf("completed handshake missing details: %+v", completed)
	}
	unknown := initialTLSResult(BackendGo)
	populateTLSResult(&unknown, tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, CipherSuite: 0xffff, CurveID: 0xfffe})
	if unknown.CipherAlgorithm.State != ObservationUnavailable || unknown.SuiteHash.State != ObservationUnavailable ||
		unknown.GroupDetails.State != ObservationUnavailable {
		t.Errorf("unknown identifiers must not be interpreted: %+v", unknown)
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
	if untrusted.TLS.CipherAlgorithm.State != ObservationObserved || untrusted.TLS.SuiteHash.State != ObservationObserved {
		t.Fatalf("verification failure must preserve unconfirmed cipher details: %+v", untrusted.TLS)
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
	if result.TLS.VersionObservation.State != ObservationObserved ||
		result.TLS.CipherSuiteObservation.State != ObservationObserved {
		t.Fatalf("failed verification must retain server-selected values without claiming completed negotiation: %+v", result.TLS)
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
