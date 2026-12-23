//go:build linux && cgo && openssl

package httpscheck_test

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/report"
)

func TestOpenSSLHTTPSRejectsUntrustedPeer(t *testing.T) {
	for _, protocol := range []string{"http/1.1", "h2"} {
		t.Run(protocol, func(t *testing.T) { testOpenSSLHTTPSRejectsUntrustedPeer(t, protocol) })
	}
}

func testOpenSSLHTTPSRejectsUntrustedPeer(t *testing.T, protocol string) {
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
	}))
	server.EnableHTTP2 = protocol == "h2"
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{protocol}}
	server.StartTLS()
	defer server.Close()
	result := httpscheck.NewService().Run(context.Background(), httpscheck.Config{
		Backend: httpscheck.BackendOpenSSL, URL: server.URL,
	})
	if result.Backend != httpscheck.BackendOpenSSL || result.Failure == nil ||
		result.Failure.Stage != httpscheck.StageVerification || result.Verification.Status != httpscheck.StatusFailed ||
		len(result.TLS.PeerCertificates) == 0 || result.TLS.VersionObservation.State != httpscheck.ObservationObserved ||
		requests.Load() != 0 {
		t.Fatalf("untrusted peer result: %+v, requests=%d", result, requests.Load())
	}
}

func TestOpenSSLHTTPSGet(t *testing.T) {
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(tls.VersionName(version), func(t *testing.T) { testOpenSSLHTTPSGet(t, version) })
	}
}

func testOpenSSLHTTPSGet(t *testing.T, version uint16) {
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet || r.URL.RequestURI() != "/test?q=1" || r.ProtoMajor != 2 || r.TLS.NegotiatedProtocol != "h2" {
			t.Errorf("unexpected request: %s %s %s", r.Method, r.URL, r.Proto)
		}
		w.Header().Set("X-Test", "present")
		_, _ = w.Write([]byte("hello"))
	}))
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{MinVersion: version, MaxVersion: version, NextProtos: []string{"h2", "http/1.1"}}
	server.StartTLS()
	defer server.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "root.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestOpenSSLHTTPSGetChild$")
	cmd.Env = append(os.Environ(), "TLS_TEST_HTTPS_URL="+server.URL+"/test?q=1", "SSL_CERT_FILE="+path, "SSL_CERT_DIR="+dir)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("trusted child: %v\n%s", err, output)
	}
	if requests.Load() != 1 {
		t.Fatalf("requests=%d", requests.Load())
	}
}

func TestOpenSSLHTTPSGetChild(t *testing.T) {
	url := os.Getenv("TLS_TEST_HTTPS_URL")
	if url == "" {
		t.Skip("controlled peer is provided by parent")
	}
	config := httpscheck.Config{Backend: httpscheck.BackendOpenSSL, URL: url}
	result := httpscheck.NewService().Run(context.Background(), config)
	if result.Failure != nil || result.Backend != httpscheck.BackendOpenSSL ||
		result.TLS.Status != httpscheck.StatusSucceeded || result.Verification.Status != httpscheck.StatusSucceeded ||
		result.TLS.ALPN != "h2" || len(result.TLS.VerifiedChains) == 0 ||
		result.HTTP.Status != httpscheck.StatusSucceeded || result.HTTP.StatusCode != 200 ||
		string(result.HTTP.Body) != "hello" || result.HTTP.Headers.Get("X-Test") != "present" {
		t.Fatalf("OpenSSL HTTPS result: %+v", result)
	}
	text, err := report.HTTPS(config, result, report.Options{})
	if err != nil || !strings.Contains(text, "Backend: openssl") ||
		!strings.Contains(text, "TLS: succeeded; verification: succeeded") ||
		!strings.Contains(text, "ALPN: h2") || !strings.Contains(text, "200") {
		t.Fatalf("export did not retain actual outcomes: %v\n%s", err, text)
	}
}

func TestOpenSSLHTTPSRejectsUnsupportedHTTP2Cipher(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
	}))
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA}, NextProtos: []string{"h2"},
	}
	server.StartTLS()
	defer server.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "root.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestOpenSSLHTTPSRejectsUnsupportedHTTP2CipherChild$")
	cmd.Env = append(os.Environ(), "TLS_TEST_HTTPS_URL="+server.URL, "SSL_CERT_FILE="+path, "SSL_CERT_DIR="+dir)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child: %v\n%s", err, output)
	}
	if requests.Load() != 0 {
		t.Fatalf("unsupported HTTP/2 cipher sent %d requests", requests.Load())
	}
}

func TestOpenSSLHTTPSRejectsUnsupportedHTTP2CipherChild(t *testing.T) {
	target := os.Getenv("TLS_TEST_HTTPS_URL")
	if target == "" {
		t.Skip("controlled peer is provided by parent")
	}
	result := httpscheck.NewService().Run(context.Background(), httpscheck.Config{Backend: httpscheck.BackendOpenSSL, URL: target})
	if result.TLS.Status != httpscheck.StatusSucceeded || result.TLS.ALPN != "h2" ||
		result.Failure == nil || result.Failure.Stage != httpscheck.StageHTTP ||
		!strings.Contains(result.Failure.Message, "unsupported") || !strings.Contains(result.Failure.Message, "no fallback") {
		t.Fatalf("unsupported HTTP/2 cipher: %+v", result)
	}
}

func TestOpenSSLHTTPSHTTPOutcomes(t *testing.T) {
	for _, test := range []struct{ name, protocol string }{
		{"http1", "http/1.1"}, {"http2", "h2"}, {"no-alpn", ""},
	} {
		t.Run(test.name, func(t *testing.T) { testOpenSSLHTTPSHTTPOutcomes(t, test.protocol) })
	}
}

func testOpenSSLHTTPSHTTPOutcomes(t *testing.T, protocol string) {
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.TLS.NegotiatedProtocol != protocol || (protocol == "h2") != (r.ProtoMajor == 2) {
			t.Errorf("unexpected protocol: %s ALPN=%q", r.Proto, r.TLS.NegotiatedProtocol)
		}
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/unexpected", http.StatusFound)
		case "/truncated":
			w.Header().Set("Content-Length", "20")
			_, _ = w.Write([]byte("short"))
		case "/limit":
			_, _ = w.Write([]byte("123456789"))
		case "/informational":
			w.WriteHeader(http.StatusEarlyHints)
			_, _ = w.Write([]byte("final"))
		case "/stream", "/cancel-body":
			_, _ = w.Write([]byte("12345"))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case "/delay", "/cancel":
			<-r.Context().Done()
		}
	}))
	server.EnableHTTP2 = protocol == "h2"
	protocols := []string{}
	if protocol != "" {
		protocols = append(protocols, protocol)
	}
	server.TLS = &tls.Config{NextProtos: protocols}
	server.StartTLS()
	defer server.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "root.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"redirect", "truncated", "limit", "stream", "cancel-body", "informational", "delay", "cancel", "wrong-name", "explicit", "explicit-group", "explicit-signature", "custom"} {
		t.Run(scenario, func(t *testing.T) {
			url := server.URL + "/" + scenario
			if scenario == "wrong-name" {
				url = strings.Replace(url, "127.0.0.1", "localhost", 1)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestOpenSSLHTTPSHTTPOutcomesChild$")
			cmd.Env = append(os.Environ(), "TLS_TEST_HTTPS_URL="+url, "TLS_TEST_HTTPS_SCENARIO="+scenario,
				"TLS_TEST_HTTPS_PROTOCOL="+protocol, "SSL_CERT_FILE="+path, "SSL_CERT_DIR="+dir)
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("child: %v\n%s", err, output)
			}
		})
	}
	if requests.Load() != 8 {
		t.Fatalf("expected eight requests without redirects or invalid attempts, got %d", requests.Load())
	}
}

func TestOpenSSLHTTPSHTTPOutcomesChild(t *testing.T) {
	target, scenario := os.Getenv("TLS_TEST_HTTPS_URL"), os.Getenv("TLS_TEST_HTTPS_SCENARIO")
	if target == "" || scenario == "" {
		t.Skip("controlled peer is provided by parent")
	}
	config := httpscheck.Config{Backend: httpscheck.BackendOpenSSL, URL: target}
	ctx := context.Background()
	if scenario == "limit" || scenario == "stream" {
		config.MaxResponseBytes = 4
	}
	if scenario == "explicit" {
		config.TLS.Versions = []uint16{tls.VersionTLS13}
	}
	if scenario == "explicit-group" {
		config.TLS.Groups = []tls.CurveID{tls.MLKEM1024}
	}
	if scenario == "explicit-signature" {
		config.TLS.SignatureSchemes = []uint16{0x0905}
	}
	if scenario == "custom" {
		config.CustomCARequested = true
	}
	if scenario == "delay" || scenario == "cancel-body" {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Second)
		defer cancel()
	}
	if scenario == "cancel" {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		timer := time.AfterFunc(time.Second, cancel)
		defer timer.Stop()
		defer cancel()
	}
	if scenario == "stream" {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
	}
	started := time.Now()
	result := httpscheck.NewService().Run(ctx, config)
	if scenario == "wrong-name" {
		if result.Failure == nil || result.Failure.Stage != httpscheck.StageVerification || len(result.TLS.PeerCertificates) == 0 {
			t.Fatalf("wrong name: %+v", result)
		}
		return
	}
	if scenario == "custom" {
		if result.Failure == nil || result.Failure.Stage != httpscheck.StageVerification || !strings.Contains(result.Failure.Message, "custom trust") {
			t.Fatalf("missing custom trust: %+v", result)
		}
		return
	}
	if scenario == "explicit" || scenario == "explicit-group" || scenario == "explicit-signature" {
		if result.Failure == nil || result.Failure.Stage != httpscheck.StageInput ||
			!strings.Contains(result.Failure.Message, "no fallback") ||
			(scenario == "explicit-group" && !strings.Contains(result.Failure.Message, "key-exchange group")) ||
			(scenario == "explicit-signature" && !strings.Contains(result.Failure.Message, "signature-scheme")) {
			t.Fatalf("unsupported: %+v", result)
		}
		return
	}
	if result.TLS.Status != httpscheck.StatusSucceeded || result.Verification.Status != httpscheck.StatusSucceeded {
		t.Fatalf("lost TLS observations: %+v", result)
	}
	if result.TLS.ALPN != os.Getenv("TLS_TEST_HTTPS_PROTOCOL") {
		t.Fatalf("incorrect ALPN: %+v", result.TLS)
	}
	if result.TLS.ALPN == "" && result.TLS.ALPNObservation.State != httpscheck.ObservationNotNegotiated {
		t.Fatalf("missing ALPN should be reported as not negotiated: %+v", result.TLS.ALPNObservation)
	}
	if result.TLS.ALPN != "" && result.TLS.ALPNObservation.State != httpscheck.ObservationNegotiated {
		t.Fatalf("negotiated ALPN should be reported: %+v", result.TLS.ALPNObservation)
	}
	switch scenario {
	case "redirect":
		if result.Failure != nil || result.HTTP.Status != httpscheck.StatusRedirect || result.HTTP.StatusCode != 302 {
			t.Fatalf("redirect: %+v", result)
		}
	case "truncated":
		if result.Failure == nil || result.Failure.Stage != httpscheck.StageResponse || string(result.HTTP.Body) != "short" {
			t.Fatalf("truncated response: %+v", result)
		}
	case "limit":
		if result.Failure != nil || !result.HTTP.BodyTruncated || string(result.HTTP.Body) != "1234" {
			t.Fatalf("response limit: %+v", result)
		}
	case "stream":
		if result.Failure != nil || !result.HTTP.BodyTruncated || string(result.HTTP.Body) != "1234" || time.Since(started) > time.Second {
			t.Fatalf("streaming response limit did not return promptly: %+v", result)
		}
	case "cancel-body":
		if result.Failure == nil || result.Failure.Stage != httpscheck.StageResponse ||
			string(result.HTTP.Body) != "12345" || !strings.Contains(result.Failure.Message, "deadline") {
			t.Fatalf("body deadline: %+v failure=%+v", result, result.Failure)
		}
	case "informational":
		if result.Failure != nil || result.HTTP.StatusCode != 200 || string(result.HTTP.Body) != "final" {
			t.Fatalf("informational response: %+v", result)
		}
	case "delay":
		if result.Failure == nil || result.Failure.Stage != httpscheck.StageHTTP ||
			(!strings.Contains(result.Failure.Message, "deadline") && !strings.Contains(result.Failure.Message, "timeout")) {
			t.Fatalf("deadline: %+v failure=%+v", result, result.Failure)
		}
	case "cancel":
		if result.Failure == nil || result.Failure.Stage != httpscheck.StageHTTP || !strings.Contains(result.Failure.Message, "canceled") {
			t.Fatalf("cancellation: %+v failure=%+v", result, result.Failure)
		}
	}
}
