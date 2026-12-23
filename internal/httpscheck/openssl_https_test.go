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
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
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
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet || r.URL.RequestURI() != "/test?q=1" || r.ProtoMajor != 1 {
			t.Errorf("unexpected request: %s %s %s", r.Method, r.URL, r.Proto)
		}
		w.Header().Set("X-Test", "present")
		_, _ = w.Write([]byte("hello"))
	}))
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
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
		result.TLS.ALPN != "http/1.1" || len(result.TLS.VerifiedChains) == 0 ||
		result.HTTP.Status != httpscheck.StatusSucceeded || result.HTTP.StatusCode != 200 ||
		string(result.HTTP.Body) != "hello" || result.HTTP.Headers.Get("X-Test") != "present" {
		t.Fatalf("OpenSSL HTTPS result: %+v", result)
	}
	if !strings.Contains(strings.Join(result.Warnings, " "), "HTTP/1.1") {
		t.Fatalf("HTTP/1.1 limitation missing: %+v", result.Warnings)
	}
	text, err := report.HTTPS(config, result, report.Options{})
	if err != nil || !strings.Contains(text, "Backend: openssl") ||
		!strings.Contains(text, "TLS: succeeded; verification: succeeded") ||
		!strings.Contains(text, "HTTP/1.1") || !strings.Contains(text, "200") {
		t.Fatalf("export did not retain actual outcomes: %v\n%s", err, text)
	}
}

func TestOpenSSLHTTPSHTTPOutcomes(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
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
		case "/stream":
			_, _ = w.Write([]byte("12345"))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case "/delay", "/cancel":
			<-r.Context().Done()
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "root.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"redirect", "truncated", "limit", "stream", "informational", "delay", "cancel", "wrong-name", "explicit", "explicit-group", "explicit-signature", "custom"} {
		t.Run(scenario, func(t *testing.T) {
			url := server.URL + "/" + scenario
			if scenario == "wrong-name" {
				url = strings.Replace(url, "127.0.0.1", "localhost", 1)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestOpenSSLHTTPSHTTPOutcomesChild$")
			cmd.Env = append(os.Environ(), "TLS_TEST_HTTPS_URL="+url, "TLS_TEST_HTTPS_SCENARIO="+scenario,
				"SSL_CERT_FILE="+path, "SSL_CERT_DIR="+dir)
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("child: %v\n%s", err, output)
			}
		})
	}
	if requests.Load() != 7 {
		t.Fatalf("expected seven requests without redirects or invalid attempts, got %d", requests.Load())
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
