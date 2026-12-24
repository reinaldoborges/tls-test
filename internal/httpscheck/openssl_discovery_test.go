//go:build linux && cgo && openssl

package httpscheck_test

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net"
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
)

func TestOpenSSLDiscoveryRejectsUntrustedPeer(t *testing.T) {
	var handshakes, requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
	}))
	server.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		handshakes.Add(1)
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()
	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config: httpscheck.Config{Backend: httpscheck.BackendOpenSSL, URL: server.URL}, DefaultVersions: true,
	})
	if result.Backend != httpscheck.BackendOpenSSL || result.Attempted != 1 || len(result.Observations) != 1 {
		t.Fatalf("OpenSSL handshake was not attempted: %+v", result)
	}
	observation := result.Observations[0]
	if observation.FailureStage != httpscheck.StageVerification || observation.Verification.Status != httpscheck.StatusFailed ||
		observation.Actual.Status != httpscheck.StatusFailed || observation.Verification.Reason == "" ||
		len(observation.Actual.PeerCertificates) == 0 || observation.Actual.VersionObservation.State != httpscheck.ObservationObserved {
		t.Fatalf("untrusted peer was not rejected by verification: %+v", observation)
	}
	if handshakes.Load() != 1 || requests.Load() != 0 {
		t.Fatalf("handshakes=%d HTTP requests=%d", handshakes.Load(), requests.Load())
	}
}

func TestOpenSSLDiscoveryUsesSystemTrust(t *testing.T) {
	var handshakes, requests atomic.Int32
	hellos := make(chan []uint16, 3)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			handshakes.Add(1)
			hellos <- append([]uint16(nil), hello.SupportedVersions...)
			return nil, nil
		}}
	server.StartTLS()
	defer server.Close()
	dir := t.TempDir()
	certFile := filepath.Join(dir, "root.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(certFile, pemBytes, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestOpenSSLTrustedDiscoveryChild$")
	cmd.Env = append(os.Environ(), "TLS_TEST_OPENSSL_URL="+server.URL,
		"SSL_CERT_FILE="+certFile, "SSL_CERT_DIR="+dir)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("trusted child: %v\n%s", err, output)
	}
	cmd = exec.Command(os.Args[0], "-test.run=^TestOpenSSLTrustedDiscoveryChild$")
	cmd.Env = append(os.Environ(), "TLS_TEST_OPENSSL_URL="+strings.Replace(server.URL, "127.0.0.1", "localhost", 1),
		"TLS_TEST_OPENSSL_WRONG_NAME=1", "SSL_CERT_FILE="+certFile, "SSL_CERT_DIR="+dir)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("wrong-host child: %v\n%s", err, output)
	}
	policyFile := filepath.Join(dir, "openssl.cnf")
	policy := "openssl_conf = init\n[init]\nproviders = providers\nssl_conf = ssl\n" +
		"[providers]\ndefault = default_provider\nlegacy = legacy_provider\n" +
		"[default_provider]\nactivate = 1\n[legacy_provider]\nactivate = 1\n" +
		"[ssl]\nsystem_default = policy\n[policy]\nMinProtocol = TLSv1.3\n"
	if err := os.WriteFile(policyFile, []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	cmd = exec.Command(os.Args[0], "-test.run=^TestOpenSSLTrustedDiscoveryChild$")
	cmd.Env = append(os.Environ(), "TLS_TEST_OPENSSL_URL="+server.URL,
		"SSL_CERT_FILE="+certFile, "SSL_CERT_DIR="+dir, "OPENSSL_CONF="+policyFile)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("restrictive policy child: %v\n%s", err, output)
	}
	<-hellos
	<-hellos
	if got := <-hellos; len(got) != 1 || got[0] != tls.VersionTLS13 {
		t.Fatalf("OpenSSL broadened local minimum-version policy: %v", got)
	}
	if handshakes.Load() != 3 || requests.Load() != 0 {
		t.Fatalf("handshakes=%d HTTP requests=%d", handshakes.Load(), requests.Load())
	}
}

func TestOpenSSLTrustedDiscoveryChild(t *testing.T) {
	url := os.Getenv("TLS_TEST_OPENSSL_URL")
	if url == "" {
		t.Skip("controlled peer is provided by parent")
	}
	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config: httpscheck.Config{Backend: httpscheck.BackendOpenSSL, URL: url}, DefaultVersions: true,
	})
	if result.Stopped != "" || result.Attempted != 1 || len(result.Observations) != 1 {
		t.Fatalf("discovery: %+v", result)
	}
	observation := result.Observations[0]
	if os.Getenv("TLS_TEST_OPENSSL_WRONG_NAME") == "1" {
		if observation.FailureStage != httpscheck.StageVerification || observation.Verification.Status != httpscheck.StatusFailed ||
			(!strings.Contains(strings.ToLower(observation.Verification.Reason), "hostname") &&
				!strings.Contains(strings.ToLower(observation.Verification.Reason), "ip address")) {
			t.Fatalf("wrong hostname accepted: %+v", observation)
		}
		return
	}
	version := os.Getenv("TLS_TEST_OPENSSL_VERSION")
	if version == "" {
		version = "TLS 1.3"
	}
	if observation.Outcome != httpscheck.DiscoveryAccepted || observation.Verification.Status != httpscheck.StatusSucceeded ||
		observation.Actual.Status != httpscheck.StatusSucceeded || observation.Actual.Version != version ||
		observation.Actual.CipherSuite == "" || observation.Actual.HandshakeSignature.Value != "rsa_pss_rsae_sha256" ||
		len(observation.Actual.PeerCertificates) == 0 || len(observation.Actual.VerifiedChains) == 0 {
		t.Fatalf("trusted OpenSSL result: %+v", observation)
	}
	if len(result.Warnings) == 0 || !strings.Contains(result.Warnings[0], "libssl:") ||
		!strings.Contains(result.Warnings[0], "libcrypto:") || !strings.Contains(result.Warnings[0], "build ID") {
		t.Fatalf("runtime identity missing: %+v", result.Warnings)
	}
}

func TestOpenSSLDiscoveryCancellationPreservesAttempt(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			var b [1]byte
			if _, err := conn.Read(b[:]); err != nil {
				conn.Close()
				return
			}
			accepted <- conn
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan httpscheck.DiscoveryResult, 1)
	go func() {
		done <- httpscheck.NewService().Discover(ctx, httpscheck.DiscoveryConfig{
			Config:          httpscheck.Config{Backend: httpscheck.BackendOpenSSL, URL: "https://" + listener.Addr().String()},
			DefaultVersions: true,
		})
	}()
	select {
	case conn := <-accepted:
		defer conn.Close()
	case <-time.After(3 * time.Second):
		t.Fatal("OpenSSL did not reach controlled peer")
	}
	cancel()
	select {
	case result := <-done:
		if result.Attempted != 1 || len(result.Observations) != 1 ||
			result.Observations[0].Outcome != httpscheck.DiscoveryInconclusive ||
			!strings.Contains(result.Stopped, "canceled") {
			t.Fatalf("cancellation lost attempt: %+v", result)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancelled OpenSSL discovery did not return")
	}
}

func TestOpenSSLUnsupportedOptionsFailBeforeNetworking(t *testing.T) {
	for name, modify := range map[string]func(*httpscheck.DiscoveryConfig){
		"explicit version": func(c *httpscheck.DiscoveryConfig) {
			c.DefaultVersions, c.Versions = false, []uint16{tls.VersionTLS13}
			c.Config.TLS.Versions = []uint16{tls.VersionTLS13}
		},
		"pre-TLS 1.3 cipher suite": func(c *httpscheck.DiscoveryConfig) {
			c.Config.TLS.CipherSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}
		},
		"TLS 1.3 cipher suite": func(c *httpscheck.DiscoveryConfig) {
			c.Config.TLS.TLS13CipherSuites = []uint16{tls.TLS_AES_128_GCM_SHA256}
		},
		"disable hybrid groups": func(c *httpscheck.DiscoveryConfig) {
			c.Config.TLS.DisableHybrid = true
		},
		"hybrid ML-KEM key exchange": func(c *httpscheck.DiscoveryConfig) {
			c.Config.TLS.Groups = []tls.CurveID{tls.X25519MLKEM768}
		},
		"pure ML-KEM key exchange": func(c *httpscheck.DiscoveryConfig) {
			c.Config.TLS.Groups = []tls.CurveID{tls.MLKEM1024}
		},
		"ML-DSA handshake signature": func(c *httpscheck.DiscoveryConfig) {
			c.Config.TLS.SignatureSchemes = []uint16{0x0905}
		},
	} {
		t.Run(name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			config := httpscheck.DiscoveryConfig{
				Config:          httpscheck.Config{Backend: httpscheck.BackendOpenSSL, URL: "https://" + listener.Addr().String()},
				DefaultVersions: true,
			}
			modify(&config)
			result := httpscheck.NewService().Discover(context.Background(), config)
			if result.Attempted != 0 || len(result.Observations) != 0 ||
				!strings.Contains(result.Stopped, "OpenSSL") || !strings.Contains(result.Stopped, "no fallback to Go") {
				t.Fatalf("unsupported selection was not rejected: %+v", result)
			}
			httpsResult := httpscheck.NewService().Run(context.Background(), config.Config)
			if httpsResult.Backend != httpscheck.BackendOpenSSL || httpsResult.Failure == nil ||
				httpsResult.Failure.Stage != httpscheck.StageInput ||
				!strings.Contains(httpsResult.Failure.Message, "no fallback to Go") {
				t.Fatalf("HTTPS unsupported selection was not rejected: %+v", httpsResult)
			}
			_ = listener.(*net.TCPListener).SetDeadline(time.Now().Add(100 * time.Millisecond))
			conn, err := listener.Accept()
			if err == nil {
				conn.Close()
				t.Fatal("unsupported selection connected to peer")
			}
		})
	}
}
