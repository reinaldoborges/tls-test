//go:build !linux || !cgo || !openssl

package httpscheck

import (
	"context"
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"
)

func TestUnavailableBackendDoesNotConnect(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	config := Config{URL: "https://" + listener.Addr().String(), Backend: BackendOpenSSL}
	service := NewService()
	result := service.Run(context.Background(), config)
	if result.Backend != BackendOpenSSL || result.TLS.Status != StatusNotAttempted ||
		result.Failure == nil || result.Failure.Stage != StageInput || !strings.Contains(result.Failure.Message, "OpenSSL") {
		t.Fatalf("unexpected HTTPS result: %+v", result)
	}
	if strings.Contains(result.Failure.Message, "not implemented") ||
		!strings.Contains(result.Failure.Message, "not included") ||
		!strings.Contains(result.Failure.Message, "docs/usage.md") {
		t.Fatalf("unhelpful build diagnostic: %s", result.Failure.Message)
	}
	for name, observation := range map[string]ObservedValue{
		"version": result.TLS.VersionObservation, "suite": result.TLS.CipherSuiteObservation,
		"cipher algorithm": result.TLS.CipherAlgorithm, "key length": result.TLS.CipherKeyLength,
		"mode": result.TLS.CipherMode, "suite hash": result.TLS.SuiteHash, "group details": result.TLS.GroupDetails,
		"group": result.TLS.NegotiatedGroup, "signature": result.TLS.HandshakeSignature,
		"ALPN": result.TLS.ALPNObservation, "resumption": result.TLS.Resumption,
	} {
		if observation.State != ObservationUnavailable || !strings.Contains(observation.Reason, "OpenSSL") {
			t.Errorf("%s observation did not identify unavailable OpenSSL backend: %+v", name, observation)
		}
	}
	discovery := service.Discover(context.Background(), DiscoveryConfig{Config: config, Versions: []uint16{tls.VersionTLS13}})
	if discovery.Backend != BackendOpenSSL || len(discovery.Observations) != 0 || !strings.Contains(discovery.Stopped, "OpenSSL") {
		t.Fatalf("unexpected discovery result: %+v", discovery)
	}
	if err := listener.(*net.TCPListener).SetDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	conn, err := listener.Accept()
	if err == nil {
		conn.Close()
		t.Fatal("unavailable backend connected to the server")
	}
	if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		t.Fatal(err)
	}
}
