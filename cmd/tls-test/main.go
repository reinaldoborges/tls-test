package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/tui"
)

func newModel(service tui.Service) tea.Model {
	return tui.NewControlPaneModel(service)
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 2 && args[1] == "--image-check-ca" {
		server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer server.Close()
		if err := pem.Encode(stdout, &pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}); err != nil {
			fmt.Fprintln(stderr, "image check CA:", err)
			return 1
		}
		return 0
	}
	if len(args) == 2 && args[1] == "--image-check" {
		if err := imageCheck(stdout); err != nil {
			fmt.Fprintln(stderr, "image check:", err)
			return 1
		}
		return 0
	}
	if len(args) == 2 && args[1] == "--openssl-diagnostics" {
		info, err := httpscheck.OpenSSLRuntimeDiagnostics()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintln(stdout, info)
		return 0
	}
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: tls-test [--openssl-diagnostics|--image-check-ca|--image-check]")
		return 2
	}
	service := httpscheck.NewService()
	program := tea.NewProgram(newModel(service))
	if _, err := program.Run(); err != nil {
		fmt.Fprintln(stderr, "terminal application failed:", err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args, os.Stdout, os.Stderr))
}

func imageCheck(stdout io.Writer) error {
	fmt.Fprintf(stdout, "runtime=%s/%s go=%s\n", runtime.GOOS, runtime.GOARCH, runtime.Version())
	var requests, handshakes atomic.Int32
	offers := make(chan []uint16, 8)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		handshakes.Add(1)
		select {
		case offers <- append([]uint16(nil), hello.SupportedVersions...):
		default:
		}
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	service := httpscheck.NewService()
	goResult := service.Run(ctx, httpscheck.Config{Backend: httpscheck.BackendGo, URL: server.URL})
	if goResult.Failure != nil || goResult.Verification.Status != httpscheck.StatusSucceeded ||
		goResult.HTTP.StatusCode != http.StatusNoContent {
		return fmt.Errorf("Go HTTPS verification failed: %+v", goResult)
	}
	fmt.Fprintln(stdout, "Go HTTPS verified against controlled peer")
	select {
	case <-offers:
	default:
		return fmt.Errorf("Go ClientHello was not observed by the controlled peer")
	}
	customServer, customRoot, err := imageCheckCustomPeer()
	if err != nil {
		return fmt.Errorf("create custom-trust peer: %w", err)
	}
	defer customServer.Close()
	untrustedResult := service.Run(ctx, httpscheck.Config{Backend: httpscheck.BackendGo, URL: customServer.URL})
	if untrustedResult.Failure == nil || untrustedResult.Verification.Status != httpscheck.StatusFailed {
		return fmt.Errorf("custom-trust peer unexpectedly trusted by default: %+v", untrustedResult)
	}
	customResult := service.Run(ctx, httpscheck.Config{
		Backend: httpscheck.BackendGo, URL: customServer.URL, CustomCARequested: true,
		TrustOnlyCustomRoots: true, AdditionalCAPEM: customRoot,
	})
	if customResult.Failure != nil || customResult.Verification.Status != httpscheck.StatusSucceeded ||
		customResult.HTTP.StatusCode != http.StatusNoContent {
		return fmt.Errorf("Go custom-only trust verification failed: %+v", customResult)
	}
	fmt.Fprintln(stdout, "Go custom-only trust isolated and verified against controlled peer")
	result := service.Discover(ctx, httpscheck.DiscoveryConfig{
		Config: httpscheck.Config{Backend: httpscheck.BackendOpenSSL, URL: server.URL}, DefaultVersions: true,
	})
	if result.Stopped != "" {
		return fmt.Errorf("OpenSSL discovery: %s", result.Stopped)
	}
	if result.Attempted != 1 || len(result.Observations) != 1 ||
		result.Observations[0].Outcome != httpscheck.DiscoveryAccepted ||
		result.Observations[0].Verification.Status != httpscheck.StatusSucceeded ||
		result.Observations[0].Actual.HandshakeSignature.Value != "rsa_pss_rsae_sha256" {
		return fmt.Errorf("OpenSSL controlled discovery failed: %+v", result)
	}
	if requests.Load() != 1 {
		return fmt.Errorf("discovery unexpectedly sent an HTTP request")
	}
	var versions []string
	select {
	case offer := <-offers:
		for _, version := range offer {
			versions = append(versions, fmt.Sprintf("%04x", version))
		}
	default:
		return fmt.Errorf("OpenSSL ClientHello was not observed by the controlled peer")
	}
	fmt.Fprintf(stdout, "OpenSSL offered versions=%s\n", strings.Join(versions, ","))
	warnings := strings.Join(result.Warnings, "\n")
	if !strings.Contains(warnings, "libssl:") || !strings.Contains(warnings, "libcrypto:") ||
		!strings.Contains(warnings, "build ID") || !strings.Contains(warnings, "peer-signature-name API passed") {
		return fmt.Errorf("OpenSSL runtime identity or peer-signature-name self-test not reported: %s", warnings)
	}
	fmt.Fprintln(stdout, warnings)
	fmt.Fprintf(stdout, "OpenSSL discovery verified against controlled peer: version=%s signature=%s\n",
		result.Observations[0].Actual.Version, result.Observations[0].Actual.HandshakeSignature.Value)
	opensslHTTPS := service.Run(ctx, httpscheck.Config{Backend: httpscheck.BackendOpenSSL, URL: server.URL})
	if opensslHTTPS.Failure != nil || opensslHTTPS.Backend != httpscheck.BackendOpenSSL ||
		opensslHTTPS.Verification.Status != httpscheck.StatusSucceeded ||
		opensslHTTPS.HTTP.StatusCode != http.StatusNoContent ||
		opensslHTTPS.TLS.HandshakeSignature.Value != "rsa_pss_rsae_sha256" || requests.Load() != 2 {
		return fmt.Errorf("OpenSSL HTTPS verification failed: %+v", opensslHTTPS)
	}
	fmt.Fprintln(stdout, "OpenSSL HTTPS verified against controlled peer")
	for _, customOnly := range []bool{false, true} {
		config := httpscheck.Config{Backend: httpscheck.BackendOpenSSL, URL: customServer.URL,
			CustomCARequested: true, AdditionalCAPEM: customRoot, TrustOnlyCustomRoots: customOnly}
		https := service.Run(ctx, config)
		if https.Failure != nil || https.Verification.Status != httpscheck.StatusSucceeded ||
			https.HTTP.StatusCode != http.StatusNoContent {
			return fmt.Errorf("OpenSSL HTTPS custom trust failed: %+v", https)
		}
		discovery := service.Discover(ctx, httpscheck.DiscoveryConfig{Config: config, DefaultVersions: true})
		if discovery.Stopped != "" || discovery.Attempted != 1 || len(discovery.Observations) != 1 ||
			discovery.Observations[0].Verification.Status != httpscheck.StatusSucceeded {
			return fmt.Errorf("OpenSSL discovery custom trust failed: %+v", discovery)
		}
	}
	untrustedOpenSSL := service.Run(ctx, httpscheck.Config{Backend: httpscheck.BackendOpenSSL, URL: customServer.URL})
	if untrustedOpenSSL.Failure == nil || untrustedOpenSSL.Failure.Stage != httpscheck.StageVerification {
		return fmt.Errorf("OpenSSL custom trust changed system trust: %+v", untrustedOpenSSL)
	}
	fmt.Fprintln(stdout, "OpenSSL custom trust isolated and verified for HTTPS and discovery")
	return nil
}

func imageCheckCustomPeer() (*httptest.Server, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	return server, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}
