package httpscheck

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunVerificationOptOutIsUnverified(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	target := strings.Replace(server.URL, "127.0.0.1", "localhost", 1)
	result := NewService().Run(context.Background(), Config{URL: target, SkipVerification: true})
	if result.Failure != nil || result.TLS.Status != StatusSucceeded || result.HTTP.Status != StatusSucceeded {
		t.Fatalf("diagnostic connection failed: %+v", result)
	}
	if result.Verification.Status != StatusUnverified || len(result.TLS.VerifiedChains) != 0 || len(result.TLS.PeerCertificates) == 0 {
		t.Fatalf("opt-out must retain peer details without claiming verification: %+v", result)
	}
}

func TestRunRejectsUnusableCustomTrust(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("invalid trust material must fail before an HTTP request")
	}))
	defer server.Close()
	valid := serverCertificatePEM(t, server)
	leaf := makeTestCertificatePEM(t, false)
	for _, tc := range []struct {
		name string
		pem  []byte
	}{
		{"missing", nil},
		{"malformed", []byte("not PEM")},
		{"non-CA", leaf},
		{"mixed non-certificate", append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("bad")}), valid...)},
		{"leading garbage", append([]byte("garbage\n"), valid...)},
		{"broken PEM before valid", append([]byte("-----BEGIN CERTIFICATE-----\nbroken\n"), valid...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := NewService().Run(context.Background(), Config{URL: server.URL, AdditionalCAPEM: tc.pem, TrustOnlyCustomRoots: true})
			if result.Failure == nil || result.Failure.Stage != StageVerification || result.Verification.Status != StatusFailed || result.HTTP.Status != StatusNotAttempted {
				t.Fatalf("trust input should fail explicitly: %+v", result)
			}
		})
	}
}

func TestRunCustomTrustModes(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	for _, customOnly := range []bool{false, true} {
		result := NewService().Run(context.Background(), Config{URL: server.URL, AdditionalCAPEM: serverCertificatePEM(t, server), TrustOnlyCustomRoots: customOnly})
		if result.Failure != nil || result.Verification.Status != StatusSucceeded || len(result.TLS.VerifiedChains) == 0 {
			t.Fatalf("customOnly=%v: %+v", customOnly, result)
		}
	}
	result := NewService().Run(context.Background(), Config{URL: server.URL, AdditionalCAPEM: makeTestCertificatePEM(t, true), TrustOnlyCustomRoots: true})
	if result.Failure == nil || result.Failure.Stage != StageVerification || len(result.TLS.VerifiedChains) != 0 {
		t.Fatalf("unrelated custom root must not trust the endpoint: %+v", result)
	}
}

func makeTestCertificatePEM(t *testing.T, isCA bool) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: isCA,
	}
	if isCA {
		cert.KeyUsage = x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestCustomRootsDoNotChangeDefaultTrust(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	service := NewService()
	trusted := service.Run(context.Background(), Config{URL: server.URL, AdditionalCAPEM: serverCertificatePEM(t, server)})
	if trusted.Verification.Status != StatusSucceeded {
		t.Fatalf("custom trust failed: %+v", trusted)
	}
	defaultTrust := service.Run(context.Background(), Config{URL: server.URL})
	if defaultTrust.Failure == nil || defaultTrust.Failure.Stage != StageVerification {
		t.Fatalf("default trust was changed by prior test: %+v", defaultTrust)
	}
}

func TestRunReportsPeerCertificateKeyAndChain(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	result := NewService().Run(context.Background(), Config{URL: server.URL, AdditionalCAPEM: serverCertificatePEM(t, server)})
	if result.Failure != nil || len(result.TLS.PeerCertificates) == 0 || len(result.TLS.VerifiedChains) == 0 {
		t.Fatalf("missing certificate details: %+v", result)
	}
	cert := result.TLS.PeerCertificates[0]
	if cert.PublicKey != "RSA (2048-bit modulus)" || cert.Signature != "SHA256-RSA" || cert.Subject == "" || cert.Issuer == "" {
		t.Fatalf("incomplete certificate key/signature details: %+v", cert)
	}
}

func TestSystemAndCustomTrustRemainDistinct(t *testing.T) {
	if os.Getenv("TLS_TEST_TRUST_CHILD") == "1" {
		custom, err := os.ReadFile(os.Getenv("TLS_TEST_CUSTOM_CA"))
		if err != nil {
			t.Fatal(err)
		}
		service := NewService()
		systemURL, customURL := os.Getenv("TLS_TEST_SYSTEM_URL"), os.Getenv("TLS_TEST_CUSTOM_URL")
		for _, target := range []string{systemURL, customURL} {
			result := service.Run(context.Background(), Config{URL: target, AdditionalCAPEM: custom})
			if result.Failure != nil || result.Verification.Status != StatusSucceeded {
				t.Fatalf("system + custom must trust both local roots: %+v", result)
			}
		}
		result := service.Run(context.Background(), Config{URL: systemURL, AdditionalCAPEM: custom, TrustOnlyCustomRoots: true})
		if result.Failure == nil || result.Failure.Stage != StageVerification {
			t.Fatalf("custom-only must not trust the system-only root: %+v", result)
		}
		result = service.Run(context.Background(), Config{URL: customURL})
		if result.Failure == nil || result.Failure.Stage != StageVerification {
			t.Fatalf("custom CA must not modify system trust: %+v", result)
		}
		return
	}

	dir, err := os.MkdirTemp(".", ".trust-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	systemServer, systemCA := controlledCAServer(t)
	defer systemServer.Close()
	customServer, customCA := controlledCAServer(t)
	defer customServer.Close()
	systemFile := filepath.Join(dir, "system.pem")
	customFile := filepath.Join(dir, "custom.pem")
	emptyDir := filepath.Join(dir, "empty")
	if err := os.Mkdir(emptyDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(systemFile, systemCA, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(customFile, customCA, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSystemAndCustomTrustRemainDistinct$")
	cmd.Env = append(os.Environ(),
		"TLS_TEST_TRUST_CHILD=1", "TLS_TEST_CUSTOM_CA="+customFile,
		"TLS_TEST_SYSTEM_URL="+systemServer.URL, "TLS_TEST_CUSTOM_URL="+customServer.URL,
		"SSL_CERT_FILE="+systemFile, "SSL_CERT_DIR="+emptyDir)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("isolated trust test: %v\n%s", err, output)
	}
}

func TestCertificateReportsPeerAndVerifiedChainSeparately(t *testing.T) {
	server, ca := controlledCAServer(t)
	defer server.Close()
	result := NewService().Run(context.Background(), Config{URL: server.URL, AdditionalCAPEM: ca, TrustOnlyCustomRoots: true})
	if result.Failure != nil || len(result.TLS.PeerCertificates) != 1 || len(result.TLS.VerifiedChains) != 1 || len(result.TLS.VerifiedChains[0]) != 2 {
		t.Fatalf("peer and verified chains: %+v", result)
	}
	leaf := result.TLS.PeerCertificates[0]
	if leaf.PublicKey != "ECDSA (P-256, 256-bit curve)" || leaf.Signature != "ECDSA-SHA256" {
		t.Fatalf("leaf public key and issuer signature = %q, %q", leaf.PublicKey, leaf.Signature)
	}
	if result.TLS.RevocationChecked {
		t.Fatal("Go verification did not check revocation")
	}
}

func TestCertificateAvailabilityReflectsVerificationStage(t *testing.T) {
	server, ca := controlledCAServer(t)
	defer server.Close()
	tests := []struct {
		name        string
		config      Config
		peer, chain ObservationState
	}{
		{"not attempted", Config{URL: "invalid"}, ObservationUnobserved, ObservationUnobserved},
		{"rejected", Config{URL: server.URL}, ObservationPresent, ObservationInapplicable},
		{"unverified", Config{URL: server.URL, SkipVerification: true}, ObservationPresent, ObservationInapplicable},
		{"verified", Config{URL: server.URL, AdditionalCAPEM: ca, TrustOnlyCustomRoots: true}, ObservationPresent, ObservationPresent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := NewService().Run(context.Background(), tt.config)
			if result.TLS.PeerCertificatesObservation.State != tt.peer || result.TLS.VerifiedChainsObservation.State != tt.chain {
				t.Fatalf("certificate availability = %+v, %+v", result.TLS.PeerCertificatesObservation, result.TLS.VerifiedChainsObservation)
			}
		})
	}
}

func TestEd25519CertificateReportsPublicKeySize(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, public, private)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}}}
	server.StartTLS()
	defer server.Close()
	result := NewService().Run(context.Background(), Config{
		URL: server.URL, AdditionalCAPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), TrustOnlyCustomRoots: true,
	})
	if result.Failure != nil || len(result.TLS.PeerCertificates) != 1 {
		t.Fatalf("Ed25519 handshake: %+v", result)
	}
	leaf := result.TLS.PeerCertificates[0]
	if leaf.PublicKey != "Ed25519 (256-bit public key)" || leaf.Signature != "Ed25519" {
		t.Fatalf("Ed25519 certificate: %+v", leaf)
	}
}

func TestVerificationFailureReasonsPreservePeer(t *testing.T) {
	tests := []struct {
		name       string
		expired    bool
		wrongName  bool
		reasonPart string
	}{
		{name: "wrong hostname", wrongName: true, reasonPart: "wanted to match localhost"},
		{name: "expired leaf", expired: true, reasonPart: "expired"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server, ca := controlledCAServerWithExpiredLeaf(t, tt.expired)
			defer server.Close()
			target := server.URL
			if tt.wrongName {
				target = strings.Replace(target, "127.0.0.1", "localhost", 1)
			}
			result := NewService().Run(context.Background(), Config{URL: target, AdditionalCAPEM: ca, TrustOnlyCustomRoots: true})
			if result.Failure == nil || result.Failure.Stage != StageVerification ||
				result.Verification.Status != StatusFailed || !strings.Contains(result.Verification.Reason, tt.reasonPart) ||
				len(result.TLS.PeerCertificates) != 1 || len(result.TLS.VerifiedChains) != 0 ||
				result.HTTP.Status != StatusNotAttempted {
				t.Fatalf("verification failure: %+v", result)
			}
		})
	}
}

func controlledCAServer(t *testing.T) (*httptest.Server, []byte) {
	return controlledCAServerWithExpiredLeaf(t, false)
}

func controlledCAServerWithExpiredLeaf(t *testing.T, expired bool) (*httptest.Server, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "controlled CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	if expired {
		leaf.NotBefore = now.Add(-2 * time.Hour)
		leaf.NotAfter = now.Add(-time.Hour)
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}
	server.StartTLS()
	return server, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
}
