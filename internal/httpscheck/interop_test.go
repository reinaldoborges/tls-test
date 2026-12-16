package httpscheck

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOpenSSLPeerNegotiatesRequestedGroup(t *testing.T) {
	url := os.Getenv("TLS_TEST_INTEROP_URL")
	if url == "" {
		t.Skip("set TLS_TEST_INTEROP_URL to run the controlled OpenSSL peer check")
	}
	caPEM, err := os.ReadFile(os.Getenv("TLS_TEST_INTEROP_CA"))
	if err != nil {
		t.Fatal(err)
	}
	groupName := os.Getenv("TLS_TEST_INTEROP_GROUP")
	groups := map[string]tls.CurveID{
		"X25519MLKEM768": tls.X25519MLKEM768,
		"MLKEM1024":      tls.MLKEM1024,
	}
	group, ok := groups[groupName]
	if !ok {
		t.Fatalf("unsupported test group %q", groupName)
	}

	result := NewService().Run(context.Background(), Config{
		URL:                  url,
		AdditionalCAPEM:      caPEM,
		TrustOnlyCustomRoots: true,
		TLS: TLSOptions{
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13,
			Groups:     []tls.CurveID{group},
		},
	})
	if result.Failure != nil {
		t.Fatalf("independent OpenSSL peer handshake failed: stage=%s error=%s", result.Failure.Stage, result.Failure.Message)
	}
	if result.Verification.Status != StatusSucceeded {
		t.Fatalf("peer certificate was not verified: %+v", result.Verification)
	}
	if result.TLS.Version != "TLS 1.3" || !result.TLS.NegotiatedGroup.Available ||
		result.TLS.NegotiatedGroup.Value != groupName {
		t.Fatalf("unexpected negotiated TLS parameters: %+v", result.TLS)
	}
	if len(result.TLS.PeerCertificates) != 1 || !strings.HasPrefix(result.TLS.PeerCertificates[0].PublicKey, "ECDSA ") {
		t.Fatalf("expected ECDSA peer certificate to isolate key exchange: %+v", result.TLS.PeerCertificates)
	}
	t.Logf("TLS=%s negotiated_group=%s exchange_class=%s peer_certificate_key=%s verification=%s",
		result.TLS.Version, result.TLS.NegotiatedGroup.Value, result.TLS.ExchangeClass,
		result.TLS.PeerCertificates[0].PublicKey, result.Verification.Status)
}

func TestMLDSAX509ChainValidatesSeparately(t *testing.T) {
	rootKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rootTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "tls-test issue 14 ML-DSA root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, root, leafKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(root)
	chains, err := leaf.Verify(x509.VerifyOptions{DNSName: "localhost", Roots: roots})
	if err != nil {
		t.Fatalf("pure ML-DSA certificate chain validation failed: %v", err)
	}
	if len(chains) == 0 || len(chains[0]) != 2 {
		t.Fatalf("expected leaf-to-root chain, got %d chains", len(chains))
	}
	if !isMLDSA(leaf.PublicKeyAlgorithm.String()) ||
		!isMLDSA(leaf.SignatureAlgorithm.String()) ||
		!isMLDSA(root.PublicKeyAlgorithm.String()) {
		t.Fatalf("expected pure ML-DSA chain, leaf key=%s leaf signature=%s root key=%s",
			leaf.PublicKeyAlgorithm, leaf.SignatureAlgorithm, root.PublicKeyAlgorithm)
	}
	if exportDir := os.Getenv("TLS_TEST_MLDSA_EXPORT_DIR"); exportDir != "" {
		if err := os.MkdirAll(exportDir, 0o755); err != nil {
			t.Fatal(err)
		}
		rootKeyDER, err := x509.MarshalPKCS8PrivateKey(rootKey)
		if err != nil {
			t.Fatal(err)
		}
		leafKeyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
		if err != nil {
			t.Fatal(err)
		}
		for name, block := range map[string]*pem.Block{
			"root.pem": {Type: "CERTIFICATE", Bytes: rootDER},
			"leaf.pem": {Type: "CERTIFICATE", Bytes: leafDER},
			"root.key": {Type: "PRIVATE KEY", Bytes: rootKeyDER},
			"leaf.key": {Type: "PRIVATE KEY", Bytes: leafKeyDER},
		} {
			mode := os.FileMode(0o644)
			if strings.HasSuffix(name, ".key") {
				mode = 0o600
			}
			if err := os.WriteFile(filepath.Join(exportDir, name), pem.EncodeToMemory(block), mode); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Logf("Go X.509 validation=succeeded leaf_key=%s leaf_signature=%s root_key=%s chain_length=%d",
		leaf.PublicKeyAlgorithm, leaf.SignatureAlgorithm, root.PublicKeyAlgorithm, len(chains[0]))
}

func TestOpenSSLMLDSATLSAuthentication(t *testing.T) {
	url := os.Getenv("TLS_TEST_MLDSA_URL")
	if url == "" {
		t.Skip("set TLS_TEST_MLDSA_URL to run the OpenSSL ML-DSA TLS authentication check")
	}
	caPEM, err := os.ReadFile(os.Getenv("TLS_TEST_MLDSA_ROOT"))
	if err != nil {
		t.Fatal(err)
	}
	result := NewService().Run(context.Background(), Config{
		URL:                  url,
		AdditionalCAPEM:      caPEM,
		TrustOnlyCustomRoots: true,
		TLS: TLSOptions{
			MinVersion: tls.VersionTLS13,
			MaxVersion: tls.VersionTLS13,
			Groups:     []tls.CurveID{tls.X25519},
		},
	})
	if result.Failure != nil {
		t.Fatalf("independent OpenSSL ML-DSA TLS authentication failed: stage=%s error=%s",
			result.Failure.Stage, result.Failure.Message)
	}
	if result.TLS.Status != StatusSucceeded || result.Verification.Status != StatusSucceeded {
		t.Fatalf("expected completed, verified TLS handshake: TLS=%+v verification=%+v",
			result.TLS, result.Verification)
	}
	if result.TLS.Version != "TLS 1.3" ||
		result.TLS.NegotiatedGroup.Value != tls.X25519.String() {
		t.Fatalf("unexpected TLS parameters: %+v", result.TLS)
	}
	if len(result.TLS.PeerCertificates) == 0 || !isMLDSA(result.TLS.PeerCertificates[0].PublicKey) {
		t.Fatalf("expected independent peer ML-DSA certificate: %+v", result.TLS)
	}
	if len(result.TLS.VerifiedChains) == 0 {
		t.Fatalf("expected verified ML-DSA trust chain: %+v", result.TLS)
	}
	peerCert := result.TLS.PeerCertificates[0]
	chain := result.TLS.VerifiedChains[0]
	if !isMLDSA(peerCert.Signature) || len(chain) < 2 || !isMLDSA(chain[len(chain)-1].PublicKey) {
		t.Fatalf("expected pure ML-DSA leaf-to-root chain, peer=%+v verified_chain=%+v", peerCert, chain)
	}
	t.Logf("TLS_MLDSA_authentication=succeeded TLS=%s group=%s peer_key=%s peer_signature=%s root_key=%s verified_chain_length=%d",
		result.TLS.Version, result.TLS.NegotiatedGroup.Value, peerCert.PublicKey, peerCert.Signature,
		chain[len(chain)-1].PublicKey, len(chain))
}

func isMLDSA(value string) bool {
	return strings.Contains(strings.ReplaceAll(strings.ToLower(value), "-", ""), "mldsa")
}
