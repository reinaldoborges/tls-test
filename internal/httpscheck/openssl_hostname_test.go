//go:build linux && cgo && openssl

package httpscheck_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestOpenSSLRequiresHostnameSAN(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("CN-only certificate reached HTTP")
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	defer server.Close()
	config := httpscheck.Config{Backend: httpscheck.BackendOpenSSL,
		URL: strings.Replace(server.URL, "127.0.0.1", "localhost", 1), TrustOnlyCustomRoots: true,
		AdditionalCAPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
	result := httpscheck.NewService().Run(context.Background(), config)
	if result.Failure == nil || result.Failure.Stage != httpscheck.StageVerification || len(result.TLS.PeerCertificates) == 0 {
		t.Fatalf("CN-only HTTPS peer accepted: %+v", result)
	}
	discovery := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{Config: config, DefaultVersions: true})
	if len(discovery.Observations) != 1 || discovery.Observations[0].FailureStage != httpscheck.StageVerification {
		t.Fatalf("CN-only discovery peer accepted: %+v", discovery)
	}
}
