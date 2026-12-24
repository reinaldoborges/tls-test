//go:build linux && cgo && openssl

package httpscheck_test

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestOpenSSLLegacyOptInDoesNotChangeDefaultOffers(t *testing.T) {
	type offer struct {
		versions   []uint16
		ciphers    []uint16
		groups     []tls.CurveID
		signatures []tls.SignatureScheme
	}
	hellos := make(chan offer, 4)
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		hellos <- offer{
			versions:   append([]uint16(nil), hello.SupportedVersions...),
			ciphers:    append([]uint16(nil), hello.CipherSuites...),
			groups:     append([]tls.CurveID(nil), hello.SupportedCurves...),
			signatures: append([]tls.SignatureScheme(nil), hello.SignatureSchemes...),
		}
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()
	config := httpscheck.Config{
		Backend: httpscheck.BackendOpenSSL, URL: server.URL, TrustOnlyCustomRoots: true,
		AdditionalCAPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}),
	}
	service := httpscheck.NewService()
	for _, allowLegacy := range []bool{false, true} {
		config.TLS.AllowLegacy = allowLegacy
		result := service.Run(context.Background(), config)
		if result.Backend != httpscheck.BackendOpenSSL || result.Failure != nil ||
			result.Verification.Status != httpscheck.StatusSucceeded || result.HTTP.StatusCode != http.StatusNoContent {
			t.Fatalf("verified HTTPS failed: %+v", result)
		}
		discovery := service.Discover(context.Background(), httpscheck.DiscoveryConfig{Config: config, DefaultVersions: true})
		if discovery.Backend != httpscheck.BackendOpenSSL || discovery.Stopped != "" || discovery.Attempted != 1 ||
			len(discovery.Observations) != 1 || discovery.Observations[0].Outcome != httpscheck.DiscoveryAccepted {
			t.Fatalf("verified discovery failed: %+v", discovery)
		}
	}
	httpsDefault, discoveryDefault := <-hellos, <-hellos
	httpsLegacy, discoveryLegacy := <-hellos, <-hellos
	if !reflect.DeepEqual(httpsDefault, httpsLegacy) || !reflect.DeepEqual(discoveryDefault, discoveryLegacy) {
		t.Fatal("legacy opt-in changed the default TLS offer")
	}
	if requests.Load() != 2 {
		t.Fatalf("discovery sent an HTTP request: total requests=%d", requests.Load())
	}
}
