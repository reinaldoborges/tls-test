package httpscheck_test

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestDiscoveryDoesNotAcceptDifferentSuite(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},
	}
	server.StartTLS()
	defer server.Close()
	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config: httpscheck.Config{URL: server.URL, SkipVerification: true, TLS: httpscheck.TLSOptions{
			MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
			CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		}},
		Versions: []uint16{tls.VersionTLS12},
	})
	if len(result.Observations) != 1 {
		t.Fatalf("unexpected result: %+v", result)
	}
	got := result.Observations[0]
	if got.Outcome != httpscheck.DiscoveryRejected || got.CipherSuite != tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 {
		t.Fatalf("different server suite was accepted: %+v", got)
	}
}
