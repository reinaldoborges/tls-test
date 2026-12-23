//go:build linux && cgo && openssl

package httpscheck_test

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestOpenSSLDiscoveryDistinguishesPeerRejection(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("discovery sent an HTTP request")
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS11, MaxVersion: tls.VersionTLS11}
	server.StartTLS()
	defer server.Close()
	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config: httpscheck.Config{Backend: httpscheck.BackendOpenSSL, URL: server.URL}, DefaultVersions: true,
	})
	if result.Attempted != 1 || len(result.Observations) != 1 ||
		result.Observations[0].Outcome != httpscheck.DiscoveryRejected ||
		result.Observations[0].FailureStage != httpscheck.StageTLS {
		t.Fatalf("peer protocol rejection was not distinguished: %+v", result)
	}
}
