package httpscheck_test

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestDiscoveryDefaultVersionModeOffersDefaultsInOneHandshake(t *testing.T) {
	hellos := make(chan []uint16, 2)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("discovery sent an HTTP request")
	}))
	server.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		hellos <- append([]uint16(nil), hello.SupportedVersions...)
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()
	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config:          httpscheck.Config{URL: server.URL, SkipVerification: true},
		DefaultVersions: true,
	})
	if result.Stopped != "" || len(result.Observations) != 1 || result.Observations[0].Outcome != httpscheck.DiscoveryAccepted {
		t.Fatalf("default discovery result: %+v", result)
	}
	select {
	case got := <-hellos:
		if len(got) != 2 || got[0] != tls.VersionTLS13 || got[1] != tls.VersionTLS12 {
			t.Fatalf("default version offer = %v", got)
		}
	default:
		t.Fatal("no ClientHello observed")
	}
	select {
	case got := <-hellos:
		t.Fatalf("unexpected second ClientHello: %v", got)
	default:
	}
}
