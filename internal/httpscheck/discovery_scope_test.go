package httpscheck_test

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestDiscoveryHonorsScopeAndLocalPolicy(t *testing.T) {
	var handshakes atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		handshakes.Add(1)
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()
	config := httpscheck.DiscoveryConfig{
		Config: httpscheck.Config{URL: server.URL, SkipVerification: true, TLS: httpscheck.TLSOptions{
			MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Groups: []tls.CurveID{tls.X25519},
		}},
		Versions: []uint16{tls.VersionTLS12},
	}
	result := httpscheck.NewService().Discover(context.Background(), config)
	if result.Stopped == "" || handshakes.Load() != 0 {
		t.Fatalf("out-of-scope version was attempted: %+v", result)
	}
	config.Versions = []uint16{tls.VersionTLS13}
	t.Setenv("GODEBUG", "tlskex=default")
	result = httpscheck.NewService().Discover(context.Background(), config)
	if len(result.Observations) != 1 || result.Observations[0].Outcome != httpscheck.DiscoveryLocalLimit || handshakes.Load() != 0 {
		t.Fatalf("local restriction was not reported: %+v", result)
	}
}
