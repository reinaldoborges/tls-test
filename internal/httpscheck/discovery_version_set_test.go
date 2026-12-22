package httpscheck_test

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestDiscoveryRejectsIncompleteExactVersionSetBeforeNetworking(t *testing.T) {
	var connections atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.StartTLS()
	defer server.Close()
	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config: httpscheck.Config{URL: server.URL, TLS: httpscheck.TLSOptions{
			Versions: []uint16{tls.VersionTLS12, tls.VersionTLS13},
		}},
		Versions: []uint16{tls.VersionTLS12},
	})
	if !strings.Contains(result.Stopped, "selection") || len(result.Observations) != 0 || connections.Load() != 0 {
		t.Fatalf("incomplete exact version set reached network: %+v", result)
	}
}
