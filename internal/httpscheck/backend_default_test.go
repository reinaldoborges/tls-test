package httpscheck

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDefaultBackendRunsBothOperations(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	config := Config{URL: server.URL, SkipVerification: true}
	service := NewService()
	result := service.Run(context.Background(), config)
	if result.Backend != BackendGo || result.Failure != nil || result.HTTP.StatusCode != http.StatusNoContent {
		t.Fatalf("default HTTPS backend failed: %+v", result)
	}
	discovery := service.Discover(context.Background(), DiscoveryConfig{Config: config, Versions: []uint16{tls.VersionTLS13}})
	if discovery.Backend != BackendGo || discovery.Stopped != "" || len(discovery.Observations) != 1 || discovery.Observations[0].Outcome != DiscoveryAccepted {
		t.Fatalf("default discovery backend failed: %+v", discovery)
	}
}

func TestUnknownBackendIsRejected(t *testing.T) {
	config := Config{URL: "https://127.0.0.1:1/", Backend: "unknown"}
	service := NewService()
	result := service.Run(context.Background(), config)
	discovery := service.Discover(context.Background(), DiscoveryConfig{Config: config})
	if result.Failure == nil || !strings.Contains(result.Failure.Message, "unknown TLS backend") ||
		result.TLS.Status != StatusNotAttempted || !strings.Contains(discovery.Stopped, "unknown TLS backend") ||
		len(discovery.Observations) != 0 {
		t.Fatalf("unknown backend was not rejected: %+v; %+v", result, discovery)
	}
}
