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

func TestHTTPSRejectsInexpressibleVersionSelectionBeforeNetworking(t *testing.T) {
	var connections atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.StartTLS()
	defer server.Close()

	result := httpscheck.NewService().Run(context.Background(), httpscheck.Config{
		URL: server.URL, SkipVerification: true,
		TLS: httpscheck.TLSOptions{Versions: []uint16{tls.VersionTLS10, tls.VersionTLS12}, AllowLegacy: true},
	})
	if result.Failure == nil || result.Failure.Stage != httpscheck.StageInput ||
		!strings.Contains(result.Failure.Message, "contiguous") {
		t.Fatalf("expected inexpressible version error, got %+v", result.Failure)
	}
	if connections.Load() != 0 {
		t.Fatalf("invalid version selection opened %d connections", connections.Load())
	}
}

func TestDiscoveryProbesOnlyExplicitNoncontiguousVersions(t *testing.T) {
	offered := make(chan []uint16, 2)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("discovery must not make HTTP requests")
	}))
	server.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		offered <- append([]uint16(nil), hello.SupportedVersions...)
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()
	versions := []uint16{tls.VersionTLS10, tls.VersionTLS13}
	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config: httpscheck.Config{URL: server.URL, SkipVerification: true,
			TLS: httpscheck.TLSOptions{Versions: versions, AllowLegacy: true}},
		Versions: versions,
	})
	if result.Stopped != "" || len(result.Observations) != 2 {
		t.Fatalf("expected two exact probes, got %+v", result)
	}
	for i, observation := range result.Observations {
		if observation.Version != versions[i] {
			t.Fatalf("unexpected probe %d: %+v", i, observation)
		}
		select {
		case got := <-offered:
			if len(got) != 1 || got[0] != versions[i] {
				t.Fatalf("probe %d offered %v, want only %x", i, got, versions[i])
			}
		default:
			t.Fatalf("probe %d did not reach the TLS peer", i)
		}
	}
}

func TestHTTPSAdvertisesOnlySelectedVersions(t *testing.T) {
	offered := make(chan []uint16, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			offered <- append([]uint16(nil), hello.SupportedVersions...)
			return nil, nil
		},
	}
	server.StartTLS()
	defer server.Close()
	result := httpscheck.NewService().Run(context.Background(), httpscheck.Config{
		URL: server.URL, SkipVerification: true,
		TLS: httpscheck.TLSOptions{Versions: []uint16{tls.VersionTLS12}},
	})
	if result.Failure != nil {
		t.Fatalf("HTTPS test failed: %+v", result.Failure)
	}
	got := <-offered
	if len(got) != 1 || got[0] != tls.VersionTLS12 {
		t.Fatalf("wire offered versions %v; want TLS 1.2 only", got)
	}
}

func TestHTTPSRejectsAmbiguousVersionControls(t *testing.T) {
	result := httpscheck.NewService().Run(context.Background(), httpscheck.Config{
		URL: "https://127.0.0.1:1",
		TLS: httpscheck.TLSOptions{MinVersion: tls.VersionTLS12, Versions: []uint16{tls.VersionTLS13}},
	})
	if result.Failure == nil || result.Failure.Stage != httpscheck.StageInput ||
		!strings.Contains(result.Failure.Message, "range") {
		t.Fatalf("expected conflicting version controls to be rejected: %+v", result.Failure)
	}
}

func TestDiscoveryRejectsVersionsOutsideExactSelectionBeforeNetworking(t *testing.T) {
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
			Versions: []uint16{tls.VersionTLS10, tls.VersionTLS13}, AllowLegacy: true,
		}},
		Versions: []uint16{tls.VersionTLS10, tls.VersionTLS12},
	})
	if !strings.Contains(result.Stopped, "selection") || len(result.Observations) != 0 || connections.Load() != 0 {
		t.Fatalf("out-of-selection discovery must not connect: %+v", result)
	}
}

func TestHTTPSRejectsInvalidExplicitVersions(t *testing.T) {
	tests := []struct {
		name     string
		versions []uint16
		error    string
	}{
		{"empty", []uint16{}, "at least one"},
		{"unknown", []uint16{0xffff}, "unsupported"},
		{"duplicate", []uint16{tls.VersionTLS12, tls.VersionTLS12}, "duplicate"},
		{"legacy without opt-in", []uint16{tls.VersionTLS11}, "opt-in"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := httpscheck.NewService().Run(context.Background(), httpscheck.Config{
				URL: "https://127.0.0.1:1",
				TLS: httpscheck.TLSOptions{Versions: tt.versions},
			})
			if result.Failure == nil || result.Failure.Stage != httpscheck.StageInput ||
				!strings.Contains(result.Failure.Message, tt.error) {
				t.Fatalf("expected input error %q, got %+v", tt.error, result.Failure)
			}
		})
	}
}
