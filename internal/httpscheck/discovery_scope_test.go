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
	if actual := result.Observations[0].Actual; actual.CipherAlgorithm.State != httpscheck.ObservationUnobserved ||
		actual.GroupDetails.State != httpscheck.ObservationUnobserved {
		t.Fatalf("local limitation must not imply observations: %+v", actual)
	}
}

func TestDiscoveryContinuesPastGroupInapplicableToVersion(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config: httpscheck.Config{URL: server.URL, SkipVerification: true,
			TLS: httpscheck.TLSOptions{Groups: []tls.CurveID{tls.X25519MLKEM768}}},
		Versions: []uint16{tls.VersionTLS12, tls.VersionTLS13},
	})
	if len(result.Observations) != 2 || result.Observations[0].Outcome != httpscheck.DiscoveryInapplicable ||
		result.Observations[1].Outcome != httpscheck.DiscoveryAccepted || result.Attempted != 1 {
		t.Fatalf("group/version applicability was not respected: %+v", result)
	}
	if actual := result.Observations[0].Actual; actual.CipherAlgorithm.State != httpscheck.ObservationUnobserved ||
		actual.GroupDetails.State != httpscheck.ObservationUnobserved {
		t.Fatalf("inapplicable combination must not imply observations: %+v", actual)
	}
}

func TestDiscoveryReportsSuiteInapplicableToSelectedVersion(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config: httpscheck.Config{URL: server.URL, SkipVerification: true, TLS: httpscheck.TLSOptions{
			MinVersion: tls.VersionTLS11, MaxVersion: tls.VersionTLS11, AllowLegacy: true,
			CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		}},
		Versions: []uint16{tls.VersionTLS11},
	})
	if result.Stopped != "" || len(result.Observations) != 1 ||
		result.Observations[0].Outcome != httpscheck.DiscoveryInapplicable || result.Attempted != 0 {
		t.Fatalf("inapplicable suite prevented a discovery report: %+v", result)
	}
}
