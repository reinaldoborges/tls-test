package httpscheck_test

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestDiscoveryUsesFreshHandshakesWithoutHTTP(t *testing.T) {
	var requests, handshakes, resumed atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
	}))
	server.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		handshakes.Add(1)
		return nil, nil
	}, VerifyConnection: func(state tls.ConnectionState) error {
		if state.DidResume {
			resumed.Add(1)
		}

		return nil
	}}
	server.StartTLS()
	defer server.Close()

	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config:   httpscheck.Config{URL: server.URL, SkipVerification: true},
		Versions: []uint16{tls.VersionTLS12, tls.VersionTLS12},
	})
	if len(result.Observations) != 2 {
		t.Fatalf("got %d observations: %+v", len(result.Observations), result)
	}
	for _, observation := range result.Observations {
		if observation.Outcome != httpscheck.DiscoveryAccepted {
			t.Errorf("unexpected observation: %+v", observation)
		}
	}
	if handshakes.Load() != 2 || requests.Load() != 0 || resumed.Load() != 0 {
		t.Fatalf("handshakes=%d requests=%d resumed=%d", handshakes.Load(), requests.Load(), resumed.Load())
	}
}
func TestDiscoveryReportsSelectedCombinationsAndLimits(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("discovery sent an HTTP request")
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		CipherSuites:     []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	}
	server.StartTLS()
	defer server.Close()
	config := httpscheck.DiscoveryConfig{
		Config: httpscheck.Config{URL: server.URL, SkipVerification: true, TLS: httpscheck.TLSOptions{
			MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
			CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
			Groups:       []tls.CurveID{tls.CurveP256, tls.CurveP384},
		}},
		Versions:    []uint16{tls.VersionTLS12},
		MaxAttempts: 1,
	}
	result := httpscheck.NewService().Discover(context.Background(), config)
	if len(result.Observations) != 1 || result.Stopped == "" {
		t.Fatalf("limit not reported: %+v", result)
	}
	got := result.Observations[0]
	if got.Outcome != httpscheck.DiscoveryAccepted || got.Group != tls.CurveP256 ||
		got.Actual.Version != "TLS 1.2" || got.Actual.CipherSuite != tls.CipherSuiteName(config.Config.TLS.CipherSuites[0]) ||
		got.Actual.NegotiatedGroup.Value != tls.CurveP256.String() {
		t.Fatalf("unexpected negotiated result: %+v", got)
	}
	config.MaxAttempts = 2
	result = httpscheck.NewService().Discover(context.Background(), config)
	if len(result.Observations) != 2 || result.Observations[1].Outcome == httpscheck.DiscoveryAccepted {
		t.Fatalf("unmatched group was accepted: %+v", result)
	}
}

func TestDiscoveryCancellationPreservesCompletedResults(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var handshakes atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if handshakes.Add(1) == 2 {
			cancel()
		}
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()
	result := httpscheck.NewService().Discover(ctx, httpscheck.DiscoveryConfig{
		Config:   httpscheck.Config{URL: server.URL, SkipVerification: true, TLS: httpscheck.TLSOptions{Groups: []tls.CurveID{tls.CurveP256, tls.CurveP384, tls.X25519}}},
		Versions: []uint16{tls.VersionTLS12},
	})
	if result.Stopped == "" || len(result.Observations) < 1 || len(result.Observations) > 2 ||
		result.Observations[0].Outcome != httpscheck.DiscoveryAccepted || handshakes.Load() != 2 {
		t.Fatalf("cancellation lost observations or continued: %+v, handshakes=%d", result, handshakes.Load())
	}
}

func TestDiscoveryTrustAndLocalLimits(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	config := httpscheck.DiscoveryConfig{Config: httpscheck.Config{URL: server.URL}, Versions: []uint16{tls.VersionTLS12}}
	result := httpscheck.NewService().Discover(context.Background(), config)
	if len(result.Observations) != 1 || result.Observations[0].Outcome != httpscheck.DiscoveryInconclusive {
		t.Fatalf("untrusted certificate was not inconclusive: %+v", result)
	}
	config.Config.AdditionalCAPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	config.Config.TrustOnlyCustomRoots = true
	result = httpscheck.NewService().Discover(context.Background(), config)
	if len(result.Observations) != 1 || result.Observations[0].Outcome != httpscheck.DiscoveryAccepted {
		t.Fatalf("custom CA was not honored: %+v", result)
	}
	config.Config.AdditionalCAPEM = nil
	config.Config.TrustOnlyCustomRoots = true
	result = httpscheck.NewService().Discover(context.Background(), config)
	if len(result.Observations) != 0 || result.Stopped == "" {
		t.Fatalf("missing CA was not reported: %+v", result)
	}

	config.Config = httpscheck.Config{URL: server.URL, SkipVerification: true, TLS: httpscheck.TLSOptions{CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}}}
	config.Versions = []uint16{tls.VersionTLS13}
	result = httpscheck.NewService().Discover(context.Background(), config)
	if len(result.Observations) != 2 ||
		result.Observations[0].Outcome != httpscheck.DiscoveryAccepted ||
		result.Observations[1].Outcome != httpscheck.DiscoveryLocalLimit ||
		!strings.Contains(result.Observations[1].Detail, "not applicable") {
		t.Fatalf("inapplicable older suite was not reported separately from the TLS 1.3 default offer: %+v", result)
	}
	config.MaxDuration = 31 * time.Second
	result = httpscheck.NewService().Discover(context.Background(), config)
	if result.Stopped == "" || len(result.Observations) != 0 {
		t.Fatalf("invalid time limit was accepted: %+v", result)
	}
}

func TestDiscoveryReportsExplicitTLS13SuiteAsLocalLimitOnGo(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()

	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config: httpscheck.Config{
			URL:              server.URL,
			SkipVerification: true,
			TLS:              httpscheck.TLSOptions{TLS13CipherSuites: []uint16{0x1301}},
		},
		Versions: []uint16{tls.VersionTLS13},
	})
	if len(result.Observations) != 1 ||
		result.Observations[0].Outcome != httpscheck.DiscoveryLocalLimit ||
		result.Observations[0].TLS13CipherSuite != 0x1301 ||
		!strings.Contains(result.Observations[0].Detail, "Go crypto/tls cannot enforce") {
		t.Fatalf("unsupported explicit TLS 1.3 suite was not retained as a local-limit observation: %+v", result)
	}
}

func TestDiscoveryContinuesWithApplicableVersionsAroundTLS13LocalLimit(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()

	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config: httpscheck.Config{
			URL:              server.URL,
			SkipVerification: true,
			TLS:              httpscheck.TLSOptions{TLS13CipherSuites: []uint16{0x1301}},
		},
		Versions: []uint16{tls.VersionTLS12, tls.VersionTLS13},
	})
	if len(result.Observations) != 3 ||
		result.Observations[0].Outcome != httpscheck.DiscoveryAccepted ||
		result.Observations[1].Outcome != httpscheck.DiscoveryLocalLimit ||
		result.Observations[1].Version != tls.VersionTLS12 ||
		result.Observations[1].TLS13CipherSuite != 0x1301 ||
		result.Observations[2].Outcome != httpscheck.DiscoveryLocalLimit ||
		result.Observations[2].Version != tls.VersionTLS13 ||
		result.Observations[2].TLS13CipherSuite != 0x1301 {
		t.Fatalf("discovery did not continue around the TLS 1.3 local limit: %+v", result)
	}
}

func TestDiscoveryPreservesURLValidationContext(t *testing.T) {
	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config:   httpscheck.Config{URL: "https://example.test:0/"},
		Versions: []uint16{tls.VersionTLS12},
	})
	if result.Stopped != "URL port must be between 1 and 65535" {
		t.Fatalf("discovery stopped with %q, want URL validation diagnostic", result.Stopped)
	}
}

func TestDiscoveryTimeLimitStopsInFlightHandshake(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err == nil {
			defer conn.Close()
			var b [1]byte
			for {
				if _, err := conn.Read(b[:]); err != nil {
					return
				}
			}
		}
	}()
	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config:   httpscheck.Config{URL: "https://" + listener.Addr().String(), SkipVerification: true},
		Versions: []uint16{tls.VersionTLS12}, MaxDuration: 100 * time.Millisecond,
	})
	listener.Close()
	<-done
	if result.Stopped == "" || len(result.Observations) != 1 || result.Observations[0].Outcome != httpscheck.DiscoveryInconclusive {
		t.Fatalf("timeout was not reported as incomplete and inconclusive: %+v", result)
	}
}
