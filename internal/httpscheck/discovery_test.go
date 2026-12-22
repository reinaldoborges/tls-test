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

func TestDiscoveryRetainsPartialTLSObservationsOnVerificationFailure(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("discovery sent an HTTP request")
	}))
	defer server.Close()

	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config:   httpscheck.Config{URL: server.URL},
		Versions: []uint16{tls.VersionTLS13}, MaxAttempts: 1,
	})
	if len(result.Observations) != 1 {
		t.Fatalf("expected one handshake observation: %+v", result)
	}
	observation := result.Observations[0]
	if observation.FailureStage != httpscheck.StageVerification ||
		observation.Actual.Status != httpscheck.StatusFailed ||
		observation.Actual.VersionObservation.State != httpscheck.ObservationObserved ||
		observation.Actual.CipherSuiteObservation.State != httpscheck.ObservationObserved {
		t.Fatalf("verification failure lost partial handshake observations: %+v", observation)
	}
	if observation.Actual.Resumption.State != httpscheck.ObservationUnobserved {
		t.Fatalf("failed handshake incorrectly reported resumption: %+v", observation.Actual.Resumption)
	}
	if observation.Actual.CipherAlgorithm.State != httpscheck.ObservationObserved ||
		observation.Actual.SuiteHash.State != httpscheck.ObservationObserved {
		t.Fatalf("verification failure lost unconfirmed cipher details: %+v", observation.Actual)
	}
	if observation.Verification.Status != httpscheck.StatusFailed || observation.Verification.Reason == "" ||
		len(observation.Actual.PeerCertificates) == 0 || len(observation.Actual.VerifiedChains) != 0 {
		t.Fatalf("verification failure lost reason or peer: %+v", observation)
	}
}

func TestDiscoveryReportsVerifiedAndUnverifiedCertificates(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("discovery sent an HTTP request")
	}))
	defer server.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	for _, tt := range []struct {
		name   string
		config httpscheck.Config
		status httpscheck.Status
		chain  httpscheck.ObservationState
	}{
		{"custom trust", httpscheck.Config{URL: server.URL, AdditionalCAPEM: ca, TrustOnlyCustomRoots: true}, httpscheck.StatusSucceeded, httpscheck.ObservationPresent},
		{"verification disabled", httpscheck.Config{URL: server.URL, SkipVerification: true}, httpscheck.StatusUnverified, httpscheck.ObservationInapplicable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
				Config: tt.config, Versions: []uint16{tls.VersionTLS13}, MaxAttempts: 1,
			})
			if len(result.Observations) != 1 {
				t.Fatalf("observations: %+v", result)
			}
			got := result.Observations[0]
			if got.Verification.Status != tt.status || len(got.Actual.PeerCertificates) == 0 ||
				got.Actual.PeerCertificatesObservation.State != httpscheck.ObservationPresent ||
				got.Actual.VerifiedChainsObservation.State != tt.chain || got.Actual.RevocationChecked {
				t.Fatalf("certificate observation: %+v", got)
			}
		})
	}
}

func TestDiscoveryReportsSelectedCombinationsAndLimits(t *testing.T) {
	peer := make(chan tls.ConnectionState, 4)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("discovery sent an HTTP request")
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		CipherSuites:     []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		CurvePreferences: []tls.CurveID{tls.CurveP256},
		VerifyConnection: func(state tls.ConnectionState) error {
			peer <- state
			return nil
		},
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
	state := <-peer
	if state.CipherSuite != tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 || state.CurveID != tls.CurveP256 ||
		got.Actual.CipherAlgorithm.Value != "AES" || got.Actual.CipherKeyLength.Value != "128 bits" ||
		got.Actual.CipherMode.Value != "GCM (AEAD)" || got.Actual.SuiteHash.Value != "SHA-256 (TLS 1.2 PRF)" ||
		got.Actual.GroupDetails.Value != "P-256 (256-bit curve)" {
		t.Fatalf("peer state %+v and discovery details %+v differ", state, got.Actual)
	}
	config.MaxAttempts = 2
	result = httpscheck.NewService().Discover(context.Background(), config)
	if len(result.Observations) != 2 || result.Observations[1].Outcome == httpscheck.DiscoveryAccepted {
		t.Fatalf("unmatched group was accepted: %+v", result)
	}
}

func TestDiscoverySummaryCountsUnattemptedCombinations(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config: httpscheck.Config{URL: server.URL, SkipVerification: true, TLS: httpscheck.TLSOptions{
			Groups: []tls.CurveID{tls.CurveP256, tls.CurveP384},
		}},
		Versions: []uint16{tls.VersionTLS12}, MaxAttempts: 1,
	})
	if result.Attempted != 1 || result.Unattempted != 1 || result.Elapsed <= 0 ||
		len(result.UnattemptedCombinations) != 1 ||
		result.UnattemptedCombinations[0].Group != tls.CurveP384 ||
		result.UnattemptedCombinations[0].Outcome != httpscheck.DiscoveryUnattempted ||
		result.Stopped == "" {
		t.Fatalf("inaccurate discovery summary: %+v", result)
	}
	if actual := result.UnattemptedCombinations[0].Actual; actual.CipherAlgorithm.State != httpscheck.ObservationUnobserved ||
		actual.GroupDetails.State != httpscheck.ObservationUnobserved {
		t.Fatalf("unattempted combination must not imply observations: %+v", actual)
	}
}

func TestDiscoveryEnforcesMaximumNetworkHandshakes(t *testing.T) {
	var handshakes atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("discovery sent an HTTP request")
	}))
	server.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		handshakes.Add(1)
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()
	versions := make([]uint16, 33)
	for i := range versions {
		versions[i] = tls.VersionTLS12
	}
	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config: httpscheck.Config{URL: server.URL, SkipVerification: true}, Versions: versions,
	})
	if handshakes.Load() != 32 || result.Attempted != 32 || result.Unattempted != 1 || result.Stopped == "" {
		t.Fatalf("handshake bound was not enforced: %d, %+v", handshakes.Load(), result)
	}
}

func TestDiscoveryReportsProgress(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	var progress []httpscheck.DiscoveryProgress
	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config: httpscheck.Config{URL: server.URL, SkipVerification: true, TLS: httpscheck.TLSOptions{
			Groups: []tls.CurveID{tls.CurveP256, tls.CurveP384},
		}},
		Versions: []uint16{tls.VersionTLS12},
		Progress: func(p httpscheck.DiscoveryProgress) { progress = append(progress, p) },
	})
	if len(progress) != 2 || progress[0].Completed != 1 || progress[0].Planned != 2 ||
		progress[1].Attempted != 2 || progress[1].Completed != 2 || result.Attempted != 2 {
		t.Fatalf("unexpected progress: %+v; result: %+v", progress, result)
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
		result.Observations[1].Outcome != httpscheck.DiscoveryInapplicable ||
		!strings.Contains(result.Observations[1].Detail, "not applicable") {
		t.Fatalf("inapplicable older suite was not reported separately from the TLS 1.3 default offer: %+v", result)
	}
	if result.Observations[1].Actual.CipherAlgorithm.State != httpscheck.ObservationUnobserved ||
		result.Observations[1].Actual.GroupDetails.State != httpscheck.ObservationUnobserved {
		t.Fatalf("inactive suite must not imply observations: %+v", result.Observations[1])
	}
	config.MaxDuration = 31 * time.Second
	result = httpscheck.NewService().Discover(context.Background(), config)
	if result.Stopped == "" || len(result.Observations) != 0 {
		t.Fatalf("invalid time limit was accepted: %+v", result)
	}
}

func TestDiscoveryRetainsUntrustedPeerCertificate(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config: httpscheck.Config{URL: server.URL}, Versions: []uint16{tls.VersionTLS12},
	})
	if len(result.Observations) != 1 {
		t.Fatalf("missing observation: %+v", result)
	}
	observation := result.Observations[0]
	if observation.Outcome != httpscheck.DiscoveryInconclusive ||
		len(observation.Actual.PeerCertificates) == 0 ||
		observation.Verification.Status != httpscheck.StatusFailed ||
		observation.FailureStage != httpscheck.StageVerification {
		t.Fatalf("verification failure lost the presented certificate or status: %+v", observation)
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

func TestDiscoveryLocalLimitDoesNotConsumeHandshakeBudget(t *testing.T) {
	var handshakes atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("discovery sent an HTTP request")
	}))
	server.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		handshakes.Add(1)
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()
	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config: httpscheck.Config{URL: server.URL, SkipVerification: true, TLS: httpscheck.TLSOptions{
			TLS13CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384},
		}},
		Versions: []uint16{tls.VersionTLS13, tls.VersionTLS12}, MaxAttempts: 1,
	})
	if handshakes.Load() != 1 {
		t.Fatalf("local limits consumed the handshake budget: handshakes=%d result=%+v", handshakes.Load(), result)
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
		result.Observations[1].Outcome != httpscheck.DiscoveryInapplicable ||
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

func TestDiscoveryHandshakeTimesOutBeforeOverallLimit(t *testing.T) {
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
			var b [1024]byte
			for {
				if _, err := conn.Read(b[:]); err != nil {
					return
				}
			}
		}
	}()
	start := time.Now()
	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config:   httpscheck.Config{URL: "https://" + listener.Addr().String(), SkipVerification: true},
		Versions: []uint16{tls.VersionTLS12}, MaxDuration: 10 * time.Second,
	})
	listener.Close()
	<-done
	elapsed := time.Since(start)
	if elapsed < 4*time.Second || elapsed > 9*time.Second || result.Stopped != "" ||
		len(result.Observations) != 1 || result.Observations[0].Outcome != httpscheck.DiscoveryInconclusive {
		t.Fatalf("per-handshake timeout not enforced after %s: %+v", elapsed, result)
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
