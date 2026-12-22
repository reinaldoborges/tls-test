package httpscheck_test

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"reflect"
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

func TestDefaultVersionDiscoveryDoesNotClaimOlderSuiteOnTLS13(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("discovery sent an HTTP request")
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		DefaultVersions: true,
		Config: httpscheck.Config{URL: server.URL, SkipVerification: true, TLS: httpscheck.TLSOptions{
			CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		}},
	})
	if result.Stopped != "" || len(result.Observations) != 1 ||
		result.Observations[0].Outcome != httpscheck.DiscoveryInconclusive {
		t.Fatalf("older suite was not tested when TLS 1.3 negotiated: %+v", result)
	}
}

func TestExplicitCipherOffersForHTTPSAndDiscovery(t *testing.T) {
	hellos := make(chan []uint16, 3)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			hellos <- append([]uint16(nil), hello.CipherSuites...)
			return nil, nil
		}}
	server.StartTLS()
	defer server.Close()
	suites := []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384}
	config := httpscheck.Config{URL: server.URL, SkipVerification: true,
		TLS: httpscheck.TLSOptions{Versions: []uint16{tls.VersionTLS12}, CipherSuites: suites}}
	result := httpscheck.NewService().Run(context.Background(), config)
	if result.Failure != nil {
		t.Fatal(result.Failure)
	}
	got := <-hellos
	if len(got) != 2 || !(reflect.DeepEqual(got, suites) || reflect.DeepEqual(got, []uint16{suites[1], suites[0]})) {
		t.Fatalf("HTTPS suite offer = %v", got)
	}
	discovery := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config: config, Versions: []uint16{tls.VersionTLS12},
	})
	if discovery.Stopped != "" || len(discovery.Observations) != 2 {
		t.Fatalf("discovery = %+v", discovery)
	}
	for _, suite := range suites {
		if got := <-hellos; !reflect.DeepEqual(got, []uint16{suite}) {
			t.Fatalf("discovery suite offer = %v; want %v", got, suite)
		}
	}
}

func TestDiscoveryRejectsInvalidCipherBeforeNetworking(t *testing.T) {
	hellos := make(chan struct{}, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		hellos <- struct{}{}
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()
	result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config: httpscheck.Config{URL: server.URL, SkipVerification: true, TLS: httpscheck.TLSOptions{
			CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, 0xffff},
		}},
		Versions: []uint16{tls.VersionTLS12},
	})
	if result.Stopped == "" {
		t.Fatalf("invalid suite should stop discovery before networking: %+v", result)
	}
	select {
	case <-hellos:
		t.Fatal("invalid configuration reached the peer")
	default:
	}
}
