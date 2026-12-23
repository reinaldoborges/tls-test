//go:build linux && cgo && openssl

package httpscheck_test

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/report"
)

func TestOpenSSLHTTP2TrustChoices(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.TLS.NegotiatedProtocol != "h2" {
			t.Errorf("unexpected protocol: %s ALPN=%q", r.Proto, r.TLS.NegotiatedProtocol)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{NextProtos: []string{"h2"}}
	server.StartTLS()
	defer server.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	for _, tc := range []struct {
		name   string
		config httpscheck.Config
		status httpscheck.Status
	}{
		{"custom only", httpscheck.Config{AdditionalCAPEM: ca, TrustOnlyCustomRoots: true}, httpscheck.StatusSucceeded},
		{"system plus custom", httpscheck.Config{AdditionalCAPEM: ca}, httpscheck.StatusSucceeded},
		{"unverified", httpscheck.Config{SkipVerification: true}, httpscheck.StatusUnverified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := tc.config
			config.Backend, config.URL = httpscheck.BackendOpenSSL, server.URL
			result := httpscheck.NewService().Run(context.Background(), config)
			if result.Failure != nil || result.TLS.ALPN != "h2" || result.HTTP.StatusCode != http.StatusNoContent ||
				result.Verification.Status != tc.status {
				t.Fatalf("HTTP/2 trust result: %+v", result)
			}
		})
	}
}

func TestOpenSSLTrustChoices(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	for _, tc := range []struct {
		name   string
		config httpscheck.Config
		status httpscheck.Status
		fail   bool
	}{
		{"custom only", httpscheck.Config{AdditionalCAPEM: ca, TrustOnlyCustomRoots: true}, httpscheck.StatusSucceeded, false},
		{"system plus custom", httpscheck.Config{AdditionalCAPEM: ca}, httpscheck.StatusSucceeded, false},
		{"unverified", httpscheck.Config{SkipVerification: true}, httpscheck.StatusUnverified, false},
		{"wrong DNS name", httpscheck.Config{AdditionalCAPEM: ca, TrustOnlyCustomRoots: true}, httpscheck.StatusFailed, true},
	} {
		for _, discovery := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: "/https", true: "/discovery"}[discovery], func(t *testing.T) {
				config := tc.config
				config.Backend = httpscheck.BackendOpenSSL
				config.URL = server.URL
				if tc.fail {
					config.URL = strings.Replace(config.URL, "127.0.0.1", "localhost", 1)
				}

				var verification httpscheck.VerificationResult
				var tlsResult httpscheck.TLSResult
				if discovery {
					result := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{Config: config, DefaultVersions: true})
					if result.Stopped != "" || len(result.Observations) != 1 {
						t.Fatalf("discovery: %+v", result)
					}
					verification, tlsResult = result.Observations[0].Verification, result.Observations[0].Actual
					if tc.status == httpscheck.StatusUnverified && !strings.Contains(strings.Join(result.Warnings, " "), "WARNING") {
						t.Fatalf("missing warning: %+v", result.Warnings)
					}
				} else {
					result := httpscheck.NewService().Run(context.Background(), config)
					if (result.Failure != nil) != tc.fail {
						t.Fatalf("HTTPS: %+v", result)
					}
					verification, tlsResult = result.Verification, result.TLS
					if tc.status == httpscheck.StatusUnverified && !strings.Contains(strings.Join(result.Warnings, " "), "WARNING") {
						t.Fatalf("missing warning: %+v", result.Warnings)
					}
				}

				if verification.Status != tc.status || len(tlsResult.PeerCertificates) == 0 ||
					(tc.status == httpscheck.StatusSucceeded && len(tlsResult.VerifiedChains) == 0) ||
					(tc.status != httpscheck.StatusSucceeded && len(tlsResult.VerifiedChains) != 0) {
					t.Fatalf("verification=%+v TLS=%+v", verification, tlsResult)
				}
			})
		}
	}
}
func TestOpenSSLCustomTrustRejectsWrongIPSAN(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("unverified peer reached HTTP handler")
	}))
	server.Listener.Close()
	server.Listener = listener
	server.StartTLS()
	defer server.Close()
	config := httpscheck.Config{Backend: httpscheck.BackendOpenSSL, URL: server.URL, TrustOnlyCustomRoots: true,
		AdditionalCAPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})}
	result := httpscheck.NewService().Run(context.Background(), config)
	if result.Failure == nil || result.Failure.Stage != httpscheck.StageVerification ||
		!strings.Contains(strings.ToLower(result.Verification.Reason), "ip address mismatch") || len(result.TLS.PeerCertificates) == 0 {
		t.Fatalf("HTTPS wrong IP: %+v", result)
	}
	discovery := httpscheck.NewService().Discover(context.Background(), httpscheck.DiscoveryConfig{Config: config, DefaultVersions: true})
	if len(discovery.Observations) != 1 || discovery.Observations[0].FailureStage != httpscheck.StageVerification ||
		!strings.Contains(strings.ToLower(discovery.Observations[0].Verification.Reason), "ip address mismatch") ||
		len(discovery.Observations[0].Actual.PeerCertificates) == 0 {
		t.Fatalf("discovery wrong IP: %+v", discovery)
	}
}
func TestOpenSSLUnverifiedExportMasksSensitiveValues(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Secret", "header-secret")
		_, _ = w.Write([]byte("body-secret"))
	}))
	defer server.Close()
	config := httpscheck.Config{Backend: httpscheck.BackendOpenSSL, URL: server.URL + "/?token=query-secret", SkipVerification: true}
	result := httpscheck.NewService().Run(context.Background(), config)
	text, err := report.HTTPS(config, result, report.Options{})
	if err != nil || result.Failure != nil || !strings.Contains(text, "unverified") || strings.Contains(text, "query-secret") ||
		strings.Contains(text, "header-secret") || strings.Contains(text, "body-secret") {
		t.Fatalf("unsafe or incomplete export: %v\n%s", err, text)
	}
	discoveryConfig := httpscheck.DiscoveryConfig{Config: config, DefaultVersions: true}
	discovery := httpscheck.NewService().Discover(context.Background(), discoveryConfig)
	text, err = report.Discovery(discoveryConfig, discovery, report.Options{})
	if err != nil || len(discovery.Observations) != 1 || !strings.Contains(text, "unverified") || strings.Contains(text, "query-secret") {
		t.Fatalf("unsafe or incomplete discovery export: %v\n%s", err, text)
	}
}
