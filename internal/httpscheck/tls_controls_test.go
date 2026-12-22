package httpscheck

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTLSVersionRangeControlsNegotiation(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()

	config := Config{URL: server.URL, AdditionalCAPEM: serverCertificatePEM(t, server)}
	config.TLS.MinVersion = tls.VersionTLS13
	result := NewService().Run(context.Background(), config)
	if result.Failure == nil || result.Failure.Stage != StageTLS {
		t.Fatalf("TLS 1.3-only request must not fall back to TLS 1.2: %+v", result)
	}

	config.TLS.MinVersion = tls.VersionTLS12
	config.TLS.MaxVersion = tls.VersionTLS12
	result = NewService().Run(context.Background(), config)
	if result.Failure != nil || result.TLS.Version != "TLS 1.2" {
		t.Fatalf("TLS 1.2 request: %+v", result)
	}
}

func TestTLSOptionsValidationAndWarnings(t *testing.T) {
	tests := []struct {
		name    string
		options TLSOptions
		failure string
		warning string
	}{
		{"reversed", TLSOptions{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS12}, "range", ""},
		{"SSL unsupported", TLSOptions{MinVersion: tls.VersionSSL30}, "SSL", ""},
		{"legacy requires opt-in", TLSOptions{MinVersion: tls.VersionTLS10}, "opt-in", ""},
		{"legacy warning", TLSOptions{MinVersion: tls.VersionTLS11, AllowLegacy: true}, "", "TLS 1.1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := NewService().Run(context.Background(), Config{URL: "https://127.0.0.1:1", TLS: tt.options})
			if tt.failure != "" && (result.Failure == nil || result.Failure.Stage != StageInput || !strings.Contains(result.Failure.Message, tt.failure)) {
				t.Fatalf("expected input error containing %q: %+v", tt.failure, result)
			}
			if tt.failure == "" && result.Failure != nil && result.Failure.Stage == StageInput {
				t.Fatalf("unexpected input error: %+v", result.Failure)
			}
			if tt.warning != "" && !strings.Contains(strings.Join(result.Warnings, " "), tt.warning) {
				t.Fatalf("expected warning containing %q: %+v", tt.warning, result)
			}
		})
	}
}

func TestCipherSelectionValidation(t *testing.T) {
	tests := []struct {
		name    string
		options TLSOptions
		failure string
		warning string
	}{
		{"empty older suites", TLSOptions{CipherSuites: []uint16{}}, "empty", ""},
		{"empty TLS 1.3 only", TLSOptions{MinVersion: tls.VersionTLS13, CipherSuites: []uint16{}}, "", ""},
		{"unknown suite", TLSOptions{CipherSuites: []uint16{0xffff}}, "unavailable", ""},
		{"TLS 1.3 suite", TLSOptions{CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256}}, "TLS 1.3", ""},
		{"incompatible suite", TLSOptions{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11, AllowLegacy: true, CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}}, "incompatible", ""},
		{"insecure needs opt-in", TLSOptions{CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA}}, "opt-in", ""},
		{"old insecure flag is not legacy opt-in", TLSOptions{CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA}, AllowInsecureCiphers: true}, "opt-in", ""},
		{"insecure warning", TLSOptions{CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA}, AllowLegacy: true}, "", "insecure"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := NewService().Run(context.Background(), Config{URL: "https://127.0.0.1:1", TLS: tt.options})
			if tt.failure != "" && (result.Failure == nil || result.Failure.Stage != StageInput || !strings.Contains(result.Failure.Message, tt.failure)) {
				t.Fatalf("expected input error containing %q: %+v", tt.failure, result)
			}
			if tt.failure == "" && result.Failure != nil && result.Failure.Stage == StageInput {
				t.Fatalf("unexpected input error: %+v", result.Failure)
			}
			if tt.warning != "" && !strings.Contains(strings.Join(result.Warnings, " "), tt.warning) {
				t.Fatalf("expected warning containing %q: %+v", tt.warning, result)
			}
		})
	}
}

func TestExplicitSignatureSchemesAreRejectedBeforeNetworkingWhenGoCannotConstrainThem(t *testing.T) {
	connections := 0
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections++
		}
	}
	server.StartTLS()
	defer server.Close()

	result := NewService().Run(context.Background(), Config{
		URL: server.URL,
		TLS: TLSOptions{SignatureSchemes: []uint16{0x0401, 0x0807}},
	})
	if result.Failure == nil || result.Failure.Stage != StageInput ||
		!strings.Contains(result.Failure.Message, "signature scheme") ||
		!strings.Contains(result.Failure.Message, "Go") {
		t.Fatalf("explicit signature selection should be rejected as a local input limitation: %+v failure=%+v", result, result.Failure)
	}
	if connections != 0 {
		t.Fatalf("unsupported explicit signatures opened %d connections", connections)
	}
}

func TestCipherRestrictionsAreNotRelaxed(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	}
	server.StartTLS()
	defer server.Close()
	config := Config{URL: server.URL, AdditionalCAPEM: serverCertificatePEM(t, server), TLS: TLSOptions{
		MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384},
	}}
	result := NewService().Run(context.Background(), config)
	if result.Failure == nil || result.Failure.Stage != StageTLS {
		t.Fatalf("disjoint suite must fail the handshake: %+v", result)
	}
	config.TLS.CipherSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}
	result = NewService().Run(context.Background(), config)
	if result.Failure != nil || result.TLS.CipherSuite != "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" {
		t.Fatalf("matching cipher suite: %+v", result)
	}
}

func TestLegacyVersionRequiresOptInAndNegotiates(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA},
	}
	server.StartTLS()
	defer server.Close()
	config := Config{URL: server.URL, AdditionalCAPEM: serverCertificatePEM(t, server), TLS: TLSOptions{
		MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA},
	}}
	result := NewService().Run(context.Background(), config)
	if result.Failure == nil || result.Failure.Stage != StageInput {
		t.Fatalf("legacy version without opt-in: %+v", result)
	}
	config.TLS.AllowLegacy = true
	result = NewService().Run(context.Background(), config)
	if result.Failure != nil || result.TLS.Version != "TLS 1.0" || !strings.Contains(strings.Join(result.Warnings, " "), "TLS 1.0") {
		t.Fatalf("legacy version with opt-in: %+v", result)
	}
}

func TestTLS13NegotiatesWithNoOlderSuitesOrRestrictedOlderSuites(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	for _, options := range []TLSOptions{
		{MinVersion: tls.VersionTLS13, CipherSuites: []uint16{}},
		{CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}},
		{
			MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256},
			Groups:       []tls.CurveID{tls.X25519},
		},
	} {
		result := NewService().Run(context.Background(), Config{URL: server.URL, AdditionalCAPEM: serverCertificatePEM(t, server), TLS: options})
		if result.Failure != nil || result.TLS.Version != "TLS 1.3" {
			t.Fatalf("TLS 1.3 should not be constrained by older suites: %+v", result)
		}

	}
}

func TestTLS13IgnoresInactiveUnknownOlderCipher(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	config := Config{URL: server.URL, AdditionalCAPEM: serverCertificatePEM(t, server), TLS: TLSOptions{
		MinVersion: tls.VersionTLS13, CipherSuites: []uint16{0xffff},
	}}
	result := NewService().Run(context.Background(), config)
	if result.Failure != nil || result.TLS.Version != "TLS 1.3" {
		t.Fatalf("inactive suite affected TLS 1.3: %+v", result)
	}
}

func TestInsecureCipherOptInNegotiatesWithWarning(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA},
	}
	server.StartTLS()
	defer server.Close()
	config := Config{URL: server.URL, AdditionalCAPEM: serverCertificatePEM(t, server), TLS: TLSOptions{
		MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA},
		AllowLegacy: true,
	}}
	result := NewService().Run(context.Background(), config)
	if result.Failure != nil || result.TLS.CipherSuite != "TLS_RSA_WITH_RC4_128_SHA" ||
		!strings.Contains(strings.Join(result.Warnings, " "), "insecure") {
		t.Fatalf("insecure cipher negotiation: %+v", result)
	}
}

func TestHTTPSRejectsExplicitTLS13CipherSuiteBeforeNetworking(t *testing.T) {
	requests := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests++
	}))
	defer server.Close()

	result := NewService().Run(context.Background(), Config{
		URL:              server.URL,
		SkipVerification: true,
		TLS: TLSOptions{
			MinVersion:        tls.VersionTLS13,
			MaxVersion:        tls.VersionTLS13,
			TLS13CipherSuites: []uint16{0x1301},
		},
	})
	if result.Failure == nil || result.Failure.Stage != StageInput ||
		!strings.Contains(result.Failure.Message, "Go crypto/tls cannot enforce") {
		t.Fatalf("explicit TLS 1.3 suite was not rejected as input: %+v", result)
	}
	if requests != 0 {
		t.Fatalf("unsupported explicit TLS 1.3 suite sent %d HTTP requests", requests)
	}
}
