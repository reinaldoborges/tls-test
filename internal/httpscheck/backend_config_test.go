package httpscheck

import (
	"crypto/tls"
	"strings"
	"testing"
)

func TestOpenSSLExplicitPQCSelectionsAreReportedAsUnavailable(t *testing.T) {
	tests := []struct {
		name string
		tls  TLSOptions
		want string
	}{
		{
			name: "hybrid ML-KEM key exchange",
			tls:  TLSOptions{Groups: []tls.CurveID{tls.X25519MLKEM768}},
			want: "key-exchange group",
		},
		{
			name: "pure ML-KEM key exchange",
			tls:  TLSOptions{Groups: []tls.CurveID{tls.MLKEM1024}},
			want: "key-exchange group",
		},
		{
			name: "ML-DSA handshake signature",
			tls:  TLSOptions{SignatureSchemes: []uint16{0x0905}},
			want: "signature-scheme",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateOpenSSLDiscoveryConfig(DiscoveryConfig{
				Config:          Config{TLS: tt.tls},
				DefaultVersions: true,
			})
			if err == nil || !strings.Contains(err.Error(), tt.want) || !strings.Contains(err.Error(), "no fallback to Go") {
				t.Fatalf("OpenSSL limitation was not explicit: %v", err)
			}
		})
	}
}

func TestOpenSSLDefaultOfferRemainsAvailable(t *testing.T) {
	if err := ValidateOpenSSLDiscoveryConfig(DiscoveryConfig{
		Config:          Config{},
		DefaultVersions: true,
	}); err != nil {
		t.Fatalf("default offer should remain available: %v", err)
	}

}

func TestOpenSSLTLS13SuiteValidationReportsUnsupportedActiveSelection(t *testing.T) {
	options := TLSOptions{TLS13CipherSuites: []uint16{tls.TLS_AES_128_GCM_SHA256}}
	if err := options.ValidateTLS13CipherSuites(BackendOpenSSL, []uint16{tls.VersionTLS13}); err == nil ||
		!strings.Contains(err.Error(), "OpenSSL") {
		t.Fatalf("active selection was not rejected: %v", err)
	}
	if err := options.ValidateTLS13CipherSuites(BackendOpenSSL, []uint16{tls.VersionTLS12}); err != nil {
		t.Fatalf("inactive selection was rejected: %v", err)
	}
}
