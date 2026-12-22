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

func TestParseSignatureSchemesRequiresKnownUniqueNames(t *testing.T) {
	tests := []struct {
		value string
		want  []uint16
		err   string
	}{
		{value: "default"},
		{value: "rsa_pss_rsae_sha256, ed25519", want: []uint16{0x0804, 0x0807}},
		{value: "none", want: []uint16{}},
		{value: "unknown", err: "unsupported or unknown"},
		{value: "ed25519,ed25519", err: "duplicate"},
		{value: "ed25519,", err: `signature scheme ""`},
	}
	for _, test := range tests {
		got, explicit, err := ParseSignatureSchemes(test.value)
		if test.err != "" {
			if err == nil || !strings.Contains(err.Error(), test.err) {
				t.Fatalf("ParseSignatureSchemes(%q) error = %v; want %q", test.value, err, test.err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ParseSignatureSchemes(%q): %v", test.value, err)
		}
		if len(got) != len(test.want) {
			t.Fatalf("ParseSignatureSchemes(%q) = %v; want %v", test.value, got, test.want)
		}
		for i := range got {
			if got[i] != test.want[i] {
				t.Fatalf("ParseSignatureSchemes(%q) = %v; want %v", test.value, got, test.want)
			}
		}
		if explicit != (test.value != "default") {
			t.Fatalf("ParseSignatureSchemes(%q) explicit = %t", test.value, explicit)
		}
	}
}

func TestExplicitSignatureSchemesAreRetainedButInactiveForTLS11(t *testing.T) {
	options := TLSOptions{
		MinVersion: tls.VersionTLS11, MaxVersion: tls.VersionTLS11,
		AllowLegacy: true, SignatureSchemes: []uint16{0x0808},
	}
	if err := options.validateSignatureSchemes(tls.VersionTLS11); err != nil {
		t.Fatalf("inactive signature selection should be retained: %v", err)
	}
}

func TestActiveSignatureSelectionRejectsEmptyUnknownAndDuplicateIDs(t *testing.T) {
	tests := []struct {
		name    string
		schemes []uint16
		want    string
	}{
		{name: "empty", schemes: []uint16{}, want: "select at least one"},
		{name: "unknown", schemes: []uint16{0xffff}, want: "unsupported"},
		{name: "Go unsupported", schemes: []uint16{0x0808}, want: "unsupported by the Go"},
		{name: "duplicate", schemes: []uint16{0x0807, 0x0807}, want: "duplicate"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := (TLSOptions{SignatureSchemes: test.schemes}).validateSignatureSchemes(tls.VersionTLS13)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("validation error = %v; want %q", err, test.want)
			}
		})
	}
}

func TestSignatureSchemeDiscoveryStopsAsLocalLimitation(t *testing.T) {
	connections := 0
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections++
		}
	}
	server.StartTLS()
	defer server.Close()

	result := NewService().Discover(context.Background(), DiscoveryConfig{
		Config:   Config{URL: server.URL, TLS: TLSOptions{SignatureSchemes: []uint16{0x0807}}},
		Versions: []uint16{tls.VersionTLS13},
	})
	if !strings.Contains(result.Stopped, "local limitation") || !strings.Contains(result.Stopped, "Go") {
		t.Fatalf("explicit signature discovery should stop as a local limitation: %+v", result)
	}
	if len(result.Observations) != 0 || connections != 0 {
		t.Fatalf("unsupported selection attempted network work: %+v; connections=%d", result, connections)
	}
}
