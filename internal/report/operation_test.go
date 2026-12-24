package report

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/reinaldoborges/tls-test/internal/operation"
)

func TestHTTPSOperationReportRedactsSensitiveDataAndRetainsProvenance(t *testing.T) {
	request := operation.HTTPSRequest{
		URL: "https://example.test/path?secret=token", Trust: operation.TrustSystem,
		AdditionalCAPEM: []byte("private CA fixture"),
		Offer:           operation.Offer{Versions: []operation.TLSVersion{operation.TLS13}},
	}
	result := operation.HTTPSResult{
		TLS: operation.TLSHandshake{Observations: []operation.Observation{
			{Parameter: "version", Value: "TLS 1.3", State: operation.ObservationNegotiated},
		}},
		HTTP: operation.HTTPResponse{
			Status: "succeeded", StatusCode: http.StatusOK,
			Headers: http.Header{"X-Token": {"header-secret"}}, Body: []byte("response-secret"),
		},
	}
	completed := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	content, err := HTTPSOperation(request, result, OperationMetadata{Backend: "example-engine", CompletedAt: completed}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"secret=token", "header-secret", "response-secret", "private CA fixture"} {
		if strings.Contains(content, private) {
			t.Errorf("report leaked %q: %s", private, content)
		}
	}
	for _, expected := range []string{"Backend: example-engine", "2026-12-24T12:00:00Z", "TLS 1.3", "[query masked]", "[header value masked]"} {
		if !strings.Contains(content, expected) {
			t.Errorf("report omitted %q: %s", expected, content)
		}
	}
}

func TestDiscoveryOperationReportRetainsOnlyGenuineObservations(t *testing.T) {
	request := operation.DiscoveryRequest{
		HTTPS:  operation.HTTPSRequest{URL: "https://example.test/?secret=token", AdditionalCAPEM: []byte("CA fixture")},
		Offers: []operation.Offer{{Versions: []operation.TLSVersion{operation.TLS13}}},
	}
	result := operation.DiscoveryResult{
		Attempted: 1, Planned: 2, PlannedKnown: true, Stopped: "cancelled",
		Observations: []operation.DiscoveryObservation{{
			Offer:   operation.Offer{Versions: []operation.TLSVersion{operation.TLS13}},
			Outcome: operation.DiscoveryAccepted,
		}},
	}
	content, err := DiscoveryOperation(request, result, OperationMetadata{}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"accepted", "cancelled", "not a complete inventory", "[query masked]"} {
		if !strings.Contains(content, expected) {
			t.Errorf("report omitted %q: %s", expected, content)
		}
	}
	for _, private := range []string{"secret=token", "CA fixture"} {
		if strings.Contains(content, private) {
			t.Errorf("report leaked %q: %s", private, content)
		}
	}
}
