package report_test

import (
	"strings"
	"testing"
	"time"

	"github.com/reinaldoborges/tls-test/internal/operation"
	"github.com/reinaldoborges/tls-test/internal/report"
)

func TestCancelledDiscoveryRetainsObservationsAndMasksErrors(t *testing.T) {
	config := operation.DiscoveryRequest{
		HTTPS:  operation.HTTPSRequest{URL: "https://example.test/?input=secret"},
		Offers: []operation.Offer{{Versions: []operation.TLSVersion{operation.TLS13}}},
	}
	result := operation.DiscoveryResult{
		Attempted: 1, Elapsed: time.Second,
		Stopped: "context canceled at https://example.test/?stop=secret",
		Observations: []operation.DiscoveryObservation{{
			Version: operation.TLS13, Outcome: operation.DiscoveryInconclusive,
			Detail: "failed https://other.test/?failure=secret",
			Actual: operation.TLSHandshake{
				CipherAlgorithm: operation.ObservedValue{State: operation.ObservationObserved, Value: "AES", Available: true},
				SuiteHash:       operation.ObservedValue{State: operation.ObservationObserved, Value: "SHA-256 (TLS 1.3 HKDF and transcript)", Available: true},
				GroupDetails:    operation.ObservedValue{State: operation.ObservationObserved, Value: "X25519 (255-bit field); ML-KEM-768 (parameter set)", Available: true},
			},
		}},
	}
	got, err := report.Discovery(config, result, report.Options{})
	if err != nil {
		t.Fatal(err)
	}
	summary := strings.Index(got, "## Outcome summary")
	details := strings.Index(got, "## Outcome and observations")
	if summary < 0 || details < summary ||
		!strings.Contains(got[:details], "cancelled") ||
		!strings.Contains(got[:details], "Partial results retained") {
		t.Fatalf("cancelled partial report must lead with its outcome summary: %s", got)
	}
	for _, s := range []string{"context canceled", "inconclusive", "not a complete inventory", "[query masked]",
		`"CipherAlgorithm"`, "SHA-256 (TLS 1.3 HKDF and transcript)",
		"X25519 (255-bit field); ML-KEM-768 (parameter set)", `"State": "observed"`} {
		if !strings.Contains(got, s) {
			t.Errorf("missing %q: %s", s, got)
		}
	}
	if strings.Contains(got, "secret") {
		t.Fatalf("query leaked: %s", got)
	}
}

func TestDiscoverySummaryShowsCountsAndDuration(t *testing.T) {
	result := operation.DiscoveryResult{Attempted: 2, Planned: 4, PlannedKnown: true, Unattempted: 1, Elapsed: time.Second,
		Observations: []operation.DiscoveryObservation{
			{Outcome: operation.DiscoveryAccepted}, {Outcome: operation.DiscoveryInapplicable},
			{Outcome: operation.DiscoveryRejected},
		}}
	got, err := report.Discovery(operation.DiscoveryRequest{}, result, report.Options{})
	if err != nil {
		t.Fatal(err)
	}
	summary := strings.Split(got, "## Outcome and observations")[0]
	for _, value := range []string{"2 handshakes", "1 unattempted", "1s"} {
		if !strings.Contains(summary, value) {
			t.Errorf("summary missing %q: %s", value, summary)
		}
	}
}

func TestFailedHTTPSIncludesPartialObservations(t *testing.T) {
	result := operation.HTTPSResult{
		TLS:     operation.TLSHandshake{Status: operation.StatusFailed, Version: "TLS 1.3"},
		Failure: &operation.Failure{Stage: operation.FailureVerification, Message: "certificate rejected"},
	}
	got, err := report.HTTPS(operation.HTTPSRequest{URL: "https://example.test"}, result, report.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"TLS 1.3", "failed", "verification", "certificate rejected"} {
		if !strings.Contains(got, s) {
			t.Errorf("missing %q: %s", s, got)
		}
	}
}
