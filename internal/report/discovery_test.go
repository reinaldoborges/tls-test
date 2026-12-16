package report_test

import (
	"crypto/tls"
	"strings"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/report"
)

func TestCancelledDiscoveryRetainsObservationsAndMasksErrors(t *testing.T) {
	config := httpscheck.DiscoveryConfig{
		Config:   httpscheck.Config{URL: "https://example.test/?input=secret"},
		Versions: []uint16{tls.VersionTLS13},
	}
	result := httpscheck.DiscoveryResult{
		Stopped: "context canceled at https://example.test/?stop=secret",
		Observations: []httpscheck.DiscoveryObservation{{
			Version: tls.VersionTLS13, Outcome: httpscheck.DiscoveryInconclusive,
			Detail: "failed https://other.test/?failure=secret",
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
	for _, s := range []string{"context canceled", "inconclusive", "not a complete inventory", "[query masked]"} {
		if !strings.Contains(got, s) {
			t.Errorf("missing %q: %s", s, got)
		}
	}
	if strings.Contains(got, "secret") {
		t.Fatalf("query leaked: %s", got)
	}
}

func TestFailedHTTPSIncludesPartialObservations(t *testing.T) {
	result := httpscheck.Result{
		TLS:     httpscheck.TLSResult{Status: httpscheck.StatusFailed, Version: "TLS 1.3"},
		Failure: &httpscheck.Failure{Stage: httpscheck.StageVerification, Message: "certificate rejected"},
	}
	got, err := report.HTTPS(httpscheck.Config{URL: "https://example.test"}, result, report.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"TLS 1.3", "failed", "verification", "certificate rejected"} {
		if !strings.Contains(got, s) {
			t.Errorf("missing %q: %s", s, got)
		}
	}
}
