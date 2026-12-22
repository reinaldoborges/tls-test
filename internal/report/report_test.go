package report_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/report"
)

func TestHTTPSMasksQueriesAndHeadersInErrors(t *testing.T) {
	cfg := httpscheck.Config{URL: "https://example.test/a?token=secret"}
	result := httpscheck.Result{
		HTTP: httpscheck.HTTPResult{Status: httpscheck.StatusRedirect, Headers: http.Header{
			"Location":   {"https://other.test/?key=private"},
			"Set-Cookie": {"session=hidden"},
		}},
		Failure: &httpscheck.Failure{Stage: httpscheck.StageHTTP, Message: "redirect https://other.test/?key=private session=hidden"},
	}

	output, err := report.HTTPS(cfg, result, report.Options{})
	if err != nil {
		t.Fatal(err)
	}

	for _, secret := range []string{"token=secret", "key=private", "session=hidden"} {
		if strings.Contains(output, secret) {
			t.Fatalf("report leaked %q: %s", secret, output)
		}
	}

	if !strings.Contains(output, "[query masked]") || !strings.Contains(output, "[header value masked]") || !strings.Contains(output, "redirect") {
		t.Fatalf("missing masks or outcome: %s", output)
	}
}

func TestHTTPSExportStartsWithOutcomeSummaryAndUnverifiedWarning(t *testing.T) {
	result := httpscheck.Result{
		Verification: httpscheck.VerificationResult{Status: httpscheck.StatusUnverified},
		Failure:      &httpscheck.Failure{Stage: httpscheck.StageTLS, Message: "fixture failure"},
	}
	output, err := report.HTTPS(httpscheck.Config{URL: "https://example.test", SkipVerification: true}, result, report.Options{})
	if err != nil {
		t.Fatal(err)
	}
	summary := strings.Index(output, "## Outcome summary")
	details := strings.Index(output, "## Outcome and observations")
	inputs := strings.Index(output, "## Inputs")
	if summary < 0 || details < summary || inputs < details {
		t.Fatalf("report must present summary, outcome details, then inputs: %s", output)
	}
	if !strings.Contains(output[:details], "WARNING: UNVERIFIED") {
		t.Fatalf("unverified result was not prominent in the summary: %s", output)
	}
}

func TestHTTPSExportIncludesRequestedTLS13CipherSuites(t *testing.T) {
	output, err := report.HTTPS(httpscheck.Config{
		URL: "https://example.test/",
		TLS: httpscheck.TLSOptions{TLS13CipherSuites: []uint16{0x1301, 0x1303}},
	}, httpscheck.Result{}, report.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output, `"TLS13CipherSuites": [`) ||
		!strings.Contains(output, "4865") || !strings.Contains(output, "4867") {
		t.Fatalf("report omitted the exact TLS 1.3 suite selection: %s", output)
	}
}
