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
