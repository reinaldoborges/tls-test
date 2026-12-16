package report_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/report"
)

func TestMaskLabelsSurviveOverlappingSensitiveValues(t *testing.T) {
	config := httpscheck.Config{URL: "https://example.test/?header"}
	result := httpscheck.Result{
		HTTP:    httpscheck.HTTPResult{Headers: http.Header{"X-Test": {"secret"}}},
		Failure: &httpscheck.Failure{Message: "secret"},
	}
	output, err := report.HTTPS(config, result, report.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output, "secret") || !strings.Contains(output, `"Message": "[header value masked]"`) {
		t.Fatalf("header mask was lost: %s", output)
	}
}
