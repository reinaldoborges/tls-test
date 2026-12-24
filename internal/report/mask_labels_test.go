package report_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/operation"
	"github.com/reinaldoborges/tls-test/internal/report"
)

func TestMaskLabelsSurviveOverlappingSensitiveValues(t *testing.T) {
	config := operation.HTTPSRequest{URL: "https://example.test/?header"}
	result := operation.HTTPSResult{
		HTTP:    operation.HTTPResponse{Headers: http.Header{"X-Test": {"secret"}}},
		Failure: &operation.Failure{Message: "secret"},
	}
	output, err := report.HTTPS(config, result, report.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output, "secret") || !strings.Contains(output, `"Message": "[header value masked]"`) {
		t.Fatalf("header mask was lost: %s", output)
	}
}
