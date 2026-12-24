package report_test

import (
	"strings"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/operation"
	"github.com/reinaldoborges/tls-test/internal/report"
)

func TestKnownQueryIsMaskedEvenWhenErrorOmitsURL(t *testing.T) {
	config := operation.HTTPSRequest{URL: "https://example.test/?token=top-secret"}
	result := operation.HTTPSResult{Failure: &operation.Failure{Message: "request rejected: token=top-secret"}}
	output, err := report.HTTPS(config, result, report.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output, "token=top-secret") {
		t.Fatalf("query leaked in error: %s", output)
	}
}
