package report_test

import (
	"strings"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/report"
)

func TestKnownQueryIsMaskedEvenWhenErrorOmitsURL(t *testing.T) {
	config := httpscheck.Config{URL: "https://example.test/?token=top-secret"}
	result := httpscheck.Result{Failure: &httpscheck.Failure{Message: "request rejected: token=top-secret"}}
	output, err := report.HTTPS(config, result, report.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output, "token=top-secret") {
		t.Fatalf("query leaked in error: %s", output)
	}
}
