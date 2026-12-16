package report_test

import (
	"net/http"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/report"
)

func TestUnsafeSanitizationReturnsNoReport(t *testing.T) {
	result := httpscheck.Result{HTTP: httpscheck.HTTPResult{Headers: http.Header{
		"X-One": {"URL"}, "X-Two": {"TLS"},
	}}}
	got, err := report.HTTPS(httpscheck.Config{}, result, report.Options{})
	if err == nil || got != "" {
		t.Fatalf("ambiguous sanitized keys must fail closed: %q, %v", got, err)
	}
}
