package report_test

import (
	"net/http"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/operation"
	"github.com/reinaldoborges/tls-test/internal/report"
)

func TestUnsafeSanitizationReturnsNoReport(t *testing.T) {
	result := operation.HTTPSResult{HTTP: operation.HTTPResponse{Headers: http.Header{
		"X-One": {"TLS"}, "X-Two": {"TLSObservations"},
	}}}
	got, err := report.HTTPS(operation.HTTPSRequest{}, result, report.Options{})
	if err == nil || got != "" {
		t.Fatalf("ambiguous sanitized keys must fail closed: %q, %v", got, err)
	}
}
