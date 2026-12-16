package report_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/report"
)

func TestIndependentPrivacyOptions(t *testing.T) {
	cfg := httpscheck.Config{URL: "https://example.test/?input=secret"}
	result := httpscheck.Result{
		HTTP:    httpscheck.HTTPResult{Headers: http.Header{"Location": {"https://next.test/?header=secret"}}},
		Failure: &httpscheck.Failure{Message: "failed https://error.test/?error=secret"},
	}
	for _, tc := range []struct {
		name    string
		options report.Options
		want    []string
		absent  []string
	}{
		{"headers only", report.Options{FullHeaders: true}, []string{"header=secret", "may contain URL queries", "[query masked]"}, []string{"input=secret", "error=secret"}},
		{"queries only", report.Options{FullQueries: true}, []string{"input=secret", "error=secret", "[header value masked]"}, []string{"header=secret"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := report.HTTPS(cfg, result, tc.options)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range tc.want {
				if !strings.Contains(got, s) {
					t.Errorf("missing %q: %s", s, got)
				}
			}
			for _, s := range tc.absent {
				if strings.Contains(got, s) {
					t.Errorf("leaked %q: %s", s, got)
				}
			}
		})
	}
}
