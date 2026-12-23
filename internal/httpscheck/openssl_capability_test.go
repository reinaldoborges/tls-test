//go:build !linux || !cgo || !openssl

package httpscheck_test

import (
	"context"
	"strings"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func TestOpenSSLCapabilityFailureExplainsBlockers(t *testing.T) {
	config := httpscheck.Config{Backend: httpscheck.BackendOpenSSL, URL: "https://127.0.0.1:1"}
	service := httpscheck.NewService()
	diagnostic := httpscheck.ValidateBackend(config.Backend)
	if diagnostic == nil {
		t.Fatal("unvalidated OpenSSL backend was reported available")
	}
	for _, want := range []string{"native OpenSSL integration was not built", "runtime identity", "peer-signature-name", "no fallback"} {
		if !strings.Contains(diagnostic.Error(), want) {
			t.Errorf("diagnostic %q does not contain %q", diagnostic, want)
		}
	}
	run := service.Run(context.Background(), config)
	discovery := service.Discover(context.Background(), httpscheck.DiscoveryConfig{
		Config: config, DefaultVersions: true,
	})
	if run.Failure == nil || run.Failure.Message != diagnostic.Error() || run.Failure.Stage != httpscheck.StageInput ||
		run.Backend != httpscheck.BackendOpenSSL || run.TLS.Status != httpscheck.StatusNotAttempted ||
		discovery.Backend != httpscheck.BackendOpenSSL || discovery.Stopped != diagnostic.Error() ||
		discovery.Attempted != 0 || len(discovery.Observations) != 0 {
		t.Fatalf("backend gate not preserved by both operations: HTTPS=%+v discovery=%+v", run, discovery)
	}
}
