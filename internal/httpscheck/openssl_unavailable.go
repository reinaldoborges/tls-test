//go:build !linux || !cgo || !openssl

package httpscheck

import (
	"context"
	"fmt"
)

func validateOpenSSLBackend() error {
	return fmt.Errorf("OpenSSL backend was not included in this build; see docs/usage.md for OpenSSL-enabled build prerequisites and instructions; no fallback to Go; select Go explicitly")
}

// OpenSSLRuntimeDiagnostics reports why the OpenSSL backend is unavailable.
func OpenSSLRuntimeDiagnostics() (string, error) {
	return "", validateOpenSSLBackend()
}

func (s *Service) discoverOpenSSL(_ context.Context, _ DiscoveryConfig) DiscoveryResult {
	return DiscoveryResult{Backend: BackendOpenSSL, Stopped: "OpenSSL backend is unavailable; no fallback to Go"}
}

func (s *Service) runOpenSSL(_ context.Context, _ Config, result Result) Result {
	return result
}
