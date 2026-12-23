//go:build !linux || !cgo || !openssl

package httpscheck

import (
	"context"
	"fmt"
)

func validateOpenSSLBackend() error {
	return fmt.Errorf("OpenSSL backend is not implemented: native OpenSSL integration was not built; runtime identity and OpenSSL 3.5 peer-signature-name API behavior have not been validated; no fallback to Go; select Go explicitly")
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
