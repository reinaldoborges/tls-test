package httpscheck

import "fmt"

// Backend identifies the selected TLS implementation.
type Backend string

const (
	BackendGo      Backend = "go"
	BackendOpenSSL Backend = "openssl"
)

// SelectedBackend returns the effective backend, with Go as the default.
func SelectedBackend(backend Backend) Backend {
	if backend == "" {
		return BackendGo
	}
	return backend
}

// ValidateBackend reports whether the selected backend is available.
func ValidateBackend(backend Backend) error {
	switch SelectedBackend(backend) {
	case BackendGo:
		return nil
	case BackendOpenSSL:
		return fmt.Errorf("OpenSSL backend is not implemented or available; select Go to run this test")
	default:
		return fmt.Errorf("unknown TLS backend %q; select Go", backend)
	}
}
