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
		return validateOpenSSLBackend()
	default:
		return fmt.Errorf("unknown TLS backend %q; select Go", backend)
	}
}

// ValidateOpenSSLDiscoveryConfig rejects options not yet implemented by the
// experimental OpenSSL discovery backend.
func ValidateOpenSSLDiscoveryConfig(config DiscoveryConfig) error {
	opts := config.Config.TLS
	if !config.DefaultVersions || len(config.Versions) != 0 ||
		opts.MinVersion != 0 || opts.MaxVersion != 0 || opts.Versions != nil ||
		opts.CipherSuites != nil || opts.TLS13CipherSuites != nil || opts.Groups != nil ||
		opts.SignatureSchemes != nil || opts.DisableHybrid || opts.AllowLegacy || opts.AllowInsecureCiphers {
		return fmt.Errorf("OpenSSL discovery currently supports only the default TLS offer; no fallback to Go")
	}
	if config.Config.SkipVerification || config.Config.CustomCARequested ||
		config.Config.TrustOnlyCustomRoots || len(config.Config.AdditionalCAPEM) != 0 {
		return fmt.Errorf("OpenSSL discovery currently requires system trust and hostname verification; no fallback to Go")
	}
	return nil
}
