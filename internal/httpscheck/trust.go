package httpscheck

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"runtime"
	"time"
)

func makeRootPool(config Config) (*x509.CertPool, error) {
	if config.SkipVerification && !config.TrustOnlyCustomRoots && len(config.AdditionalCAPEM) == 0 {
		return nil, nil
	}
	var roots *x509.CertPool
	if config.TrustOnlyCustomRoots {
		roots = x509.NewCertPool()
		if len(bytes.TrimSpace(config.AdditionalCAPEM)) == 0 {
			return nil, fmt.Errorf("custom-only trust requires CA certificates")
		}
	} else {
		var err error
		roots, err = x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("could not load system trust roots: %w", err)
		}
		if roots == nil {
			return nil, fmt.Errorf("could not load system trust roots")
		}
		if runtime.GOOS == "linux" && len(roots.Subjects()) == 0 {
			return nil, fmt.Errorf("system trust store contains no certificate authorities")
		}
	}
	remaining := bytes.TrimSpace(config.AdditionalCAPEM)
	for len(remaining) > 0 {
		if !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, fmt.Errorf("CA input must contain only PEM certificates")
		}
		endMarker := []byte("-----END CERTIFICATE-----")
		end := bytes.Index(remaining, endMarker)
		if end < 0 {
			return nil, fmt.Errorf("invalid CA PEM certificate")
		}
		end += len(endMarker)
		encoded := remaining[:end]
		if bytes.Count(encoded, []byte("-----BEGIN CERTIFICATE-----")) != 1 {
			return nil, fmt.Errorf("invalid CA PEM certificate")
		}
		block, rest := pem.Decode(encoded)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
			return nil, fmt.Errorf("invalid CA PEM certificate")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid CA certificate: %w", err)
		}
		if !cert.IsCA || !cert.BasicConstraintsValid || (cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0) {
			return nil, fmt.Errorf("certificate is not a usable CA: %s", cert.Subject)
		}
		now := time.Now()
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return nil, fmt.Errorf("CA certificate is not currently valid: %s", cert.Subject)
		}
		roots.AddCert(cert)
		remaining = bytes.TrimSpace(remaining[end:])
	}
	if len(config.AdditionalCAPEM) > 0 && len(bytes.TrimSpace(config.AdditionalCAPEM)) == 0 {
		return nil, fmt.Errorf("CA input must contain at least one PEM certificate")
	}
	return roots, nil
}
