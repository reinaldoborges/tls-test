package httpscheck

import (
	"crypto/fips140"
	"crypto/tls"
	"fmt"
)

// TLSOptions controls the versions and cipher suites offered by a test.
type TLSOptions struct {
	MinVersion  uint16
	MaxVersion  uint16
	AllowLegacy bool
	// A nil slice uses Go's defaults; an empty slice explicitly selects none.
	CipherSuites         []uint16
	AllowInsecureCiphers bool
	// Groups nil uses Go defaults; an empty selection is invalid.
	Groups        []tls.CurveID
	DisableHybrid bool
}

func (o TLSOptions) versionRange() (uint16, uint16, []string, error) {
	min, max := o.MinVersion, o.MaxVersion
	if min == 0 {
		min = tls.VersionTLS12
	}
	if max == 0 {
		max = tls.VersionTLS13
	}
	if min < tls.VersionTLS10 || min > tls.VersionTLS13 ||
		max < tls.VersionTLS10 || max > tls.VersionTLS13 || min > max {
		return 0, 0, nil, fmt.Errorf("invalid TLS version range; SSL is unsupported")
	}
	if min < tls.VersionTLS12 {
		if !o.AllowLegacy {
			return 0, 0, nil, fmt.Errorf("TLS 1.0 and 1.1 require explicit legacy opt-in")
		}
		return min, max, []string{"Warning: TLS 1.0 and TLS 1.1 are obsolete and insecure."}, nil
	}
	return min, max, nil, nil
}

func (o TLSOptions) validateCiphers(min, max uint16) ([]string, error) {
	if fips140.Enabled() && (min < tls.VersionTLS12 || o.CipherSuites != nil) {
		return nil, fmt.Errorf("explicit legacy versions or cipher suites are unavailable under local FIPS policy")
	}
	if o.CipherSuites == nil {
		return nil, nil
	}
	if len(o.CipherSuites) == 0 && min < tls.VersionTLS13 {
		return nil, fmt.Errorf("empty cipher suite selection is invalid when TLS 1.0–1.2 is enabled")
	}
	suites := append(tls.CipherSuites(), tls.InsecureCipherSuites()...)
	var warnings []string
	for _, id := range o.CipherSuites {
		var suite *tls.CipherSuite
		for _, candidate := range suites {
			if candidate.ID == id {
				suite = candidate
				break
			}
		}
		if suite == nil {
			return nil, fmt.Errorf("cipher suite %#04x is unsupported or locally unavailable", id)
		}
		for _, version := range suite.SupportedVersions {
			if version == tls.VersionTLS13 {
				return nil, fmt.Errorf("individual TLS 1.3 cipher suite selection is unsupported: %s", suite.Name)
			}
		}
		compatible := false
		for _, version := range suite.SupportedVersions {
			if version >= min && version <= max {
				compatible = true
			}
		}
		if !compatible {
			return nil, fmt.Errorf("cipher suite %s is incompatible with the selected TLS range", suite.Name)
		}
		if suite.Insecure {
			if !o.AllowInsecureCiphers {
				return nil, fmt.Errorf("insecure cipher suite %s requires explicit opt-in", suite.Name)
			}
			warnings = append(warnings, fmt.Sprintf("Warning: cipher suite %s is insecure.", suite.Name))
		}
	}
	return warnings, nil
}
