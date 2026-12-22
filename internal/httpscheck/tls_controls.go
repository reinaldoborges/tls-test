package httpscheck

import (
	"crypto/fips140"
	"crypto/tls"
	"fmt"
)

// TLSOptions controls the versions and cipher suites offered by a test.
type TLSOptions struct {
	MinVersion uint16
	MaxVersion uint16
	// Versions is an exact selection; nil uses MinVersion and MaxVersion.
	// Go HTTPS tests require a contiguous selection. Discovery probes each
	// selected version separately and can therefore use noncontiguous sets.
	// Versions cannot be combined with MinVersion or MaxVersion.
	Versions    []uint16
	AllowLegacy bool
	// A nil slice uses Go's defaults; an empty slice explicitly selects none.
	CipherSuites []uint16
	// AllowInsecureCiphers is retained for compatibility; AllowLegacy is the
	// shared opt-in required for insecure suites.
	AllowInsecureCiphers bool
	// Groups nil uses Go defaults; an empty selection is invalid.
	Groups        []tls.CurveID
	DisableHybrid bool
}

// ValidateVersions checks whether the selected versions can be offered.
// Discovery can probe noncontiguous selections using separate handshakes.
func (o TLSOptions) ValidateVersions(discovery bool) error {
	if discovery {
		_, _, _, err := o.versionBounds()
		return err
	}
	_, _, _, err := o.versionRange()
	return err
}

func (o TLSOptions) versionRange() (uint16, uint16, []string, error) {
	min, max, warnings, err := o.versionBounds()
	if err != nil {
		return 0, 0, nil, err
	}
	if o.Versions != nil && int(max-min)+1 != len(o.Versions) {
		return 0, 0, nil, fmt.Errorf("selected TLS versions cannot be represented as a contiguous Go TLS range")
	}
	return min, max, warnings, nil
}

func (o TLSOptions) versionBounds() (uint16, uint16, []string, error) {
	min, max := o.MinVersion, o.MaxVersion
	if o.Versions != nil {
		if min != 0 || max != 0 {
			return 0, 0, nil, fmt.Errorf("TLS version range and exact selection cannot both be set")
		}
		if len(o.Versions) == 0 {
			return 0, 0, nil, fmt.Errorf("select at least one TLS version")
		}
		seen := make(map[uint16]bool, len(o.Versions))
		min, max = tls.VersionTLS13, tls.VersionTLS10
		for _, version := range o.Versions {
			if version < tls.VersionTLS10 || version > tls.VersionTLS13 {
				return 0, 0, nil, fmt.Errorf("unsupported TLS version %s; SSL is unsupported", tls.VersionName(version))
			}
			if seen[version] {
				return 0, 0, nil, fmt.Errorf("duplicate TLS version %s", tls.VersionName(version))
			}
			seen[version] = true
			min, max = minTLSVersion(min, version), maxTLSVersion(max, version)
		}
	} else {
		if min == 0 {
			min = tls.VersionTLS12
		}
		if max == 0 {
			max = tls.VersionTLS13
		}
	}
	if min < tls.VersionTLS10 || min > tls.VersionTLS13 ||
		max < tls.VersionTLS10 || max > tls.VersionTLS13 || min > max {
		return 0, 0, nil, fmt.Errorf("invalid TLS version range; SSL is unsupported")
	}
	if min < tls.VersionTLS12 {
		if !o.AllowLegacy {
			return 0, 0, nil, fmt.Errorf("TLS 1.0 and 1.1 require explicit legacy opt-in")
		}
		if fips140.Enabled() {
			return 0, 0, nil, fmt.Errorf("TLS 1.0 and 1.1 are unavailable under local FIPS policy")
		}
		return min, max, []string{"Warning: TLS 1.0 and TLS 1.1 are obsolete and insecure."}, nil
	}
	return min, max, nil, nil
}

func minTLSVersion(a, b uint16) uint16 {
	if a < b {
		return a
	}
	return b
}

func maxTLSVersion(a, b uint16) uint16 {
	if a > b {
		return a
	}
	return b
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
	seen := make(map[uint16]bool, len(o.CipherSuites))
	for _, id := range o.CipherSuites {
		if seen[id] {
			return nil, fmt.Errorf("duplicate cipher suite %s", tls.CipherSuiteName(id))
		}
		seen[id] = true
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
			active := version >= min && version <= max
			if o.Versions != nil {
				active = false
				for _, selected := range o.Versions {
					active = active || version == selected
				}
			}
			if active {
				compatible = true
			}
		}
		if !compatible {
			return nil, fmt.Errorf("cipher suite %s is incompatible with the selected TLS range", suite.Name)
		}
		if suite.Insecure {
			if !o.AllowLegacy {
				return nil, fmt.Errorf("insecure cipher suite %s requires explicit opt-in", suite.Name)
			}
			warnings = append(warnings, fmt.Sprintf("Warning: cipher suite %s is insecure.", suite.Name))
		}
	}
	return warnings, nil
}
