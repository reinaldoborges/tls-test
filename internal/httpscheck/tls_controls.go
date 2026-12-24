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
	// A nil slice uses backend defaults; an empty slice explicitly selects none.
	CipherSuites []uint16
	// AllowInsecureCiphers is retained for compatibility; AllowLegacy is the
	// shared opt-in required for insecure suites.
	// TLS13CipherSuites is independent of CipherSuites. Nil uses the backend
	// default; a non-nil selection is an exact allowed set.
	TLS13CipherSuites    []uint16
	AllowInsecureCiphers bool
	// Groups nil uses Go defaults; an empty selection is invalid.
	Groups        []tls.CurveID
	DisableHybrid bool
	// SignatureSchemes nil uses backend defaults; an empty selection is invalid
	// when TLS 1.2 or newer is active.
	SignatureSchemes []uint16
}

// TLS13CipherSuite describes a TLS 1.3 cipher suite supported by the
// configuration catalog.
type TLS13CipherSuite struct {
	ID   uint16
	Name string
}

var tls13CipherSuiteCatalog = []TLS13CipherSuite{
	{ID: 0x1301, Name: "TLS_AES_128_GCM_SHA256"},
	{ID: 0x1302, Name: "TLS_AES_256_GCM_SHA384"},
	{ID: 0x1303, Name: "TLS_CHACHA20_POLY1305_SHA256"},
	{ID: 0x1304, Name: "TLS_AES_128_CCM_SHA256"},
	{ID: 0x1305, Name: "TLS_AES_128_CCM_8_SHA256"},
}

// TLS13CipherSuiteCatalog lists the standard TLS 1.3 cipher suites understood
// by the configuration layer, independently of backend support.
func TLS13CipherSuiteCatalog() []TLS13CipherSuite {
	return append([]TLS13CipherSuite(nil), tls13CipherSuiteCatalog...)
}

// TLS13CipherSuiteName returns the standard name for a TLS 1.3 cipher suite.
func TLS13CipherSuiteName(id uint16) string {
	for _, suite := range tls13CipherSuiteCatalog {
		if suite.ID == id {
			return suite.Name
		}
	}
	return fmt.Sprintf("unknown TLS 1.3 cipher suite %#04x", id)
}

// DefaultTLS13CipherSuites returns a known snapshot of backend defaults when
// the selected backend's defaults are available to this program.
func DefaultTLS13CipherSuites(backend Backend) ([]uint16, bool) {
	if SelectedBackend(backend) != BackendGo {
		return nil, false
	}
	defaults := []uint16{
		tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_CHACHA20_POLY1305_SHA256,
	}
	if fips140.Enabled() {
		defaults = defaults[:2]
	}
	return defaults, true
}

// ValidateTLS13CipherSuites checks exact TLS 1.3 selections without treating
// a retained, inactive selection as a constraint on another protocol version.
func (o TLSOptions) ValidateTLS13CipherSuites(backend Backend, versions []uint16) error {
	if o.TLS13CipherSuites == nil {
		return nil
	}
	active := false
	for _, version := range versions {
		if version == tls.VersionTLS13 {
			active = true
		}
	}
	seen := make(map[uint16]bool, len(o.TLS13CipherSuites))
	for _, id := range o.TLS13CipherSuites {
		known := false
		for _, suite := range tls13CipherSuiteCatalog {
			if suite.ID == id {
				known = true
				break
			}
		}
		if !known {
			return fmt.Errorf("TLS 1.3 cipher suite %#04x is unsupported or locally unavailable", id)
		}
		if seen[id] {
			return fmt.Errorf("duplicate TLS 1.3 cipher suite %s", TLS13CipherSuiteName(id))
		}
		seen[id] = true
	}
	if !active {
		return nil
	}
	if len(o.TLS13CipherSuites) == 0 {
		return fmt.Errorf("select at least one TLS 1.3 cipher suite")
	}
	if fips140.Enabled() {
		return fmt.Errorf("explicit TLS 1.3 cipher suite selection is unavailable under local FIPS policy")
	}
	switch SelectedBackend(backend) {
	case BackendGo:
		return fmt.Errorf("Go crypto/tls cannot enforce an explicit TLS 1.3 cipher suite selection")
	case BackendOpenSSL:
		return fmt.Errorf("OpenSSL currently supports only default TLS 1.3 cipher suites; explicit selection is unavailable")
	default:
		return fmt.Errorf("unknown TLS backend %q", backend)
	}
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
	legacyActive := min < tls.VersionTLS13
	if fips140.Enabled() && (min < tls.VersionTLS12 || o.CipherSuites != nil && legacyActive) {
		return nil, fmt.Errorf("explicit legacy versions or cipher suites are unavailable under local FIPS policy")
	}
	if o.CipherSuites == nil {
		return nil, nil
	}
	if len(o.CipherSuites) == 0 && legacyActive {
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
		if !legacyActive {
			continue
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
