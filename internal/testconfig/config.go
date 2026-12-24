// Package testconfig provides portable, TUI-independent test configuration
// persistence.
package testconfig

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/reinaldoborges/tls-test/internal/operation"
	"github.com/reinaldoborges/tls-test/internal/urlpolicy"
)

const (
	// CurrentFormatVersion is the version used when encoding configurations.
	CurrentFormatVersion = 1
	maxConfigBytes       = 2 * 1024 * 1024
	maxCAPEMBytes        = 1024 * 1024
)

// Operation identifies the kind of test configured.
type Operation string

const (
	// HTTPSOperation configures an HTTPS test.
	HTTPSOperation Operation = "https"
	// DiscoveryOperation configures a TLS capability discovery run.
	DiscoveryOperation Operation = "discovery"
)

// TrustPolicy selects the certificate roots used by a test.
type TrustPolicy string

const (
	// TrustSystem uses the system certificate roots.
	TrustSystem TrustPolicy = "system"
	// TrustSystemAndCustom uses both system and supplied certificate roots.
	TrustSystemAndCustom TrustPolicy = "system-and-custom"
	// TrustCustomOnly uses only the supplied certificate roots.
	TrustCustomOnly TrustPolicy = "custom-only"
	// TrustUnverified disables certificate verification.
	TrustUnverified TrustPolicy = "unverified"
)

// ErrAlreadyExists is returned when saving without overwrite approval to an existing path.
var ErrAlreadyExists = errors.New("configuration file already exists")

// Config contains editable input values, not the result of a network
// operation. CA certificates are embedded as PEM bytes; private keys are
// never accepted.
type Config struct {
	FormatVersion     int         `json:"format_version"`
	Operation         Operation   `json:"operation"`
	URL               string      `json:"url"`
	TrustPolicy       TrustPolicy `json:"trust_policy"`
	AdditionalCAPEM   []byte      `json:"additional_ca_pem,omitempty"`
	TLS               TLSSettings `json:"tls"`
	DiscoveryVersions string      `json:"discovery_versions,omitempty"`
}

// TLSSettings retains the exact editable values used by the TUI, including
// blank/default selections, rather than substituting local defaults.
type TLSSettings struct {
	Minimum                     string `json:"minimum"`
	Maximum                     string `json:"maximum"`
	VersionMode                 string `json:"version_mode,omitempty"`
	Versions                    string `json:"versions,omitempty"`
	VersionInitialized          bool   `json:"version_initialized,omitempty"`
	VersionSnapshot             bool   `json:"version_snapshot,omitempty"`
	CipherMode                  string `json:"cipher_mode,omitempty"`
	CipherInitialized           bool   `json:"cipher_initialized,omitempty"`
	CipherSuites                string `json:"cipher_suites"`
	TLS13CipherSuiteMode        string `json:"tls13_cipher_suite_mode,omitempty"`
	TLS13CipherSuites           string `json:"tls13_cipher_suites,omitempty"`
	TLS13CipherSuiteInitialized bool   `json:"tls13_cipher_suite_initialized,omitempty"`
	TLS13CipherSuiteSnapshot    bool   `json:"tls13_cipher_suite_snapshot,omitempty"`
	SignatureMode               string `json:"signature_mode,omitempty"`
	SignatureSchemes            string `json:"signature_schemes,omitempty"`
	SignatureInitialized        bool   `json:"signature_initialized,omitempty"`
	AllowLegacy                 string `json:"allow_legacy"`
	AllowInsecure               string `json:"allow_insecure"`
	Groups                      string `json:"groups"`
	GroupMode                   string `json:"group_mode,omitempty"`
	GroupSelections             string `json:"group_selections,omitempty"`
	DisableHybrid               string `json:"disable_hybrid"`
}

// Marshal validates and encodes a configuration as indented JSON.
func Marshal(config Config) ([]byte, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("could not encode test configuration: %w", err)
	}
	if len(data)+1 > maxConfigBytes {
		return nil, fmt.Errorf("configuration exceeds the %d-byte size limit", maxConfigBytes)
	}
	return append(data, '\n'), nil
}

// Unmarshal decodes and validates a configuration from JSON.
func Unmarshal(data []byte) (Config, error) {
	if len(data) == 0 || len(data) > maxConfigBytes {
		return Config{}, fmt.Errorf("configuration must contain between 1 and %d bytes", maxConfigBytes)
	}
	if err := requireConfigurationFields(data); err != nil {
		return Config{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var config Config
	if err := decoder.Decode(&config); err != nil {
		return Config{}, fmt.Errorf("could not decode test configuration: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return Config{}, fmt.Errorf("configuration must contain one JSON object")
	}
	if err := config.Validate(); err != nil {
		return Config{}, err
	}
	return config, nil
}

func requireConfigurationFields(data []byte) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("could not decode test configuration: %w", err)
	}
	for _, name := range []string{"format_version", "operation", "url", "trust_policy", "tls"} {
		value, ok := fields[name]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("configuration is missing required field %q", name)
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if _, err := decoder.Token(); err != nil {
		return fmt.Errorf("could not decode test configuration: %w", err)
	}
	seen := make(map[string]bool)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return fmt.Errorf("could not decode test configuration: %w", err)
		}
		name := token.(string)
		key := strings.ToLower(name)
		if seen[key] {
			return fmt.Errorf("configuration has duplicate field %q", key)
		}
		seen[key] = true
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return fmt.Errorf("could not decode test configuration: %w", err)
		}
	}
	var tlsFields map[string]json.RawMessage
	if err := json.Unmarshal(fields["tls"], &tlsFields); err != nil || tlsFields == nil {
		return fmt.Errorf("configuration field %q must be an object", "tls")
	}
	for _, name := range []string{"minimum", "maximum", "cipher_suites", "allow_legacy", "allow_insecure", "groups", "disable_hybrid"} {
		value, ok := tlsFields[name]
		if !ok || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("configuration is missing required TLS field %q", name)
		}
	}
	return nil
}

// Load reads and validates a configuration file.
func Load(path string) (Config, error) {
	if strings.TrimSpace(path) == "" {
		return Config{}, fmt.Errorf("configuration path is required")
	}
	file, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("could not open configuration: %w", err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxConfigBytes+1))
	if err != nil {
		return Config{}, fmt.Errorf("could not read configuration: %w", err)
	}
	return Unmarshal(data)
}

// Save validates and writes a configuration file, replacing it only when overwrite is true.
func Save(path string, config Config, overwrite bool) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("configuration path is required")
	}
	data, err := Marshal(config)
	if err != nil {
		return err
	}
	if !overwrite {
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			return ErrAlreadyExists
		}
		if err != nil {
			return fmt.Errorf("could not create configuration: %w", err)
		}
		_, writeErr := file.Write(data)
		closeErr := file.Close()
		if writeErr != nil {
			return fmt.Errorf("could not write configuration: %w", writeErr)
		}
		if closeErr != nil {
			return fmt.Errorf("could not close configuration: %w", closeErr)
		}
		return nil
	}

	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("configuration destination is not a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("could not inspect configuration destination: %w", err)
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".testconfig-*")
	if err != nil {
		return fmt.Errorf("could not create configuration: %w", err)
	}
	tempPath := file.Name()
	defer os.Remove(tempPath)
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return fmt.Errorf("could not set configuration permissions: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return fmt.Errorf("could not write configuration: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("could not sync configuration: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("could not close configuration: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("could not replace configuration: %w", err)
	}
	return nil
}

// Validate checks that the configuration contains supported input values.
func (config Config) Validate() error {
	if config.FormatVersion != CurrentFormatVersion {
		return fmt.Errorf("unsupported configuration format version %d", config.FormatVersion)
	}
	if config.Operation != HTTPSOperation && config.Operation != DiscoveryOperation {
		return fmt.Errorf("unsupported operation %q", config.Operation)
	}
	if err := validateURL(config.URL); err != nil {
		return err
	}
	switch config.TrustPolicy {
	case TrustSystem, TrustUnverified:
		if len(config.AdditionalCAPEM) > 0 {
			if err := validateCAPEM(config.AdditionalCAPEM); err != nil {
				return err
			}
		}
	case TrustSystemAndCustom, TrustCustomOnly:
		if err := validateCAPEM(config.AdditionalCAPEM); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unsupported trust policy %q", config.TrustPolicy)
	}
	if err := config.TLS.ValidateDraft(); err != nil {
		return err
	}
	versions, err := parseDiscoveryVersions(config.DiscoveryVersions)
	if err != nil {
		return err
	}
	if config.Operation == DiscoveryOperation && len(versions) == 0 && config.TLS.VersionMode == "explicit" {
		versions, err = operation.ParseTLSVersions(config.TLS.Versions)
		if err != nil {
			return fmt.Errorf("invalid TLS version selection: %w", err)
		}
	}
	return validateDiscoveryVersions(config, versions)
}

func validateDiscoveryVersions(config Config, versions []operation.TLSVersion) error {
	if config.Operation == DiscoveryOperation && len(versions) == 0 && config.TLS.VersionMode != "default" {
		return fmt.Errorf("discovery configuration must select at least one TLS version")
	}
	minimum, err := ParseTLSVersion(config.TLS.Minimum)
	if err != nil {
		return err
	}
	maximum, err := ParseTLSVersion(config.TLS.Maximum)
	if err != nil {
		return err
	}
	order := operation.KnownTLSVersions()
	minimumIndex, maximumIndex := versionIndex(order, minimum), versionIndex(order, maximum)
	if minimumIndex >= 0 && maximumIndex >= 0 && minimumIndex > maximumIndex {
		return fmt.Errorf("invalid TLS version range")
	}
	for _, version := range versions {
		index := versionIndex(order, version)
		if minimumIndex >= 0 && index < minimumIndex || maximumIndex >= 0 && index > maximumIndex {
			return fmt.Errorf("discovery version %s is outside the configured TLS range", version)
		}
	}
	return nil
}

func versionIndex(versions []operation.TLSVersion, selected operation.TLSVersion) int {
	if selected == "" {
		return -1
	}
	for index, version := range versions {
		if version == selected {
			return index
		}
	}
	return -1
}

// ValidateDraft checks syntax and backend-independent consistency only.
// Backend compatibility and executability are intentionally not assessed.
func (settings TLSSettings) ValidateDraft() error {
	switch settings.VersionMode {
	case "", "default", "explicit":
	default:
		return fmt.Errorf("unsupported TLS version mode %q", settings.VersionMode)
	}
	if settings.VersionMode == "explicit" {
		if settings.Minimum != "" || settings.Maximum != "" {
			return fmt.Errorf("TLS version mode cannot be combined with a version range")
		}
		versions, err := operation.ParseTLSVersions(settings.Versions)
		if err != nil {
			return fmt.Errorf("invalid TLS version selection: %w", err)
		}
		if len(versions) == 0 {
			return fmt.Errorf("select at least one TLS version")
		}
	} else if settings.VersionMode == "" {
		if settings.Versions != "" || settings.VersionInitialized || settings.VersionSnapshot {
			return fmt.Errorf("TLS version selections require an explicit version mode")
		}
		for _, raw := range []string{settings.Minimum, settings.Maximum} {
			if _, err := ParseTLSVersion(raw); err != nil {
				return err
			}
		}
	}
	modeFields := []struct{ name, value string }{
		{"cipher suite", settings.CipherMode}, {"TLS 1.3 cipher suite", settings.TLS13CipherSuiteMode},
		{"signature scheme", settings.SignatureMode}, {"key exchange group", settings.GroupMode},
	}
	for _, field := range modeFields {
		if field.value != "" && field.value != "default" && field.value != "explicit" {
			return fmt.Errorf("unsupported %s mode %q", field.name, field.value)
		}
	}
	offerLists := make(map[string][]string)
	for _, field := range []struct{ name, value string }{
		{"cipher suite", settings.CipherSuites}, {"TLS 1.3 cipher suite", settings.TLS13CipherSuites},
		{"signature scheme", settings.SignatureSchemes}, {"key exchange group", settings.GroupSelections},
	} {
		names, err := operation.ParseOfferNames(field.value)
		if err != nil {
			return fmt.Errorf("invalid %s draft: %w", field.name, err)
		}
		offerLists[field.name] = names
	}
	groupSelections := settings.GroupSelections
	if groupSelections == "" {
		groupSelections = settings.Groups
	}
	if _, err := operation.ParseOfferNames(groupSelections); err != nil {
		return fmt.Errorf("invalid key exchange group draft: %w", err)
	}
	if settings.GroupMode == "explicit" && settings.Groups != "" && settings.Groups != settings.GroupSelections {
		return fmt.Errorf("key exchange group mode and active selection disagree")
	}
	if settings.GroupMode == "explicit" && len(offerLists["key exchange group"]) == 0 &&
		strings.TrimSpace(settings.Groups) == "" {
		return fmt.Errorf("select at least one key exchange group")
	}
	if settings.TLS13CipherSuiteMode == "explicit" && settings.TLS13CipherSuites == "" &&
		settings.VersionMode == "explicit" {
		versions, _ := operation.ParseTLSVersions(settings.Versions)
		for _, version := range versions {
			if version == operation.TLS13 {
				return fmt.Errorf("select at least one TLS 1.3 cipher suite")
			}
		}
	}
	allowLegacy, err := ParseOptIn(settings.AllowLegacy)
	if err != nil {
		return err
	}
	if !allowLegacy {
		names, err := operation.ParseOfferNames(settings.CipherSuites)
		if err != nil {
			return err
		}
		for _, name := range names {
			upper := strings.ToUpper(name)
			if strings.Contains(upper, "_RC4_") || strings.Contains(upper, "_3DES_") ||
				strings.Contains(upper, "_NULL_") || strings.Contains(upper, "_EXPORT_") {
				return fmt.Errorf("insecure cipher suite %s requires explicit legacy opt-in", name)
			}
		}
	}
	if settings.SignatureMode == "" && (settings.SignatureSchemes != "" || settings.SignatureInitialized) {
		return fmt.Errorf("TLS signature-scheme selections require an explicit mode")
	}
	if settings.SignatureMode == "explicit" && len(offerLists["signature scheme"]) == 0 {
		return fmt.Errorf("select at least one signature scheme")
	}
	if settings.GroupMode == "" && settings.GroupSelections != "" {
		return fmt.Errorf("key exchange group selections require an explicit mode")
	}
	for name, value := range map[string]string{
		"legacy TLS opt-in":            settings.AllowLegacy,
		"insecure cipher-suite opt-in": settings.AllowInsecure,
		"hybrid exchange control":      settings.DisableHybrid,
	} {
		if value != "" && value != "yes" && value != "no" {
			return fmt.Errorf("%s must be yes or no", name)
		}
	}
	return nil
}

func validateURL(raw string) error {
	_, reason := urlpolicy.Parse(raw)
	switch reason {
	case urlpolicy.ReasonNone:
		return nil
	case urlpolicy.ReasonMalformedURL, urlpolicy.ReasonHTTPSRequired, urlpolicy.ReasonAbsoluteURLRequired:
		return fmt.Errorf("URL must be an absolute HTTPS URL with a host")
	case urlpolicy.ReasonUserInfoNotAllowed:
		return fmt.Errorf("URL user information is not allowed")
	case urlpolicy.ReasonInvalidPort:
		return fmt.Errorf("URL port must be between 1 and 65535")
	}
	panic("unhandled URL policy rejection reason")
}

func validateCAPEM(data []byte) error {
	if len(data) == 0 {
		return fmt.Errorf("custom trust policy requires CA certificates")
	}
	if len(data) > maxCAPEMBytes {
		return fmt.Errorf("CA input must contain between 1 and %d bytes", maxCAPEMBytes)
	}
	remaining := bytes.TrimSpace(data)
	count := 0
	for len(remaining) > 0 {
		if !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
			if bytes.Contains(remaining, []byte("PRIVATE KEY")) {
				return fmt.Errorf("private key material is not allowed in a test configuration")
			}
			return fmt.Errorf("CA input must contain only PEM certificates")
		}
		block, rest := pem.Decode(remaining)
		if block == nil {
			if bytes.Contains(remaining, []byte("PRIVATE KEY")) {
				return fmt.Errorf("private key material is not allowed in a test configuration")
			}
			return fmt.Errorf("CA input must contain only PEM certificates")
		}
		if strings.Contains(block.Type, "PRIVATE KEY") {
			return fmt.Errorf("private key material is not allowed in a test configuration")
		}
		if block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return fmt.Errorf("CA input must contain only PEM certificates")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("invalid CA certificate: %w", err)
		}
		if !cert.IsCA || !cert.BasicConstraintsValid || (cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0) {
			return fmt.Errorf("certificate is not a usable CA: %s", cert.Subject)
		}
		now := time.Now()
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return fmt.Errorf("CA certificate is not currently valid: %s", cert.Subject)
		}
		count++
		remaining = bytes.TrimSpace(rest)
	}
	if count == 0 {
		return fmt.Errorf("CA input must contain at least one PEM certificate")
	}
	return nil
}

// ValidateCAPEM checks that data contains only currently usable CA certificates.
func ValidateCAPEM(data []byte) error {
	return validateCAPEM(data)
}

// ActiveVersions resolves explicit draft values without substituting a local default.
func (settings TLSSettings) ActiveVersions() ([]operation.TLSVersion, error) {
	switch settings.VersionMode {
	case "default":
		if settings.Minimum != "" || settings.Maximum != "" {
			return nil, fmt.Errorf("TLS version mode cannot be combined with a version range")
		}
		return nil, nil
	case "explicit":
		if settings.Minimum != "" || settings.Maximum != "" {
			return nil, fmt.Errorf("TLS version mode cannot be combined with a version range")
		}
		versions, err := operation.ParseTLSVersions(settings.Versions)
		if err != nil {
			return nil, fmt.Errorf("invalid TLS version selection: %w", err)
		}
		if len(versions) == 0 {
			return nil, fmt.Errorf("select at least one TLS version")
		}
		return versions, nil
	case "":
		if settings.Versions != "" || settings.VersionInitialized || settings.VersionSnapshot {
			return nil, fmt.Errorf("TLS version selections require an explicit version mode")
		}
		minimum, err := ParseTLSVersion(settings.Minimum)
		if err != nil {
			return nil, err
		}
		maximum, err := ParseTLSVersion(settings.Maximum)
		if err != nil {
			return nil, err
		}
		if minimum == "" && maximum == "" {
			return nil, nil
		}
		if minimum == "" || maximum == "" {
			return nil, fmt.Errorf("both TLS version range endpoints must be specified")
		}
		order := operation.KnownTLSVersions()
		minIndex, maxIndex := -1, -1
		for index, version := range order {
			if version == minimum {
				minIndex = index
			}
			if version == maximum {
				maxIndex = index
			}
		}
		if minIndex < 0 || maxIndex < minIndex {
			return nil, fmt.Errorf("invalid TLS version range")
		}
		return append([]operation.TLSVersion(nil), order[minIndex:maxIndex+1]...), nil
	default:
		return nil, fmt.Errorf("unsupported TLS version mode %q", settings.VersionMode)
	}
}

// ParseTLSVersion parses an optional TLS version name without consulting a TLS implementation.
func ParseTLSVersion(value string) (operation.TLSVersion, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	versions, err := operation.ParseTLSVersions(value)
	if err != nil {
		return "", fmt.Errorf("invalid TLS version: %w; SSL is not a TLS version", err)
	}
	if len(versions) != 1 {
		return "", fmt.Errorf("expected one TLS version")
	}
	return versions[0], nil
}

// ParseOptIn parses a yes/no choice, treating an empty value as no.
func ParseOptIn(value string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "no":
		return false, nil
	case "yes":
		return true, nil
	default:
		return false, fmt.Errorf("opt-in must be yes or no")
	}
}

// ParseCipherSuites parses exact protocol-name drafts. The boolean identifies a named list.
func ParseCipherSuites(value string) ([]operation.CipherSuite, bool, error) {
	names, err := operation.ParseOfferNames(value)
	if err != nil {
		return nil, true, fmt.Errorf("invalid cipher suite draft: %w", err)
	}
	trimmed := strings.TrimSpace(value)
	if len(names) == 0 {
		return nil, trimmed != "" && !strings.EqualFold(trimmed, "default"), nil
	}
	suites := make([]operation.CipherSuite, len(names))
	for index, name := range names {
		suites[index] = operation.CipherSuite(name)
	}
	return suites, true, nil
}

// ParseTLS13CipherSuites parses TLS 1.3 cipher-suite names as protocol drafts.
func ParseTLS13CipherSuites(value string) ([]operation.CipherSuite, bool, error) {
	suites, explicit, err := ParseCipherSuites(value)
	if err != nil {
		return suites, explicit, fmt.Errorf("invalid TLS 1.3 cipher suite draft: %w", err)
	}
	return suites, explicit, nil
}

// ParseGroups parses group names without claiming that a local TLS implementation supports them.
func ParseGroups(value string) ([]operation.Group, bool, error) {
	names, err := operation.ParseOfferNames(value)
	if err != nil {
		return nil, true, fmt.Errorf("invalid key exchange group draft: %w", err)
	}
	trimmed := strings.TrimSpace(value)
	if len(names) == 0 {
		return nil, trimmed != "" && !strings.EqualFold(trimmed, "default"), nil
	}
	groups := make([]operation.Group, len(names))
	for index, name := range names {
		groups[index] = operation.Group(name)
	}
	return groups, true, nil
}

func parseDiscoveryVersions(value string) ([]operation.TLSVersion, error) {
	versions, err := operation.ParseTLSVersions(value)
	if parseErr, ok := err.(*operation.VersionParseError); ok {
		switch parseErr.Kind {
		case operation.VersionInvalid:
			return nil, fmt.Errorf("invalid discovery version %q", parseErr.TrimmedToken)
		case operation.VersionDuplicate:
			return nil, fmt.Errorf("duplicate discovery version %q", parseErr.TrimmedToken)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("invalid discovery TLS version selection: %w", err)
	}
	return versions, nil
}
