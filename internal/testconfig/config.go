// Package testconfig provides portable, TUI-independent test configuration
// persistence.
package testconfig

import (
	"bytes"
	"crypto/fips140"
	"crypto/tls"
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

	"github.com/reinaldoborges/tls-test/internal/discoveryversions"
	"github.com/reinaldoborges/tls-test/internal/httpscheck"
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
	FormatVersion     int                `json:"format_version"`
	Operation         Operation          `json:"operation"`
	Backend           httpscheck.Backend `json:"backend"`
	URL               string             `json:"url"`
	TrustPolicy       TrustPolicy        `json:"trust_policy"`
	AdditionalCAPEM   []byte             `json:"additional_ca_pem,omitempty"`
	TLS               TLSSettings        `json:"tls"`
	DiscoveryVersions string             `json:"discovery_versions,omitempty"`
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
	config.Backend = httpscheck.SelectedBackend(config.Backend)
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
	if config.Backend == "" {
		return Config{}, fmt.Errorf("configuration has an empty TLS backend")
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
	for _, name := range []string{"format_version", "operation", "url", "trust_policy", "tls", "backend"} {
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
	switch httpscheck.SelectedBackend(config.Backend) {
	case httpscheck.BackendGo, httpscheck.BackendOpenSSL:
	default:
		return fmt.Errorf("unsupported TLS backend %q", config.Backend)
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
	if err := config.TLS.validate(httpscheck.SelectedBackend(config.Backend), config.Operation); err != nil {
		return err
	}
	if config.TLS.VersionMode != "" {
		return nil
	}
	versions, err := parseDiscoveryVersions(config.DiscoveryVersions)
	if err != nil {
		return err
	}
	if config.Operation == DiscoveryOperation && len(versions) == 0 {
		return fmt.Errorf("discovery configuration must select at least one TLS version")
	}
	minimum, maximum := selectedRange(config.TLS)
	for _, version := range versions {
		if version < minimum || version > maximum {
			return fmt.Errorf("discovery version %s is outside the configured TLS range", tls.VersionName(version))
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

func (settings TLSSettings) validate(backend httpscheck.Backend, operation Operation) error {
	if settings.SignatureMode != "" && settings.SignatureMode != "default" && settings.SignatureMode != "explicit" {
		return fmt.Errorf("unsupported TLS signature-scheme mode %q", settings.SignatureMode)
	}
	if settings.SignatureMode == "" && (settings.SignatureSchemes != "" || settings.SignatureInitialized) {
		return fmt.Errorf("TLS signature-scheme selections require an explicit mode")
	}
	if settings.SignatureSchemes != "" {
		schemes, explicit, err := httpscheck.ParseSignatureSchemes(settings.SignatureSchemes)
		if err != nil {
			return err
		}
		if !explicit || len(schemes) == 0 {
			return fmt.Errorf("saved TLS signature schemes must be named selections")
		}
	}
	versions, err := settings.ActiveVersions()
	if err != nil {
		return err
	}
	min, max := versions[0], versions[0]
	for _, version := range versions[1:] {
		if version < min {
			min = version
		}
		if version > max {
			max = version
		}
	}
	legacySuitesActive := false
	for _, version := range versions {
		if version <= tls.VersionTLS12 {
			legacySuitesActive = true
			break
		}
	}
	allowLegacy, err := ParseOptIn(settings.AllowLegacy)
	if err != nil {
		return err
	}
	_, err = ParseOptIn(settings.AllowInsecure)
	if err != nil {
		return err
	}
	disableHybrid, err := ParseOptIn(settings.DisableHybrid)
	if err != nil {
		return err
	}
	if min < tls.VersionTLS12 && !allowLegacy {
		return fmt.Errorf("TLS 1.0 and 1.1 require explicit legacy opt-in")
	}
	var suites []uint16
	var explicitSuites bool
	if backend == httpscheck.BackendOpenSSL {
		if _, _, err := ParseCipherSuites(settings.CipherSuites); err != nil {
			return err
		}
	}
	switch settings.CipherMode {
	case "":
		suites, explicitSuites, err = ParseCipherSuites(settings.CipherSuites)
	case "default":
	case "explicit":
		if min < tls.VersionTLS13 {
			suites, explicitSuites, err = ParseCipherSuites(settings.CipherSuites)
			if err == nil && !explicitSuites {
				suites, explicitSuites = []uint16{}, true
			}
		}
	default:
		return fmt.Errorf("unsupported cipher suite mode %q", settings.CipherMode)
	}
	if err != nil {
		return err
	}
	if fips140.Enabled() && (min < tls.VersionTLS12 || explicitSuites && legacySuitesActive) {
		return fmt.Errorf("explicit legacy versions or cipher suites are unavailable under local FIPS policy")
	}
	if explicitSuites && len(suites) == 0 && legacySuitesActive {
		return fmt.Errorf("empty cipher suite selection is invalid when TLS 1.0–1.2 is enabled")
	}
	for _, id := range suites {
		var selected *tls.CipherSuite
		for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
			if suite.ID == id {
				selected = suite
				break
			}
		}
		if selected == nil {
			return fmt.Errorf("cipher suite %#04x is unsupported or locally unavailable", id)
		}
		if !legacySuitesActive {
			continue
		}
		compatible := false
		for _, version := range selected.SupportedVersions {
			if version == tls.VersionTLS13 {
				return fmt.Errorf("individual TLS 1.3 cipher suite selection is unsupported: %s", selected.Name)
			}
			for _, active := range versions {
				if version == active {
					compatible = true
				}
			}
		}
		if !compatible && operation != DiscoveryOperation {
			return fmt.Errorf("cipher suite %s is incompatible with the selected TLS range", selected.Name)
		}
		if selected.Insecure && !allowLegacy {
			return fmt.Errorf("insecure cipher suite %s requires explicit opt-in", selected.Name)
		}
	}
	tls13Suites, tls13Explicit, err := ParseTLS13CipherSuites(settings.TLS13CipherSuites)
	if err != nil {
		return err
	}
	switch settings.TLS13CipherSuiteMode {
	case "", "default", "explicit":
	default:
		return fmt.Errorf("unsupported TLS 1.3 cipher suite mode %q", settings.TLS13CipherSuiteMode)
	}
	if settings.TLS13CipherSuiteMode == "" &&
		(settings.TLS13CipherSuiteInitialized || settings.TLS13CipherSuiteSnapshot) {
		return fmt.Errorf("TLS 1.3 cipher suite selections require an explicit mode")
	}
	if settings.TLS13CipherSuiteMode == "" && tls13Explicit {
		return fmt.Errorf("TLS 1.3 cipher suite selections require an explicit mode")
	}
	if settings.TLS13CipherSuiteMode == "explicit" {
		if !tls13Explicit {
			tls13Suites = []uint16{}
		}
		options := httpscheck.TLSOptions{TLS13CipherSuites: tls13Suites}
		active := false
		for _, version := range versions {
			active = active || version == tls.VersionTLS13
		}
		if active && len(tls13Suites) == 0 {
			return fmt.Errorf("select at least one TLS 1.3 cipher suite")
		}
		if active && fips140.Enabled() {
			return fmt.Errorf("explicit TLS 1.3 cipher suite selection is unavailable under local FIPS policy")
		}
		validationVersions := versions
		if backend == httpscheck.BackendOpenSSL || operation == DiscoveryOperation {
			validationVersions = nil
		}
		if err := options.ValidateTLS13CipherSuites(backend, validationVersions); err != nil {
			return err
		}
	}
	groupMode := settings.GroupMode
	groupSelections := settings.GroupSelections
	if groupMode == "" {
		groupMode = "default"
		if strings.TrimSpace(settings.Groups) != "" &&
			!strings.EqualFold(strings.TrimSpace(settings.Groups), "default") {
			groupMode = "explicit"
			groupSelections = settings.Groups
		}
	}
	if groupMode != "default" && groupMode != "explicit" {
		return fmt.Errorf("unsupported key exchange group mode %q", groupMode)
	}
	if settings.GroupMode == "default" && strings.TrimSpace(settings.Groups) != "" &&
		!strings.EqualFold(strings.TrimSpace(settings.Groups), "default") {
		return fmt.Errorf("default key exchange group mode cannot have an active explicit selection")
	}
	if groupSelections == "" && groupMode == "explicit" {
		groupSelections = settings.Groups
	}
	groups, explicitGroups, err := ParseGroups(groupSelections)
	if err != nil {
		return err
	}
	activeGroups := groupMode == "explicit"
	if settings.GroupMode == "" && explicitGroups {
		activeGroups = true
	}
	if settings.GroupMode == "explicit" {
		activeSelection, _, err := ParseGroups(settings.Groups)
		if err != nil {
			return err
		}
		if !sameGroupSet(activeSelection, groups) {
			return fmt.Errorf("key exchange group mode and active selection disagree")
		}
	}
	if activeGroups && len(groups) == 0 {
		return fmt.Errorf("empty key exchange group selection is invalid")
	}
	for _, group := range groups {
		if disableHybrid && isHybridGroup(group) {
			return fmt.Errorf("hybrid group %s conflicts with disabling hybrid exchange", group)
		}
		if operation != DiscoveryOperation && max < tls.VersionTLS13 && !isClassicalGroup(group) {
			return fmt.Errorf("group %s requires TLS 1.3", group)
		}
		for _, id := range suites {
			if operation != DiscoveryOperation && legacySuitesActive && strings.HasPrefix(tls.CipherSuiteName(id), "TLS_RSA_WITH_") {
				return fmt.Errorf("RSA key exchange suite %s conflicts with group restrictions", tls.CipherSuiteName(id))
			}
		}
	}
	return nil
}

// ActiveVersions resolves editable settings to the application's active
// version set. An empty VersionMode represents a legacy range configuration.
func (settings TLSSettings) ActiveVersions() ([]uint16, error) {
	switch settings.VersionMode {
	case "default", "explicit":
		if settings.Minimum != "" || settings.Maximum != "" {
			return nil, fmt.Errorf("TLS version mode cannot be combined with a version range")
		}
		versions, err := discoveryversions.Parse(settings.Versions)
		if err != nil {
			return nil, fmt.Errorf("invalid TLS version selection: %w", err)
		}
		if settings.VersionMode == "default" {
			return []uint16{tls.VersionTLS12, tls.VersionTLS13}, nil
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
		if minimum == 0 {
			minimum = tls.VersionTLS12
		}
		if maximum == 0 {
			maximum = tls.VersionTLS13
		}
		if minimum > maximum {
			return nil, fmt.Errorf("invalid TLS version range")
		}
		var versions []uint16
		for version := minimum; version <= maximum; version++ {
			versions = append(versions, version)
		}
		return versions, nil
	default:
		return nil, fmt.Errorf("unsupported TLS version mode %q", settings.VersionMode)
	}
}

// ParseTLSVersion parses an optional TLS version selection such as "1.2".
func ParseTLSVersion(value string) (uint16, error) {
	switch strings.TrimSpace(value) {
	case "":
		return 0, nil
	case "1.0":
		return tls.VersionTLS10, nil
	case "1.1":
		return tls.VersionTLS11, nil
	case "1.2":
		return tls.VersionTLS12, nil
	case "1.3":
		return tls.VersionTLS13, nil
	default:
		return 0, fmt.Errorf("unknown TLS version %q; SSL is unsupported", value)
	}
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

// ParseCipherSuites parses a default, empty, or comma-separated suite selection.
// The boolean reports whether the selection was explicit. On error, the slice
// contains the selections parsed before the invalid entry.
func ParseCipherSuites(value string) ([]uint16, bool, error) {
	value = strings.TrimSpace(value)
	if value == "" || strings.EqualFold(value, "default") {
		return nil, false, nil
	}
	if strings.EqualFold(value, "none") {
		return []uint16{}, true, nil
	}
	selected := []uint16{}
	seen := make(map[uint16]bool)
	for _, name := range strings.Split(value, ",") {
		name = strings.TrimSpace(name)
		found := false
		for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
			if name == suite.Name {
				if seen[suite.ID] {
					return selected, true, fmt.Errorf("duplicate cipher suite %q", name)
				}
				seen[suite.ID] = true
				selected = append(selected, suite.ID)
				found = true
				break
			}
		}
		if !found {
			return selected, true, fmt.Errorf("cipher suite %q is unsupported or locally unavailable", name)
		}
	}
	return selected, true, nil
}

// ParseTLS13CipherSuites parses a default, empty, or comma-separated TLS 1.3
// cipher-suite selection. The boolean reports whether the selection is
// explicit.
func ParseTLS13CipherSuites(value string) ([]uint16, bool, error) {
	value = strings.TrimSpace(value)
	if value == "" || strings.EqualFold(value, "default") {
		return nil, false, nil
	}
	if strings.EqualFold(value, "none") {
		return []uint16{}, true, nil
	}
	selected := []uint16{}
	seen := make(map[uint16]bool)
	for _, name := range strings.Split(value, ",") {
		name = strings.TrimSpace(name)
		var id uint16
		for _, suite := range httpscheck.TLS13CipherSuiteCatalog() {
			if name == suite.Name {
				id = suite.ID
				break
			}
		}
		if id == 0 {
			return selected, true, fmt.Errorf("TLS 1.3 cipher suite %q is unsupported or locally unavailable", name)
		}
		if seen[id] {
			return selected, true, fmt.Errorf("duplicate TLS 1.3 cipher suite %s", name)
		}
		seen[id] = true
		selected = append(selected, id)
	}
	return selected, true, nil
}

func isClassicalGroup(group tls.CurveID) bool {
	return group == tls.X25519 || group == tls.CurveP256 || group == tls.CurveP384 || group == tls.CurveP521
}

func isHybridGroup(group tls.CurveID) bool {
	return group == tls.X25519MLKEM768 || group == tls.SecP256r1MLKEM768 || group == tls.SecP384r1MLKEM1024
}

// ParseGroups parses a default, empty, or comma-separated group selection.
// The boolean reports whether the selection was explicit. On error, the slice
// contains the selections parsed before the invalid entry.
func ParseGroups(value string) ([]tls.CurveID, bool, error) {
	value = strings.TrimSpace(value)
	if value == "" || strings.EqualFold(value, "default") {
		return nil, false, nil
	}
	if strings.EqualFold(value, "none") {
		return []tls.CurveID{}, true, nil
	}
	available := []tls.CurveID{
		tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521,
		tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024,
	}
	selected := []tls.CurveID{}
	seen := make(map[tls.CurveID]bool, len(strings.Split(value, ",")))
	for _, name := range strings.Split(value, ",") {
		name = strings.TrimSpace(name)
		found := false
		for _, id := range available {
			if name == id.String() {
				if seen[id] {
					return selected, true, fmt.Errorf("duplicate key exchange group %s", name)
				}
				seen[id] = true
				selected = append(selected, id)
				found = true
				break
			}
		}
		if !found {
			return selected, true, fmt.Errorf("group %q is unsupported or locally unavailable", name)
		}
	}
	return selected, true, nil
}

func parseDiscoveryVersions(value string) ([]uint16, error) {
	versions, err := discoveryversions.Parse(value)
	if err != nil {
		parseError, ok := err.(*discoveryversions.ParseError)
		if !ok {
			return nil, err
		}
		switch parseError.Kind {
		case discoveryversions.InvalidToken:
			return nil, fmt.Errorf("invalid discovery version %q", parseError.TrimmedToken)
		case discoveryversions.DuplicateToken:
			return nil, fmt.Errorf("duplicate discovery version %q", parseError.TrimmedToken)
		default:
			return nil, err
		}
	}
	return versions, err
}

func selectedRange(settings TLSSettings) (uint16, uint16) {
	minimum, _ := ParseTLSVersion(settings.Minimum)
	maximum, _ := ParseTLSVersion(settings.Maximum)
	if minimum == 0 {
		minimum = tls.VersionTLS12
	}
	if maximum == 0 {
		maximum = tls.VersionTLS13
	}
	return minimum, maximum
}

func sameGroupSet(left, right []tls.CurveID) bool {
	if len(left) != len(right) {
		return false
	}
	selected := make(map[tls.CurveID]bool, len(left))
	for _, group := range left {
		selected[group] = true
	}
	for _, group := range right {
		if !selected[group] {
			return false
		}
	}
	return true
}
