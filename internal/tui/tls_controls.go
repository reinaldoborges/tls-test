package tui

import (
	"crypto/tls"
	"fmt"
	"strings"

	"charm.land/bubbles/v2/textinput"
	"github.com/reinaldoborges/tls-test/internal/discoveryversions"
	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func newTLSInputs() []textinput.Model {
	labels := []string{"Min TLS (default 1.2): ", "Max TLS (default 1.3): ", "TLS 1.0–1.2 Cipher suites (default/none/names): ", "Allow legacy TLS 1.0/1.1? (yes/no): ", "Allow insecure suites? (yes/no): ", "Groups (default/none/names): ", "Disable hybrid groups? (yes/no): ", "Discovery versions (e.g. 1.2,1.3): ", "TLS signature schemes (default/none/names): "}
	inputs := make([]textinput.Model, len(labels))
	for i, label := range labels {
		inputs[i] = textinput.New()
		inputs[i].Prompt = label
		inputs[i].SetWidth(72)
		inputs[i].CharLimit = 4096
	}
	return inputs
}

func parseTLSInputs(inputs []textinput.Model) (httpscheck.TLSOptions, error) {
	options, err := parseTLSInputsWithoutCiphers(inputs)
	if err != nil {
		return options, err
	}
	options.CipherSuites, _, err = testconfig.ParseCipherSuites(inputs[2].Value())
	return options, err
}

func parseTLSInputsWithoutCiphers(inputs []textinput.Model) (httpscheck.TLSOptions, error) {
	var options httpscheck.TLSOptions
	var err error
	if options.MinVersion, err = testconfig.ParseTLSVersion(inputs[0].Value()); err != nil {
		return options, err
	}
	if options.MaxVersion, err = testconfig.ParseTLSVersion(inputs[1].Value()); err != nil {
		return options, err
	}
	if options.AllowLegacy, err = testconfig.ParseOptIn(inputs[3].Value()); err != nil {
		return options, err
	}
	if options.AllowInsecureCiphers, err = testconfig.ParseOptIn(inputs[4].Value()); err != nil {
		return options, err
	}
	if options.DisableHybrid, err = testconfig.ParseOptIn(inputs[6].Value()); err != nil {
		return options, err
	}
	if options.Groups, _, err = testconfig.ParseGroups(inputs[5].Value()); err != nil {
		return options, err
	}
	if options.CipherSuites, _, err = testconfig.ParseCipherSuites(inputs[2].Value()); err != nil {
		return options, err
	}
	options.SignatureSchemes, _, err = httpscheck.ParseSignatureSchemes(inputs[8].Value())
	return options, err
}

func signatureSelectorInput(mode, selections string) string {
	if mode != "explicit" {
		return "default"
	}
	if strings.TrimSpace(selections) == "" {
		return "none"
	}
	return selections
}

func (m Model) tlsOptions() (httpscheck.TLSOptions, error) {
	options, err := parseTLSInputsWithoutCiphers(m.tlsInputs)
	if err != nil {
		return options, err
	}
	if m.versionMode == "explicit" {
		options.Versions, err = discoveryversions.Parse(m.versionSelections)
		if err == nil && options.Versions == nil {
			options.Versions = []uint16{}
		}
	}
	if err != nil {
		return options, err
	}
	if m.cipherMode == "" {
		options.CipherSuites, _, err = testconfig.ParseCipherSuites(m.tlsInputs[2].Value())
		options.AllowInsecureCiphers = options.AllowLegacy
	} else if m.cipherMode == "explicit" {
		versions, versionErr := (testconfig.TLSSettings{
			Minimum: m.tlsInputs[0].Value(), Maximum: m.tlsInputs[1].Value(),
			VersionMode: m.versionMode, Versions: m.versionSelections,
		}).ActiveVersions()
		if versionErr != nil {
			return options, versionErr
		}
		for _, version := range versions {
			if version < tls.VersionTLS13 {
				var explicit bool
				options.CipherSuites, explicit, err = testconfig.ParseCipherSuites(m.tlsInputs[2].Value())
				if err == nil && !explicit {
					options.CipherSuites = []uint16{}
				}
				options.AllowInsecureCiphers = options.AllowLegacy
				break
			}
		}
	} else if m.cipherMode != "default" {
		return options, fmt.Errorf("unsupported cipher suite mode %q", m.cipherMode)
	}
	if err == nil {
		var suites []uint16
		var explicit bool
		suites, explicit, err = testconfig.ParseTLS13CipherSuites(m.tls13CipherSuites)
		if err == nil && m.tls13CipherSuiteMode == "explicit" {
			if !explicit {
				suites = []uint16{}
			}
			options.TLS13CipherSuites = suites
		}
	}
	return options, err
}

func requestedTLSVersions(options httpscheck.TLSOptions) string {
	if options.Versions != nil {
		names := make([]string, 0, len(options.Versions))
		for _, version := range options.Versions {
			names = append(names, tls.VersionName(version))
		}
		return strings.Join(names, ", ")
	}
	if options.MinVersion == 0 && options.MaxVersion == 0 {
		return "default (TLS 1.2–1.3)"
	}
	return defaultValue(options.MinVersion) + "–" + defaultValue(options.MaxVersion)
}

func writeTLSControls(content *strings.Builder, inputs []textinput.Model, catalog bool, page int) {
	for _, input := range inputs {
		fmt.Fprintln(content, input.View())
	}
	content.WriteString("Versions form a contiguous range; intermediate versions cannot be excluded. SSL is unsupported.\n")
	content.WriteString("Warning: TLS 1.0/1.1 and insecure suites are unsafe; opt in only for authorized diagnostics.\n")
	content.WriteString("TLS 1.0–1.2 suites are independent of TLS 1.3 suites. Go cannot enforce explicit TLS 1.3 suite selections; OpenSSL is unavailable.\n")
	content.WriteString("Enter comma-separated TLS 1.0–1.2 suite names; Ctrl+L toggles the suite catalog.\n")
	content.WriteString("Groups: X25519, CurveP256, CurveP384, CurveP521, X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024 (pure PQC, explicit only).\n")
	content.WriteString("Use comma-separated names, default, or none; hybrid exchange is not hybrid authentication.\n")
	content.WriteString("Signature schemes: IANA names; explicit Go offers are unavailable because crypto/tls has no client offer control.\n")
	if !catalog {
		return
	}
	var older []*tls.CipherSuite
	for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if len(suite.SupportedVersions) == 1 && suite.SupportedVersions[0] == tls.VersionTLS13 {
			continue
		}
		older = append(older, suite)
	}
	const pageSize = 8
	pages := (len(older) + pageSize - 1) / pageSize
	page %= pages
	fmt.Fprintf(content, "Implemented TLS 1.0–1.2 suites, page %d/%d (* insecure; Ctrl+N next):\n", page+1, pages)
	for _, suite := range older[page*pageSize : min((page+1)*pageSize, len(older))] {
		marker := ""
		if suite.Insecure {
			marker = " *"
		}
		fmt.Fprintf(content, "  %s%s\n", suite.Name, marker)
	}
}
