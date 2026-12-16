package tui

import (
	"crypto/tls"
	"fmt"
	"strings"

	"charm.land/bubbles/v2/textinput"
	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

func newTLSInputs() []textinput.Model {
	labels := []string{"Min TLS (default 1.2): ", "Max TLS (default 1.3): ", "Cipher suites (default/none/names): ", "Allow legacy TLS 1.0/1.1? (yes/no): ", "Allow insecure suites? (yes/no): "}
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
	var options httpscheck.TLSOptions
	parseVersion := func(value string) (uint16, error) {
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
	var err error
	if options.MinVersion, err = parseVersion(inputs[0].Value()); err != nil {
		return options, err
	}
	if options.MaxVersion, err = parseVersion(inputs[1].Value()); err != nil {
		return options, err
	}
	parseOptIn := func(value string) (bool, error) {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "", "no":
			return false, nil
		case "yes":
			return true, nil
		default:
			return false, fmt.Errorf("opt-in must be yes or no")
		}
	}
	if options.AllowLegacy, err = parseOptIn(inputs[3].Value()); err != nil {
		return options, err
	}
	if options.AllowInsecureCiphers, err = parseOptIn(inputs[4].Value()); err != nil {
		return options, err
	}
	value := strings.TrimSpace(inputs[2].Value())
	if value == "" || strings.EqualFold(value, "default") {
		return options, nil
	}
	options.CipherSuites = []uint16{}
	if strings.EqualFold(value, "none") {
		return options, nil
	}
	suites := append(tls.CipherSuites(), tls.InsecureCipherSuites()...)
	for _, name := range strings.Split(value, ",") {
		name = strings.TrimSpace(name)
		found := false
		for _, suite := range suites {
			if suite.Name == name {
				options.CipherSuites = append(options.CipherSuites, suite.ID)
				found = true
				break
			}
		}
		if !found {
			return options, fmt.Errorf("cipher suite %q is unsupported or locally unavailable", name)
		}
	}
	return options, nil
}

func writeTLSControls(content *strings.Builder, inputs []textinput.Model, catalog bool, page int) {
	for _, input := range inputs {
		fmt.Fprintln(content, input.View())
	}
	content.WriteString("Versions form a contiguous range; intermediate versions cannot be excluded. SSL is unsupported.\n")
	content.WriteString("Warning: TLS 1.0/1.1 and insecure suites are unsafe; opt in only for authorized diagnostics.\n")
	content.WriteString("Older-suite restrictions do not constrain TLS 1.3; individual TLS 1.3 suite selection is unsupported.\n")
	content.WriteString("Enter comma-separated suite names; Ctrl+L toggles the suite catalog.\n")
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
