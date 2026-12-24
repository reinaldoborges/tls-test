package tui

import (
	"fmt"
	"strings"

	"charm.land/bubbles/v2/textinput"

	"github.com/reinaldoborges/tls-test/internal/operation"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func newTLSInputs() []textinput.Model {
	labels := []string{
		"Min TLS (draft): ",
		"Max TLS (draft): ",
		"TLS 1.0–1.2 cipher suites (draft): ",
		"Allow legacy TLS 1.0/1.1? (yes/no): ",
		"Allow insecure suites? (yes/no): ",
		"Groups (draft): ",
		"Disable hybrid groups? (yes/no): ",
		"Discovery versions (draft): ",
		"TLS signature schemes (draft): ",
	}
	inputs := make([]textinput.Model, len(labels))
	for i, label := range labels {
		inputs[i] = textinput.New()
		inputs[i].Prompt = label
		inputs[i].SetWidth(72)
		inputs[i].CharLimit = 4096
	}
	return inputs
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

func (m Model) tlsOptions() (operation.Offer, error) {
	settings := testconfig.TLSSettings{
		Minimum: m.tlsInputs[0].Value(), Maximum: m.tlsInputs[1].Value(),
		VersionMode: m.versionMode, Versions: m.versionSelections,
		VersionInitialized: m.versionInitialized, VersionSnapshot: m.versionSnapshot,
		CipherMode: m.cipherMode, CipherInitialized: m.cipherInitialized,
		CipherSuites:         m.tlsInputs[2].Value(),
		TLS13CipherSuiteMode: m.tls13CipherSuiteMode, TLS13CipherSuites: m.tls13CipherSuites,
		TLS13CipherSuiteInitialized: m.tls13CipherSuiteInitialized,
		TLS13CipherSuiteSnapshot:    m.tls13CipherSuiteSnapshot,
		SignatureMode:               m.signatureMode, SignatureSchemes: m.signatureSelections,
		SignatureInitialized: m.signatureInitialized,
		GroupMode:            m.groupMode, GroupSelections: m.groupSelections,
		Groups: m.tlsInputs[5].Value(), AllowLegacy: m.tlsInputs[3].Value(),
		AllowInsecure: m.tlsInputs[4].Value(), DisableHybrid: m.tlsInputs[6].Value(),
	}
	if value := strings.TrimSpace(m.tlsInputs[8].Value()); value != "" && !strings.EqualFold(value, "default") {
		settings.SignatureMode = "explicit"
		if !strings.EqualFold(value, "none") {
			settings.SignatureSchemes = value
		}
	}
	if err := settings.ValidateDraft(); err != nil {
		return operation.Offer{}, err
	}
	versions, err := settings.ActiveVersions()
	if err != nil {
		return operation.Offer{}, err
	}
	offer := operation.Offer{Versions: versions}
	legacyVersionActive := len(versions) == 0
	for _, version := range versions {
		if version != operation.TLS13 {
			legacyVersionActive = true
			break
		}
	}
	if legacyVersionActive && (settings.CipherMode == "explicit" || settings.CipherMode == "" &&
		strings.TrimSpace(settings.CipherSuites) != "" && !strings.EqualFold(strings.TrimSpace(settings.CipherSuites), "default")) {
		names, _, parseErr := testconfig.ParseCipherSuites(settings.CipherSuites)
		if parseErr != nil {
			return operation.Offer{}, parseErr
		}
		offer.CipherSuites = names
	}
	if settings.TLS13CipherSuiteMode == "explicit" {
		names, _, parseErr := testconfig.ParseTLS13CipherSuites(settings.TLS13CipherSuites)
		if parseErr != nil {
			return operation.Offer{}, parseErr
		}
		offer.TLS13CipherSuites = names
	}
	groupSelections := settings.GroupSelections
	if groupSelections == "" {
		groupSelections = settings.Groups
	}
	if settings.GroupMode == "explicit" || settings.GroupMode == "" &&
		strings.TrimSpace(groupSelections) != "" && !strings.EqualFold(strings.TrimSpace(groupSelections), "default") {
		names, _, parseErr := testconfig.ParseGroups(groupSelections)
		if parseErr != nil {
			return operation.Offer{}, parseErr
		}
		offer.Groups = names
	}
	if settings.SignatureMode == "explicit" {
		names, parseErr := operation.ParseOfferNames(settings.SignatureSchemes)
		if parseErr != nil {
			return operation.Offer{}, fmt.Errorf("invalid signature scheme draft: %w", parseErr)
		}
		offer.SignatureSchemes = make([]operation.SignatureScheme, len(names))
		for i, name := range names {
			offer.SignatureSchemes[i] = operation.SignatureScheme(name)
		}
	}
	return offer, operation.ValidateOffer(offer)
}

func requestedTLSVersions(offer operation.Offer) string {
	if len(offer.Versions) == 0 {
		return "unspecified; no local default is assumed"
	}
	versions := make([]string, len(offer.Versions))
	for i, version := range offer.Versions {
		versions[i] = string(version)
	}
	return strings.Join(versions, ", ")
}

func writeTLSControls(content *strings.Builder, inputs []textinput.Model, catalog bool, page int) {
	for _, input := range inputs {
		fmt.Fprintln(content, input.View())
	}
	content.WriteString("TLS protocol choices are backend-neutral drafts; executability and compatibility cannot currently be assessed.\n")
	content.WriteString("SSL is not a TLS version.\n")
	content.WriteString("Warning: TLS 1.0/1.1 and insecure suites are unsafe; opt in only for authorized diagnostics.\n")
	content.WriteString("TLS 1.0–1.2 suites are independent of TLS 1.3 suites. Unspecified means an empty offer; no backend defaults are assumed.\n")
	content.WriteString("Enter comma-separated TLS 1.0–1.2 suite names; Ctrl+L toggles the suite catalog.\n")
	content.WriteString("Groups: X25519, CurveP256, CurveP384, CurveP521, X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM1024 (draft names).\n")
	content.WriteString("Use comma-separated names, default (unspecified), or none; hybrid exchange is not hybrid authentication.\n")
	content.WriteString("Signature schemes are protocol-name drafts. This catalog is not exhaustive and does not establish support.\n")
	if !catalog {
		return
	}
	suites := operation.KnownLegacyCipherSuites()
	const pageSize = 4
	pages := (len(suites) + pageSize - 1) / pageSize
	page %= pages
	fmt.Fprintf(content, "Known TLS 1.0–1.2 cipher-suite names (non-exhaustive, not an execution claim), page %d/%d:\n", page+1, pages)
	for _, suite := range suites[page*pageSize : min((page+1)*pageSize, len(suites))] {
		fmt.Fprintf(content, "  %s\n", suite)
	}
}
