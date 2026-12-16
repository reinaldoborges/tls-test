package tui

import (
	"errors"
	"fmt"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

type persistenceMode uint8

const (
	persistenceInactive persistenceMode = iota
	persistenceSavePath
	persistenceLoadPath
	persistenceConfirmOverwrite
)

type persistencePrompt struct {
	mode   persistenceMode
	path   textinput.Model
	status string
	config testconfig.Config
}

func newPersistencePrompt() persistencePrompt {
	path := textinput.New()
	path.Prompt = "Configuration file: "
	path.Placeholder = "path/to/configuration.json"
	path.SetWidth(72)
	path.CharLimit = 4096
	return persistencePrompt{path: path}
}

func (m *Model) beginPersistence(mode persistenceMode) tea.Cmd {
	m.persistence.mode = mode
	m.persistence.status = ""
	m.persistence.path.SetValue("")
	return m.persistence.path.Focus()
}

func (m Model) updatePersistence(message tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if message.Code == tea.KeyEscape {
		m.persistence.mode = persistenceInactive
		m.persistence.status = "Configuration action cancelled."
		return m, nil
	}
	if m.persistence.mode == persistenceConfirmOverwrite && message.Code != tea.KeyEnter {
		return m, nil
	}
	if message.Code != tea.KeyEnter {
		var command tea.Cmd
		m.persistence.path, command = m.persistence.path.Update(message)
		return m, command
	}
	path := strings.TrimSpace(m.persistence.path.Value())
	if path == "" {
		m.persistence.status = "Configuration path is required."
		return m, nil
	}
	switch m.persistence.mode {
	case persistenceSavePath:
		config, err := m.configurationForSave()
		if err != nil {
			m.persistence.status = err.Error()
			return m, nil
		}
		err = testconfig.Save(path, config, false)
		if errors.Is(err, testconfig.ErrAlreadyExists) {
			m.persistence.mode = persistenceConfirmOverwrite
			m.persistence.config = config
			m.persistence.status = ""
			return m, nil
		}
		m.persistence.mode = persistenceInactive
		if err != nil {
			m.persistence.status = err.Error()
		} else {
			m.persistence.status = "Configuration saved."
		}
		return m, nil
	case persistenceLoadPath:
		config, err := testconfig.Load(path)
		if err != nil {
			m.persistence.mode = persistenceInactive
			m.persistence.status = err.Error()
			return m, nil
		}
		m.applyConfiguration(config)
		m.persistence.mode = persistenceInactive
		m.persistence.status = fmt.Sprintf("Loaded %s configuration into editable inputs. Choose an operation and start it explicitly.", config.Operation)
		return m, nil
	case persistenceConfirmOverwrite:
		err := testconfig.Save(path, m.persistence.config, true)
		m.persistence.mode = persistenceInactive
		if err != nil {
			m.persistence.status = err.Error()
		} else {
			m.persistence.status = "Configuration saved."
		}
		return m, nil
	default:
		return m, nil
	}
}

func (m Model) configurationForSave() (testconfig.Config, error) {
	settings := testconfig.TLSSettings{
		Minimum:       m.tlsInputs[0].Value(),
		Maximum:       m.tlsInputs[1].Value(),
		CipherSuites:  m.tlsInputs[2].Value(),
		AllowLegacy:   m.tlsInputs[3].Value(),
		AllowInsecure: m.tlsInputs[4].Value(),
		Groups:        m.tlsInputs[5].Value(),
		DisableHybrid: m.tlsInputs[6].Value(),
	}
	if _, err := parseTLSInputs(m.tlsInputs); err != nil {
		return testconfig.Config{}, err
	}
	config := testconfig.Config{
		FormatVersion:     testconfig.CurrentFormatVersion,
		Operation:         m.configOperation,
		URL:               m.input.Value(),
		TrustPolicy:       trustPolicy(m.trust),
		TLS:               settings,
		DiscoveryVersions: m.tlsInputs[7].Value(),
	}
	if m.hasEmbeddedCA {
		config.AdditionalCAPEM = append([]byte(nil), m.embeddedCAPEM...)
	} else if strings.TrimSpace(m.caInput.Value()) != "" {
		ca, err := readCAFile(m.caInput.Value())
		if err != nil {
			return testconfig.Config{}, err
		}
		config.AdditionalCAPEM = ca
	}
	if err := config.Validate(); err != nil {
		return testconfig.Config{}, err
	}
	return config, nil
}

func (m *Model) applyConfiguration(config testconfig.Config) {
	m.input.SetValue(config.URL)
	m.trust = trustModeForPolicy(config.TrustPolicy)
	m.tlsInputs[0].SetValue(config.TLS.Minimum)
	m.tlsInputs[1].SetValue(config.TLS.Maximum)
	m.tlsInputs[2].SetValue(config.TLS.CipherSuites)
	m.tlsInputs[3].SetValue(config.TLS.AllowLegacy)
	m.tlsInputs[4].SetValue(config.TLS.AllowInsecure)
	m.tlsInputs[5].SetValue(config.TLS.Groups)
	m.tlsInputs[6].SetValue(config.TLS.DisableHybrid)
	m.tlsInputs[7].SetValue(config.DiscoveryVersions)
	m.configOperation = config.Operation
	m.embeddedCAPEM = append([]byte(nil), config.AdditionalCAPEM...)
	m.hasEmbeddedCA = len(m.embeddedCAPEM) > 0
	if m.hasEmbeddedCA {
		m.caInput.SetValue("[embedded CA certificates]")
	} else {
		m.caInput.SetValue("")
	}
}

func trustPolicy(mode trustMode) testconfig.TrustPolicy {
	switch mode {
	case trustSystemAndCustom:
		return testconfig.TrustSystemAndCustom
	case trustCustomOnly:
		return testconfig.TrustCustomOnly
	case trustUnverified:
		return testconfig.TrustUnverified
	default:
		return testconfig.TrustSystem
	}
}

func trustModeForPolicy(policy testconfig.TrustPolicy) trustMode {
	switch policy {
	case testconfig.TrustSystemAndCustom:
		return trustSystemAndCustom
	case testconfig.TrustCustomOnly:
		return trustCustomOnly
	case testconfig.TrustUnverified:
		return trustUnverified
	default:
		return trustSystem
	}
}

func (m Model) persistenceView() string {
	var content strings.Builder
	switch m.persistence.mode {
	case persistenceSavePath:
		content.WriteString("\nSave test configuration. WARNING: URLs and queries may contain sensitive data.\n")
		content.WriteString(m.persistence.path.View())
		content.WriteString("\nPress Enter to save; Esc cancels.\n")
	case persistenceLoadPath:
		content.WriteString("\nLoad a configuration into editable inputs only; no network request will be made.\n")
		content.WriteString(m.persistence.path.View())
		content.WriteString("\nPress Enter to load; Esc cancels.\n")
	case persistenceConfirmOverwrite:
		fmt.Fprintf(&content, "\nWARNING: URLs and queries may contain sensitive data. Overwrite %q? Press Enter to confirm or Esc to cancel.\n", m.persistence.path.Value())
	case persistenceInactive:
	}
	if m.persistence.status != "" {
		fmt.Fprintf(&content, "\n%s\n", m.persistence.status)
	}
	return content.String()
}
