package tui

import (
	"errors"
	"fmt"
	"reflect"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

type persistenceMode uint8

const (
	persistenceInactive persistenceMode = iota
	persistenceSavePath
	persistenceLoadPath
	persistenceConfirmOverwrite
	persistenceConfirmDiscard
)

type persistencePrompt struct {
	mode     persistenceMode
	path     textinput.Model
	status   string
	config   testconfig.Config
	baseline inputSnapshot
	lastPath string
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
	return m.persistence.path.Focus()
}

func (m Model) updatePersistence(message tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if message.Code == tea.KeyEscape {
		m.persistence.mode = persistenceInactive
		m.persistence.status = "Configuration action cancelled."
		return m, nil
	}
	if (m.persistence.mode == persistenceConfirmOverwrite || m.persistence.mode == persistenceConfirmDiscard) && message.Code != tea.KeyEnter {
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
			m.finishSave(path, config)
		}
		return m, nil
	case persistenceLoadPath:
		config, err := testconfig.Load(path)
		if err != nil {
			m.persistence.mode = persistenceInactive
			m.persistence.status = err.Error()
			return m, nil
		}
		if m.configurationDirty() {
			m.persistence.config = config
			m.persistence.mode = persistenceConfirmDiscard
			return m, nil
		}
		m.finishLoad(path, config)
		return m, nil
	case persistenceConfirmOverwrite:
		err := testconfig.Save(path, m.persistence.config, true)
		m.persistence.mode = persistenceInactive
		if err != nil {
			m.persistence.status = err.Error()
		} else {
			m.finishSave(path, m.persistence.config)
		}
		return m, nil
	case persistenceConfirmDiscard:
		m.finishLoad(path, m.persistence.config)
		return m, nil
	default:
		return m, nil
	}
}

func (m *Model) finishSave(path string, config testconfig.Config) {
	if !m.hasEmbeddedCA && len(config.AdditionalCAPEM) > 0 {
		m.caSource = m.caInput.Value()
		m.embeddedCAPEM = append([]byte(nil), config.AdditionalCAPEM...)
		m.hasEmbeddedCA = true
	}
	m.persistence.baseline = m.formSnapshot()
	m.persistence.lastPath = path
	m.persistence.status = fmt.Sprintf("Configuration saved to %s.", path)
}

func (m Model) formSnapshot() inputSnapshot {
	snapshot := m.inputSnapshot(httpscheck.TLSOptions{})
	if snapshot.hasEmbeddedCA {
		snapshot.caPath = ""
	}
	return snapshot
}

func (m Model) configurationDirty() bool {
	return !reflect.DeepEqual(m.formSnapshot(), m.persistence.baseline)
}

func (m *Model) finishLoad(path string, config testconfig.Config) {
	m.applyInputSnapshot(snapshotFromTestConfig(config))
	m.persistence.baseline = m.formSnapshot()
	m.persistence.lastPath = path
	m.persistence.mode = persistenceInactive
	m.persistence.status = fmt.Sprintf("Loaded %s configuration from %s into editable inputs. Choose an operation and start it explicitly.", config.Operation, path)
}

func (m Model) configurationForSave() (testconfig.Config, error) {
	snapshot := m.formSnapshot()
	var ca []byte
	var err error
	if snapshot.hasEmbeddedCA {
		ca = snapshot.embeddedCAPEM
	} else if strings.TrimSpace(snapshot.caPath) != "" {
		ca, err = readCAFile(snapshot.caPath)
		if err != nil {
			return testconfig.Config{}, err
		}
	}
	config := snapshot.testConfig(ca)
	if err := config.Validate(); err != nil {
		return testconfig.Config{}, err
	}
	return config, nil
}

func (m *Model) applyInputSnapshot(snapshot inputSnapshot) {
	m.input.SetValue(snapshot.url)
	m.backend = httpscheck.SelectedBackend(snapshot.backend)
	m.trust = snapshot.trust
	m.tlsInputs[0].SetValue(snapshot.settings.Minimum)
	m.tlsInputs[1].SetValue(snapshot.settings.Maximum)
	m.versionMode = snapshot.settings.VersionMode
	m.versionSelections = snapshot.settings.Versions
	m.versionInitialized = snapshot.settings.VersionInitialized
	m.versionSnapshot = snapshot.settings.VersionSnapshot
	m.cipherMode = snapshot.settings.CipherMode
	m.cipherInitialized = snapshot.settings.CipherInitialized
	m.tls13CipherSuiteMode = snapshot.settings.TLS13CipherSuiteMode
	m.tls13CipherSuites = snapshot.settings.TLS13CipherSuites
	m.tls13CipherSuiteInitialized = snapshot.settings.TLS13CipherSuiteInitialized
	m.tls13CipherSuiteSnapshot = snapshot.settings.TLS13CipherSuiteSnapshot
	m.signatureMode = snapshot.settings.SignatureMode
	m.signatureSelections = snapshot.settings.SignatureSchemes
	m.signatureInitialized = snapshot.settings.SignatureInitialized
	m.groupMode = snapshot.settings.GroupMode
	m.groupSelections = snapshot.settings.GroupSelections
	m.tlsInputs[2].SetValue(snapshot.settings.CipherSuites)
	m.tlsInputs[3].SetValue(snapshot.settings.AllowLegacy)
	m.tlsInputs[4].SetValue(snapshot.settings.AllowInsecure)
	m.tlsInputs[5].SetValue(snapshot.settings.Groups)
	m.tlsInputs[6].SetValue(snapshot.settings.DisableHybrid)
	m.tlsInputs[7].SetValue(snapshot.discoveryVersions)
	m.tlsInputs[8].SetValue(signatureSelectorInput(m.signatureMode, m.signatureSelections))
	m.configOperation = snapshot.operation
	m.embeddedCAPEM = append([]byte(nil), snapshot.embeddedCAPEM...)
	m.hasEmbeddedCA = snapshot.hasEmbeddedCA
	m.caSource = ""
	m.caStatus = ""
	m.caInput.SetValue(snapshot.caPath)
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
	return m.persistenceViewWithActions(false)
}

func (m Model) persistenceViewWithActions(boxed bool) string {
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
		if boxed {
			writeControlButtonPair(&content, false, "Overwrite", false, "Cancel")
		} else {
			content.WriteString("[ Overwrite ]    [ Cancel ]\n")
		}
	case persistenceConfirmDiscard:
		fmt.Fprintf(&content, "\nDiscard unsaved changes and load %q? Press Enter to confirm or Esc to cancel.\n", m.persistence.path.Value())
		if boxed {
			writeControlButtonPair(&content, false, "Discard and load", false, "Cancel")
		} else {
			content.WriteString("[ Discard and load ]    [ Cancel ]\n")
		}
	case persistenceInactive:
	}
	if m.persistence.status != "" {
		fmt.Fprintf(&content, "\n%s\n", m.persistence.status)
	}
	return content.String()
}
