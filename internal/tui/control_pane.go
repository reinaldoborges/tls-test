package tui

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
	"github.com/reinaldoborges/tls-test/internal/urlpolicy"
)

const (
	controlPaneMinimumWidth  = 80
	controlPaneMinimumHeight = 25
	controlPaneLabelWidth    = 15
)

const (
	controlPaneConfig = iota
	controlPaneExecution
	controlPaneReport
)

const controlPaneTabFocus = -1

type controlPaneResultMsg struct {
	runID  uint64
	result httpscheck.Result
}

type controlPaneDiscoveryResultMsg struct {
	runID  uint64
	result httpscheck.DiscoveryResult
}

const (
	controlPaneURLFocus = iota
	controlPaneMinimumFocus
	controlPaneMaximumFocus
	controlPaneCipherFocus
	controlPaneLegacyFocus
	controlPaneInsecureFocus
	controlPaneGroupsFocus
	controlPaneHybridFocus
	controlPaneSignatureFocus
	controlPaneCAFocus
	controlPaneOperationFocus
	controlPaneDiscoveryVersionsFocus
	controlPaneTrustFocus
	controlPaneBackendFocus
	controlPaneStartFocus
	controlPaneSaveFocus
	controlPaneLoadFocus
	controlPaneTLS13CipherFocus
	controlPaneCAReplaceFocus
	controlPaneConfigPathFocus
	controlPaneVersionsEditFocus
	controlPaneCipherEditFocus
	controlPaneTLS13EditFocus
	controlPaneGroupsEditFocus
	controlPaneSignatureEditFocus
)

var controlPaneGroupNames = []string{
	"X25519", "CurveP256", "CurveP384", "CurveP521", "X25519MLKEM768",
	"SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024",
}

func (m *ControlPaneModel) updateControlPaneExport(message tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	next, command := m.Model.updateExport(message)
	m.Model = next.(Model)
	if !m.exporting && m.reportExportFocused {
		m.scrollToReportExportAction()
	}
	return *m, command
}

func (m *ControlPaneModel) scrollToReportExportAction() {
	for index, line := range m.reportLines() {
		if strings.Contains(ansi.Strip(line), "Export Markdown") {
			m.reportScroll = max(0, index-max(4, m.height-9)+2)
			return
		}
	}
}

func isTextInputFocus(focus int) bool {
	switch focus {
	case controlPaneURLFocus, controlPaneCAFocus, controlPaneDiscoveryVersionsFocus,
		controlPaneConfigPathFocus:
		return true
	default:
		return false
	}
}

func isPolicyControlFocus(focus int) bool {
	switch focus {
	case controlPaneLegacyFocus, controlPaneInsecureFocus, controlPaneHybridFocus:
		return true
	default:
		return false
	}
}

func isControlButtonFocus(focus int) bool {
	switch focus {
	case controlPaneCAReplaceFocus, controlPaneStartFocus, controlPaneSaveFocus, controlPaneLoadFocus,
		controlPaneVersionsEditFocus, controlPaneCipherEditFocus, controlPaneTLS13EditFocus,
		controlPaneGroupsEditFocus, controlPaneSignatureEditFocus:
		return true
	default:
		return false
	}
}

func policyControlText(label, value, explanation string) string {
	mark := " "
	if enabled, err := testconfig.ParseOptIn(value); err == nil && enabled {
		mark = "x"
	}
	return fmt.Sprintf("[%s] %s (%s)", mark, label, explanation)
}

func (m *ControlPaneModel) setPolicyControl(focus int, enabled bool) {
	value := "no"
	if enabled {
		value = "yes"
	}
	switch focus {
	case controlPaneLegacyFocus:
		m.tlsInputs[3].SetValue(value)
	case controlPaneInsecureFocus:
		m.tlsInputs[4].SetValue(value)
	case controlPaneHybridFocus:
		m.tlsInputs[6].SetValue(value)
	default:
		return
	}
	m.validation = ""
}

func (m *ControlPaneModel) togglePolicyControl(focus int) {
	index := focus - controlPaneMinimumFocus
	enabled, _ := testconfig.ParseOptIn(m.tlsInputs[index].Value())
	m.setPolicyControl(focus, !enabled)
}

func controlPaneOperationDescription(operation testconfig.Operation) string {
	if operation == testconfig.DiscoveryOperation {
		return "Discovery performs bounded TLS handshakes; no HTTP request or exhaustive server inventory."
	}
	return "One HTTPS GET reports this negotiated connection only; it is not capability discovery."
}

func controlPaneBackendDescription() string {
	return "Go crypto/tls cannot constrain explicit TLS 1.3 cipher offers; OpenSSL has backend-specific offer limits."
}

func controlPaneTrustDescription(mode trustMode) string {
	switch mode {
	case trustSystemAndCustom:
		return "Verify certificate and hostname using system roots plus the selected custom CA."
	case trustCustomOnly:
		return "Verify certificate and hostname using only the selected custom CA."
	case trustUnverified:
		return "Disable certificate and hostname verification for this operation."
	default:
		return "Verify certificate and hostname using system roots."
	}
}

func controlPaneDiscoveryStatus(result httpscheck.DiscoveryResult) string {
	if result.Stopped != "" {
		if strings.Contains(strings.ToLower(result.Stopped), "cancel") {
			return "Discovery cancelled."
		}
		return "Discovery stopped: " + result.Stopped
	}
	return "Discovery completed."
}

func controlPaneOperationName(operation testconfig.Operation) string {
	if operation == testconfig.DiscoveryOperation {
		return "Server capability discovery"
	}
	return "HTTPS test"
}

func controlPaneStartLabel(operation testconfig.Operation) string {
	if operation == testconfig.DiscoveryOperation {
		return "server capability discovery"
	}
	return "HTTPS test"
}

func (m *ControlPaneModel) toggleOperation() {
	if m.configOperation == testconfig.HTTPSOperation {
		m.configOperation = testconfig.DiscoveryOperation
	} else {
		m.configOperation = testconfig.HTTPSOperation
	}
	m.validation = ""
}

func (m *Model) toggleBackend() {
	if httpscheck.SelectedBackend(m.backend) == httpscheck.BackendGo {
		m.backend = httpscheck.BackendOpenSSL
	} else {
		m.backend = httpscheck.BackendGo
	}
}

var controlPaneStyles = struct {
	panel    lipgloss.Style
	title    lipgloss.Style
	tab      lipgloss.Style
	tabFocus lipgloss.Style
	button   lipgloss.Style
	focused  lipgloss.Style
	warning  lipgloss.Style
}{
	panel: lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("#7c93b5")).
		Padding(0, 1),
	title: lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#dce6f2")),
	tab: lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color("#7c93b5")).Padding(0, 1),
	tabFocus: lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#f8fafc")).
		Border(lipgloss.ThickBorder()).BorderForeground(lipgloss.Color("#f8fafc")).Padding(0, 1),
	button: lipgloss.NewStyle().Foreground(lipgloss.Color("#dce6f2")).
		Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("#7c93b5")).Padding(0, 1),
	focused: lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#67e8f9")),
	warning: lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#fcd88d")),
}

// ControlPaneModel is the HTTPS and discovery control pane.
type ControlPaneModel struct {
	Model
	spinner              spinner.Model
	focus                int
	tabFocus             bool
	tabHeading           int
	area                 int
	configScroll         int
	executionScroll      int
	helpOpen             bool
	status               string
	validation           string
	runUnverified        bool
	reportURL            string
	requestedConfig      httpscheck.Config
	selectedGroups       []bool
	defaultGroupSelected bool
	reportScroll         int
	reportExportFocused  bool
	reportSection        int
	reportCollapsed      map[string]bool
	reportSearching      bool
	reportQuery          string
	reportSearchMessage  string
	reportMatchIndex     int
	reportSearchInput    textinput.Model
	selector             *capabilitySelector
	discoveryProgress    *atomic.Pointer[httpscheck.DiscoveryProgress]
	events               executionHistory
	progressEvents       *progressQueue
	runStarted           time.Time
	runElapsed           time.Duration
	runOperation         testconfig.Operation
	nextRunID            uint64
	activeRunID          uint64
	cancelRun            context.CancelFunc
	runCancelling        bool
	quitConfirm          bool
	quitPending          bool
}

// NewControlPaneModel creates the control-pane interface used by the application.
func NewControlPaneModel(service Service) ControlPaneModel {
	model := NewModel(service)
	model.width = controlPaneMinimumWidth
	model.height = controlPaneMinimumHeight
	model.input.SetWidth(48)
	model.caInput.SetWidth(48)
	model.persistence.path.SetWidth(48)
	model.input.Prompt = fmt.Sprintf("%-*s", controlPaneLabelWidth, "HTTPS URL:")
	model.caInput.Prompt = fmt.Sprintf("%-*s", controlPaneLabelWidth, "CA PEM file:")
	styleControlInput(&model.input)
	styleControlInput(&model.caInput)
	styleControlInput(&model.persistence.path)
	for i := range model.tlsInputs {
		model.tlsInputs[i].SetWidth(48)
		styleControlInput(&model.tlsInputs[i])
	}
	model.tlsInputs[3].Prompt = "Allow legacy TLS/insecure suites? (yes/no): "
	controlPane := ControlPaneModel{
		Model:                model,
		spinner:              spinner.New(spinner.WithSpinner(spinner.MiniDot)),
		status:               "Ready — no request has been made.",
		selectedGroups:       make([]bool, len(controlPaneGroupNames)),
		defaultGroupSelected: true,
		reportSearchInput:    textinput.New(),
	}
	controlPane.reportSearchInput.Prompt = "Search: "
	styleControlInput(&controlPane.reportSearchInput)
	controlPane.reportSearchInput.SetWidth(max(10, model.width-64))
	return controlPane
}

func styleControlInput(input *textinput.Model) {
	input.SetVirtualCursor(false)
	styles := input.Styles()
	styles.Focused.Placeholder = styles.Focused.Placeholder.Foreground(lipgloss.Color("#91a4bc"))
	styles.Blurred.Placeholder = styles.Blurred.Placeholder.Foreground(lipgloss.Color("#91a4bc"))
	input.SetStyles(styles)
}

// Init focuses the URL field without starting a request.
func (m ControlPaneModel) Init() tea.Cmd {
	return m.Model.Init()
}

// Update handles navigation, configuration, persistence, and explicit starts.
func (m ControlPaneModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch message := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = message.Width, message.Height
		inputWidth := max(10, m.width-36)
		m.input.SetWidth(inputWidth)
		m.caInput.SetWidth(inputWidth)
		m.persistence.path.SetWidth(inputWidth)
		for i := range m.tlsInputs {
			m.tlsInputs[i].SetWidth(inputWidth)
		}
		m.reportSearchInput.SetWidth(max(10, m.width-64))
		if m.exporting {
			m.exportInput.SetWidth(inputWidth)
		}
		m.ensureControlFocusVisible()
		return m, nil
	case controlPaneResultMsg:
		if !m.running || message.runID != m.activeRunID {
			return m, nil
		}
		result := message.result
		m.result = &result
		m.status = controlPaneStatus(result)
		if m.runCancelling && result.Failure != nil &&
			(result.Failure.Message == context.Canceled.Error() ||
				strings.HasSuffix(result.Failure.Message, ": "+context.Canceled.Error())) {
			m.status = "HTTPS test cancelled."
		}
		m.recordHTTPSResult(result)
		return m, m.finishRun()
	case controlPaneDiscoveryResultMsg:
		if !m.running || message.runID != m.activeRunID {
			return m, nil
		}
		result := message.result
		m.discovery = &result
		m.status = controlPaneDiscoveryStatus(result)
		m.drainProgress()
		m.recordDiscoveryResult(result)
		return m, m.finishRun()
	case spinner.TickMsg:
		if !m.running {
			return m, nil
		}
		var command tea.Cmd
		m.drainProgress()
		m.spinner, command = m.spinner.Update(message)
		return m, command
	case tea.KeyPressMsg:
		return m.updateKey(message)
	case tea.PasteMsg:
		if m.selector != nil {
			if m.selector.focus == selectorFilterFocus {
				var command tea.Cmd
				m.selector.filterInput, command = m.selector.filterInput.Update(message)
				m.selector.query = m.selector.filterInput.Value()
				m.selector.cursor = 0
				return m, command
			}
			return m, nil
		}
		if m.reportSearching {
			var command tea.Cmd
			m.reportSearchInput, command = m.reportSearchInput.Update(message)
			m.reportQuery = m.reportSearchInput.Value()
			return m, command
		}
		if m.exporting {
			if m.exportConfirm || m.exportFocus != exportPathFocus {
				return m, nil
			}
			var command tea.Cmd
			m.exportInput, command = m.exportInput.Update(msg)
			return m, command
		}
		if m.persistence.mode != persistenceInactive {
			if m.persistence.mode == persistenceConfirmOverwrite || m.persistence.mode == persistenceConfirmDiscard {
				return m, nil
			}
			var command tea.Cmd
			m.persistence.path, command = m.persistence.path.Update(msg)
			return m, command
		}
		if !m.running && m.area == controlPaneConfig {
			return m.updateFocusedInput(msg)
		}
		return m, nil
	case tea.MouseClickMsg:
		return m.updateMouseClick(message)
	case tea.MouseWheelMsg:
		m.updateMouseWheel(message)
		return m, nil
	default:
		if m.exporting {
			var command tea.Cmd
			m.exportInput, command = m.exportInput.Update(msg)
			return m, command
		}
		if m.persistence.mode != persistenceInactive {
			if m.persistence.mode == persistenceConfirmOverwrite || m.persistence.mode == persistenceConfirmDiscard {
				return m, nil
			}
			var command tea.Cmd
			m.persistence.path, command = m.persistence.path.Update(msg)
			return m, command
		}
		if m.running || m.area != controlPaneConfig {
			return m, nil
		}
		return m.updateFocusedInput(msg)
	}
}

func (m ControlPaneModel) updateKey(message tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	if m.quitPending {
		return m, nil
	}
	if m.running && message.Code == 'x' && message.Mod&tea.ModCtrl != 0 {
		m.requestRunCancellation()
		return m, nil
	}
	if message.Code == 'c' && message.Mod&tea.ModCtrl != 0 {
		if m.running {
			m.quitConfirm = true
			return m, nil
		}
		return m, tea.Quit
	}
	if m.quitConfirm {
		return m.updateQuitConfirmation(message)
	}
	if m.selector != nil {
		return m, m.updateSelector(message)
	}
	if m.persistence.mode != persistenceInactive {
		previousMode := m.persistence.mode
		next, command := m.Model.updatePersistence(message)
		m.Model = next.(Model)
		if (previousMode == persistenceLoadPath || previousMode == persistenceConfirmDiscard) &&
			m.persistence.mode == persistenceInactive && strings.HasPrefix(m.persistence.status, "Loaded ") {
			m.loadGroupSelection()
			m.persistence.baseline = m.formSnapshot()
		}
		if m.persistence.mode == persistenceInactive {
			m.scrollControlPaneToText("Configuration result:")
		}
		return m, command
	}
	if m.helpOpen {
		if message.Code == tea.KeyEscape {
			m.helpOpen = false
		}
		return m, nil
	}
	if m.reportSearching {
		return m.updateReportSearch(message)
	}
	if m.exporting {
		return m.updateControlPaneExport(message)
	}
	if message.Code == tea.KeyEscape {
		return m, tea.Quit
	}
	if message.Code == tea.KeyF1 {
		m.helpOpen = true
		return m, nil
	}
	switch message.Code {
	case tea.KeyF2:
		m.selectArea(controlPaneConfig)
		return m, nil
	case tea.KeyF3:
		m.selectArea(controlPaneExecution)
		return m, nil
	case tea.KeyF4:
		m.selectArea(controlPaneReport)
		return m, nil
	}
	if m.tabFocus {
		switch message.Code {
		case tea.KeyLeft:
			m.tabHeading = (m.tabHeading + 2) % 3
			return m, nil
		case tea.KeyRight:
			m.tabHeading = (m.tabHeading + 1) % 3
			return m, nil
		case tea.KeyEnter, tea.KeySpace:
			m.selectArea(m.tabHeading)
			return m, nil
		case tea.KeyUp, tea.KeyDown:
			if m.area == controlPaneReport {
				if sections := m.reportSections(); len(sections) > 0 {
					m.tabFocus = false
					m.reportExportFocused = false
					m.reportSection = 0
					if message.Code == tea.KeyUp {
						m.reportSection = len(sections) - 1
					}
					m.scrollToReportText(sections[m.reportSection].title, "")
					return m, nil
				}
			}
		case tea.KeyTab:
			m.tabFocus = false
			if m.area == controlPaneConfig {
				if message.Mod&tea.ModShift != 0 {
					fields := m.focusOrder()
					m.setFocus(fields[len(fields)-1])
				} else {
					m.setFocus(m.focusOrder()[0])
				}
				return m, m.focusCommand()
			}
			if m.area == controlPaneReport && (m.result != nil || m.discovery != nil) {
				m.reportExportFocused = message.Mod&tea.ModShift != 0
				if m.reportExportFocused {
					m.scrollToReportExportAction()
				} else if sections := m.reportSections(); len(sections) > 0 {
					m.reportSection = 0
					m.scrollToReportText(sections[0].title, "")
				}
			}
			return m, nil
		}
	}
	if message.Code == tea.KeyPgUp || message.Code == tea.KeyPgDown {
		if m.area == controlPaneConfig {
			if !m.running && isTextInputFocus(m.focus) {
				return m.updateFocusedInput(message)
			}
		}
		delta := max(1, m.height-9)
		if message.Code == tea.KeyPgUp {
			delta = -delta
		}
		m.scrollActivePane(delta)
		return m, nil
	}
	if m.area == controlPaneExecution && !m.tabFocus {
		switch message.Code {
		case 'f', 'F', tea.KeyEnd:
			m.followExecution()
			return m, nil
		case tea.KeyUp:
			m.scrollActivePane(-1)
			return m, nil
		case tea.KeyDown:
			m.scrollActivePane(1)
			return m, nil
		}
		if message.Mod&tea.ModCtrl != 0 && (message.Code == 'u' || message.Code == 'd') {
			delta := 8
			if message.Code == 'u' {
				delta = -delta
			}
			m.scrollActivePane(delta)
			return m, nil
		}
	}
	if m.running {
		return m, nil
	}
	if kind, ok := offerKindForFocus(m.focus); m.area == controlPaneConfig && ok &&
		(message.Code == tea.KeyLeft || message.Code == tea.KeyRight) {
		mode := "explicit"
		if message.Code == tea.KeyLeft {
			mode = "default"
		}
		m.changeOfferMode(kind, mode)
		return m, nil
	}
	if m.area == controlPaneConfig && isPolicyControlFocus(m.focus) &&
		(message.Code == tea.KeySpace || message.Code == tea.KeyLeft || message.Code == tea.KeyRight) {
		m.togglePolicyControl(m.focus)
		return m, nil
	}
	if message.Mod&tea.ModCtrl != 0 && m.area == controlPaneReport {
		if message.Code == 'u' || message.Code == 'd' {
			delta := 8
			if message.Code == 'u' {
				delta = -delta
			}
			m.scrollActivePane(delta)
			return m, nil
		}
	}
	if message.Mod&tea.ModCtrl != 0 {
		switch message.Code {
		case 't':
			m.cycleTrust(1)
			return m, nil
		case 'l':
			m.catalog = !m.catalog
			if m.catalog {
				m.scrollControlPaneToText("Implemented TLS")
			} else {
				m.ensureControlFocusVisible()
			}
			return m, nil
		case 'n':
			if m.catalog {
				m.catalogPage++
			}
			return m, nil
		}
	}
	if m.area == controlPaneReport && message.Code == tea.KeyTab {
		sections := m.reportSections()
		backward := message.Mod&tea.ModShift != 0
		if len(sections) == 0 || !m.reportExportFocused && backward && m.reportSection == 0 ||
			m.reportExportFocused && !backward {
			m.tabFocus = true
			m.tabHeading = m.area
			m.setFocus(controlPaneTabFocus)
			return m, nil
		}
		if m.reportExportFocused {
			m.reportExportFocused = false
			m.reportSection = len(sections) - 1
		} else if !backward && m.reportSection == len(sections)-1 {
			m.reportExportFocused = true
			m.scrollToReportExportAction()
			return m, nil
		} else if backward {
			m.reportSection--
		} else {
			m.reportSection++
		}
		m.scrollToReportText(sections[m.reportSection].title, "")
		return m, nil
	}
	if message.Code == tea.KeyTab {
		if message.Mod&tea.ModShift != 0 && m.area == controlPaneConfig &&
			m.focus == m.focusOrder()[0] {
			m.tabFocus = true
			m.tabHeading = m.area
			m.setFocus(controlPaneTabFocus)
			return m, nil
		}
		if message.Mod&tea.ModShift != 0 && m.area != controlPaneConfig {
			m.tabFocus = true
			m.tabHeading = m.area
			m.setFocus(controlPaneTabFocus)
			return m, nil
		}
		return m.moveFocus(message.Mod&tea.ModShift != 0)
	}
	if m.area != controlPaneConfig {
		if m.area == controlPaneReport && m.reportExportFocused && message.Code == tea.KeyEnter {
			return m.startControlPaneExport()
		}
		if m.area == controlPaneReport && m.reportExportFocused &&
			(message.Code == tea.KeyUp || message.Code == tea.KeyDown ||
				message.Code == tea.KeyLeft || message.Code == tea.KeyRight) {
			if sections := m.reportSections(); len(sections) > 0 {
				m.reportExportFocused = false
				m.reportSection = 0
				if message.Code == tea.KeyUp || message.Code == tea.KeyLeft {
					m.reportSection = len(sections) - 1
				}
				m.scrollToReportText(sections[m.reportSection].title, "")
				return m, nil
			}
		}
		if m.area == controlPaneReport && (m.result != nil || m.discovery != nil) && !m.reportExportFocused {
			if handled := m.updateReportNavigation(message); handled {
				return m, nil
			}
		}
		if m.area == controlPaneReport && message.Code == tea.KeyUp {
			m.reportScroll = max(0, m.reportScroll-1)
		} else if m.area == controlPaneReport && message.Code == tea.KeyDown {
			m.reportScroll = min(m.reportScroll+1, m.maximumReportScroll())
		}
		return m, nil
	}
	if message.Code == tea.KeySpace {
		_, isOffer := offerKindForFocus(m.focus)
		if isOffer || isControlButtonFocus(m.focus) {
			message.Code = tea.KeyEnter
		}
	}
	switch {
	case message.Code == tea.KeyEnter:
		if kind, ok := offerKindForFocus(m.focus); ok {
			mode := "explicit"
			if m.offerMode(kind) == "explicit" {
				mode = "default"
			}
			m.changeOfferMode(kind, mode)
			return m, nil
		}
		switch m.focus {
		case controlPaneVersionsEditFocus:
			m.openVersionSelector()
			return m, nil
		case controlPaneCipherEditFocus:
			m.openCipherSelector()
		case controlPaneTLS13EditFocus:
			m.openTLS13CipherSuiteSelector()
		case controlPaneSignatureEditFocus:
			m.openSignatureSelector()
		case controlPaneGroupsEditFocus:
			m.openGroupSelector()
			return m, nil
		case controlPaneOperationFocus:
			m.toggleOperation()
			return m, nil
		case controlPaneBackendFocus:
			m.toggleBackend()
			m.validation = ""
			return m, nil
		case controlPaneStartFocus:
			return m.start()
		case controlPaneSaveFocus:
			return m, m.Model.beginPersistence(persistenceSavePath)
		case controlPaneLoadFocus:
			return m, m.Model.beginPersistence(persistenceLoadPath)
		case controlPaneTrustFocus:
			m.cycleTrust(1)
			return m, nil
		case controlPaneLegacyFocus, controlPaneInsecureFocus, controlPaneHybridFocus:
			m.togglePolicyControl(m.focus)
		case controlPaneCAReplaceFocus:
			m.replaceCAFromFile()
			return m, nil
		}
	case m.focus == controlPaneOperationFocus &&
		(message.Code == tea.KeyLeft || message.Code == tea.KeyRight):
		m.toggleOperation()
		return m, nil
	case m.focus == controlPaneBackendFocus && (message.Code == tea.KeyLeft || message.Code == tea.KeyRight):
		m.toggleBackend()
		m.validation = ""
		return m, nil
	case m.focus == controlPaneTrustFocus && (message.Code == tea.KeyLeft || message.Code == tea.KeyRight):
		direction := 1
		if message.Code == tea.KeyLeft {
			direction = -1
		}
		m.cycleTrust(direction)
		return m, nil
	case message.Code == tea.KeyUp || message.Code == tea.KeyDown:
		backward := message.Code == tea.KeyUp
		return m.moveFocus(backward)
	}
	if m.focus >= controlPaneStartFocus && !isTextInputFocus(m.focus) {
		return m, nil
	}
	return m.updateFocusedInput(message)
}

func (m *ControlPaneModel) selectArea(area int) {
	m.area = area
	m.tabHeading = area
	m.tabFocus = false
	if area == controlPaneConfig && m.focus == controlPaneTabFocus {
		m.setFocus(m.focusOrder()[0])
	}
}

func (m *ControlPaneModel) requestRunCancellation() {
	if !m.running || m.runCancelling {
		return
	}
	m.drainProgress()
	m.runCancelling = true
	m.appendEvent(time.Now(), "Cancellation requested; awaiting result.")
	if m.runOperation == testconfig.DiscoveryOperation {
		m.status = "Cancelling server capability discovery…"
	} else {
		m.status = "Cancelling HTTPS test…"
	}
	if m.cancelRun != nil {
		m.cancelRun()
	}
}

func (m *ControlPaneModel) finishRun() tea.Cmd {
	if m.cancelRun != nil {
		m.cancelRun()
	}
	m.cancelRun = nil
	m.cancelDiscovery = nil
	m.discoveryProgress = nil
	m.progressEvents = nil
	m.runElapsed = time.Since(m.runStarted)
	m.running = false
	m.runCancelling = false
	m.activeRunID = 0
	if m.quitPending {
		return tea.Quit
	}
	m.quitConfirm = false
	return nil
}

func (m ControlPaneModel) updateQuitConfirmation(message tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch message.Code {
	case tea.KeyEscape, 'n', 'N':
		m.quitConfirm = false
	case tea.KeyEnter, tea.KeySpace, 'y', 'Y':
		m.quitConfirm = false
		m.quitPending = true
		m.requestRunCancellation()
	}
	return m, nil
}

func (m ControlPaneModel) updateMouseClick(message tea.MouseClickMsg) (tea.Model, tea.Cmd) {
	mouse := message.Mouse()
	if mouse.Button != tea.MouseLeft || m.helpOpen {
		return m, nil
	}
	if m.area == controlPaneReport && !m.exporting {
		lines := strings.Split(ansi.Strip(m.View().Content), "\n")
		if mouse.Y >= 0 && mouse.Y < len(lines) {
			line := lines[mouse.Y]
			if rawClickInText(line, mouse.X, "Clear search") {
				m.tabFocus = false
				m.clearReportSearch()
				return m, nil
			}
			if !m.reportSearching && rawClickInText(line, mouse.X, "Search reports") {
				m.tabFocus = false
				m.updateReportNavigation(tea.KeyPressMsg{Code: '/'})
				return m, nil
			}
			if m.reportSearching && rawClickInText(line, mouse.X, m.reportSearchInput.Prompt) {
				promptEnd := strings.Index(line, m.reportSearchInput.Prompt) + len(m.reportSearchInput.Prompt)
				m.reportSearchInput.SetCursor(max(0, mouse.X-ansi.StringWidth(line[:promptEnd])))
				return m, nil
			}
		}
	}
	if m.reportSearching {
		return m, nil
	}
	if m.quitConfirm {
		return m.updateQuitConfirmationMouseClick(mouse)
	}
	if m.quitPending {
		return m, nil
	}
	if m.selector != nil {
		return m.updateSelectorMouseClick(mouse)
	}
	if m.persistence.mode != persistenceInactive {
		return m.updatePersistenceMouseClick(mouse)
	}
	if m.exporting {
		return m.updateExportMouseClick(mouse)
	}
	if mouse.Y == 2 {
		x := 2
		for index, tab := range m.renderedTabs() {
			width := lipgloss.Width(tab)
			if mouse.X >= x && mouse.X < x+width {
				m.selectArea(index)
				return m, nil
			}
			x += width + 1
		}
		return m, nil
	}
	line, ok := m.mouseContentLine(mouse)
	if !ok {
		return m, nil
	}
	switch m.area {
	case controlPaneConfig:
		if m.running {
			return m, nil
		}
		for _, action := range []struct {
			label string
			focus int
		}{
			{"Replace CA from file", controlPaneCAReplaceFocus},
			{"Edit selections (TLS versions)", controlPaneVersionsEditFocus},
			{"Edit selections (cipher suites ≤1.2)", controlPaneCipherEditFocus},
			{"Edit selections (TLS 1.3 cipher suites)", controlPaneTLS13EditFocus},
			{"Edit selections (key exchange groups)", controlPaneGroupsEditFocus},
			{"Edit selections (TLS signature schemes)", controlPaneSignatureEditFocus},
			{"Save configuration", controlPaneSaveFocus},
			{"Load configuration", controlPaneLoadFocus},
			{"Start " + controlPaneStartLabel(m.configOperation), controlPaneStartFocus},
		} {
			if m.mouseButtonHit(mouse, action.label) {
				m.setFocus(action.focus)
				return m.updateKey(tea.KeyPressMsg{Code: tea.KeyEnter})
			}
		}
		return m.clickConfigurationLine(line, mouse.X)
	case controlPaneExecution:
		if m.running && m.mouseButtonHit(mouse, "Cancel operation") {
			m.requestRunCancellation()
		}
		if clickInText(line, mouse.X, "[ Follow latest ]") {
			m.followExecution()
		}
	case controlPaneReport:
		if m.mouseButtonHit(mouse, "Export Markdown") &&
			(m.result != nil || m.discovery != nil) {
			m.tabFocus = false
			m.reportExportFocused = true
			return m.startControlPaneExport()
		}
		for index, section := range m.reportSections() {
			if strings.Contains(line, section.title) {
				m.tabFocus = false
				m.reportExportFocused = false
				m.reportSection = index
				m.updateReportNavigation(tea.KeyPressMsg{Code: ' '})
				return m, nil
			}
		}
	}
	return m, nil
}

func (m ControlPaneModel) updateQuitConfirmationMouseClick(mouse tea.Mouse) (tea.Model, tea.Cmd) {
	_, ok := m.mouseContentLine(mouse)
	if !ok {
		return m, nil
	}
	if m.mouseButtonHit(mouse, "Cancel operation and quit") {
		return m.updateQuitConfirmation(tea.KeyPressMsg{Code: 'y'})
	}
	if m.mouseButtonHit(mouse, "Keep running") {
		return m.updateQuitConfirmation(tea.KeyPressMsg{Code: 'n'})
	}
	return m, nil
}

func (m ControlPaneModel) mouseContentLine(mouse tea.Mouse) (string, bool) {
	if m.width < controlPaneMinimumWidth || m.height < controlPaneMinimumHeight ||
		mouse.X < 2 || mouse.X >= m.width-2 || mouse.Y < 6 || mouse.Y >= 6+max(4, m.height-9) {
		return "", false
	}
	rows := max(4, m.height-9)
	content := m.visibleAreaContent(rows, max(1, m.width-4))
	lines := strings.Split(ansi.Strip(content), "\n")
	row := mouse.Y - 6
	if row < 0 || row >= len(lines) {
		return "", false
	}
	return lines[row], true
}

func (m ControlPaneModel) mouseButtonHit(mouse tea.Mouse, label string) bool {
	if _, ok := m.mouseContentLine(mouse); !ok {
		return false
	}
	content := m.visibleAreaContent(max(4, m.height-9), max(1, m.width-4))
	lines := strings.Split(ansi.Strip(content), "\n")
	row := mouse.Y - 6
	for candidate := max(0, row-1); candidate <= min(len(lines)-1, row+1); candidate++ {
		line := lines[candidate]
		index := strings.Index(line, label)
		if index < 0 {
			continue
		}
		left := strings.LastIndex(line[:index], "│")
		rightOffset := strings.Index(line[index+len(label):], "│")
		if left < 0 || rightOffset < 0 {
			continue
		}
		right := index + len(label) + rightOffset
		start := 2 + ansi.StringWidth(line[:left])
		end := 2 + ansi.StringWidth(line[:right]) + 1
		if mouse.X >= start && mouse.X < end {
			return true
		}
	}
	return false
}

func (m ControlPaneModel) updateSelectorMouseClick(mouse tea.Mouse) (tea.Model, tea.Cmd) {
	line, ok := m.mouseContentLine(mouse)
	if !ok {
		return m, nil
	}
	s := m.selector
	if strings.Contains(line, "Filter:") && clickInControlLine(line, mouse.X) {
		filterIndex := strings.Index(line, "Filter: ")
		if filterIndex < 0 {
			return m, nil
		}
		inputStart := 2 + ansi.StringWidth(line[:filterIndex+len("Filter: ")])
		if strings.HasPrefix(line[filterIndex+len("Filter: "):], "› ") {
			inputStart += 2
		}
		command := m.setSelectorFocus(selectorFilterFocus)
		setInputCursorAt(&s.filterInput, inputStart, mouse.X)
		return m, command
	}
	if m.mouseButtonHit(mouse, "Apply") {
		m.setSelectorFocus(selectorApplyFocus)
		return m, m.updateSelector(tea.KeyPressMsg{Code: tea.KeyEnter})
	}
	if m.mouseButtonHit(mouse, "Cancel") {
		m.setSelectorFocus(selectorCancelFocus)
		return m, m.updateSelector(tea.KeyPressMsg{Code: tea.KeyEnter})
	}
	if clickInText(line, mouse.X, "default") && strings.HasPrefix(strings.TrimSpace(line), "Mode:") {
		m.setSelectorFocus(selectorListFocus)
		return m, m.updateSelector(tea.KeyPressMsg{Code: 'd'})
	}
	if clickInText(line, mouse.X, "explicit") && strings.HasPrefix(strings.TrimSpace(line), "Mode:") {
		m.setSelectorFocus(selectorListFocus)
		return m, m.updateSelector(tea.KeyPressMsg{Code: 'e'})
	}
	visible := s.visible()
	for index, choice := range visible {
		if !strings.Contains(line, choice.label) || !clickInControlLine(line, mouse.X) {
			continue
		}
		m.setSelectorFocus(selectorListFocus)
		s.cursor = index
		return m, m.updateSelector(tea.KeyPressMsg{Code: tea.KeySpace})
	}
	return m, nil
}

func (m ControlPaneModel) updatePersistenceMouseClick(mouse tea.Mouse) (tea.Model, tea.Cmd) {
	line, ok := m.mouseContentLine(mouse)
	if !ok {
		return m, nil
	}
	if m.persistence.mode == persistenceConfirmOverwrite || m.persistence.mode == persistenceConfirmDiscard {
		if m.mouseButtonHit(mouse, "Overwrite") || m.mouseButtonHit(mouse, "Discard and load") {
			return m.updateKey(tea.KeyPressMsg{Code: tea.KeyEnter})
		}
		if m.mouseButtonHit(mouse, "Cancel") {
			next, command := m.Model.updatePersistence(tea.KeyPressMsg{Code: tea.KeyEscape})
			m.Model = next.(Model)
			return m, command
		}
		return m, nil
	}
	if !strings.Contains(line, m.persistence.path.Prompt) {
		return m, nil
	}
	setClickedInputCursor(&m.persistence.path, line, mouse.X, m.persistence.path.Prompt)
	command := m.persistence.path.Focus()
	return m, command
}

func (m ControlPaneModel) updateExportMouseClick(mouse tea.Mouse) (tea.Model, tea.Cmd) {
	line, ok := m.mouseContentLine(mouse)
	if !ok {
		return m, nil
	}
	if m.exportConfirm {
		if m.mouseButtonHit(mouse, "Overwrite") {
			return m.updateControlPaneExport(tea.KeyPressMsg{Code: 'y'})
		}
		if m.mouseButtonHit(mouse, "Cancel") {
			return m.updateControlPaneExport(tea.KeyPressMsg{Code: 'n'})
		}
		return m, nil
	}
	if clickInText(line, mouse.X, "["+exportCheck(m.exportQueries)+"] Include full URL queries") {
		m.exportInput.Blur()
		m.exportFocus = exportQueriesFocus
		return m.updateControlPaneExport(tea.KeyPressMsg{Code: tea.KeySpace})
	}
	if clickInText(line, mouse.X, "["+exportCheck(m.exportHeaders)+"] Include response-header values") {
		m.exportInput.Blur()
		m.exportFocus = exportHeadersFocus
		return m.updateControlPaneExport(tea.KeyPressMsg{Code: tea.KeySpace})
	}
	if m.mouseButtonHit(mouse, "Export") {
		m.exportInput.Blur()
		m.exportFocus = exportSaveFocus
		return m.updateControlPaneExport(tea.KeyPressMsg{Code: tea.KeyEnter})
	}
	if m.mouseButtonHit(mouse, "Cancel") {
		return m.updateControlPaneExport(tea.KeyPressMsg{Code: tea.KeyEscape})
	}
	if !strings.Contains(line, m.exportInput.Prompt) {
		return m, nil
	}
	m.exportFocus = exportPathFocus
	command := m.exportInput.Focus()
	if cursor := m.exportInput.Cursor(); cursor != nil {
		delta := mouse.X - 4 - cursor.Position.X
		runes := []rune(m.exportInput.Value())
		position := m.exportInput.Position()
		for delta < 0 && position > 0 {
			position--
			delta += max(1, ansi.StringWidth(string(runes[position])))
		}
		for delta > 0 && position < len(runes) {
			delta -= max(1, ansi.StringWidth(string(runes[position])))
			position++
		}
		m.exportInput.SetCursor(position)
	}
	return m, command
}

func (m ControlPaneModel) clickConfigurationLine(line string, x int) (tea.Model, tea.Cmd) {
	if kind, focus, ok := offerKindForLine(line); ok {
		m.setFocus(focus)
		switch {
		case clickInText(line, x, "Default"):
			m.changeOfferMode(kind, "default")
			return m, nil
		case clickInText(line, x, "Explicit"):
			m.changeOfferMode(kind, "explicit")
			return m, nil
		case clickInText(line, x, "Edit selections"):
			return m.updateKey(tea.KeyPressMsg{Code: tea.KeyEnter})
		}
	}
	switch {
	case clickInInput(line, x, m.input.Prompt):
		m.setFocus(controlPaneURLFocus)
		setClickedInputCursor(&m.input, line, x, m.input.Prompt)
		return m, m.focusCommand()
	case clickInInput(line, x, m.caInput.Prompt):
		m.setFocus(controlPaneCAFocus)
		setClickedInputCursor(&m.caInput, line, x, m.caInput.Prompt)
		return m, m.focusCommand()
	case clickInInput(line, x, m.persistence.path.Prompt):
		m.setFocus(controlPaneConfigPathFocus)
		setClickedInputCursor(&m.persistence.path, line, x, m.persistence.path.Prompt)
		return m, m.focusCommand()
	case strings.Contains(line, "Allow legacy TLS 1.0/1.1:") && clickInControlLine(line, x):
		m.setFocus(controlPaneLegacyFocus)
		m.togglePolicyControl(controlPaneLegacyFocus)
		return m, nil
	case strings.Contains(line, "Allow insecure cipher suites:") && clickInControlLine(line, x):
		m.setFocus(controlPaneInsecureFocus)
		m.togglePolicyControl(controlPaneInsecureFocus)
		return m, nil
	case strings.Contains(line, "Disable hybrid key exchange:") && clickInControlLine(line, x):
		m.setFocus(controlPaneHybridFocus)
		m.togglePolicyControl(controlPaneHybridFocus)
		return m, nil
	case clickInInput(line, x, m.tlsInputs[7].Prompt):
		m.setFocus(controlPaneDiscoveryVersionsFocus)
		setClickedInputCursor(&m.tlsInputs[7], line, x, m.tlsInputs[7].Prompt)
		return m, m.focusCommand()
	}

	action := -1
	switch {
	case strings.Contains(line, "Operation:") && clickInControlLine(line, x):
		action = controlPaneOperationFocus
	case strings.Contains(line, "Backend:") && clickInControlLine(line, x):
		action = controlPaneBackendFocus
	case strings.Contains(line, "Trust:") && clickInControlLine(line, x):
		action = controlPaneTrustFocus
	case strings.Contains(line, "TLS versions:") && clickInControlLine(line, x):
		action = controlPaneMinimumFocus
	case strings.Contains(line, "TLS 1.3 cipher suites:") && clickInControlLine(line, x):
		action = controlPaneTLS13CipherFocus
	case strings.Contains(line, "Cipher suites ≤1.2:") && clickInControlLine(line, x):
		action = controlPaneCipherFocus
	case strings.Contains(line, "TLS 1.0–1.2 Cipher suites") && clickInControlLine(line, x):
		action = controlPaneCipherFocus
	case strings.Contains(line, "Key exchange groups:") && clickInControlLine(line, x):
		action = controlPaneGroupsFocus
	case strings.Contains(line, "TLS signature schemes:") && clickInControlLine(line, x):
		action = controlPaneSignatureFocus
	case clickInText(line, x, "Edit selections (TLS versions)"):
		action = controlPaneVersionsEditFocus
	case clickInText(line, x, "Edit selections (cipher suites ≤1.2)"):
		action = controlPaneCipherEditFocus
	case clickInText(line, x, "Edit selections (TLS 1.3 cipher suites)"):
		action = controlPaneTLS13EditFocus
	case clickInText(line, x, "Edit selections (key exchange groups)"):
		action = controlPaneGroupsEditFocus
	case clickInText(line, x, "Edit selections (TLS signature schemes)"):
		action = controlPaneSignatureEditFocus
	case clickInText(line, x, "Start "+controlPaneStartLabel(m.configOperation)):
		action = controlPaneStartFocus
	case clickInText(line, x, "Save configuration"):
		action = controlPaneSaveFocus
	case clickInText(line, x, "Load configuration"):
		action = controlPaneLoadFocus
	case clickInText(line, x, "Replace CA from file"):
		action = controlPaneCAReplaceFocus
	}
	if action < 0 {
		return m, nil
	}
	m.setFocus(action)
	return m.updateKey(tea.KeyPressMsg{Code: tea.KeyEnter})
}

func clickInInput(line string, x int, prompt string) bool {
	index := strings.Index(line, prompt)
	if index < 0 {
		return false
	}
	start := 2 + ansi.StringWidth(line[:index])
	end := 2 + ansi.StringWidth(line)
	return x >= start && x < end
}

func clickInControlLine(line string, x int) bool {
	return x >= 2 && x < 2+ansi.StringWidth(line)
}

func clickInText(line string, x int, target string) bool {
	index := strings.Index(line, target)
	if index < 0 {
		return false
	}
	start := 2 + ansi.StringWidth(line[:index])
	end := start + ansi.StringWidth(target)
	return x >= start && x < end
}

func rawClickInText(line string, x int, target string) bool {
	index := strings.Index(line, target)
	if index < 0 {
		return false
	}
	start := ansi.StringWidth(line[:index])
	end := start + ansi.StringWidth(target)
	return x >= start && x < end
}

func setClickedInputCursor(input *textinput.Model, line string, x int, prompt string) {
	index := strings.Index(line, prompt)
	if index < 0 {
		return
	}
	setInputCursorAt(input, 2+ansi.StringWidth(line[:index]), x)
}

func setInputCursorAt(input *textinput.Model, inputStart, x int) {
	cursor := input.Cursor()
	if cursor == nil {
		return
	}
	delta := x - inputStart - cursor.X
	runes := []rune(input.Value())
	position := input.Position()
	for delta < 0 && position > 0 {
		position--
		delta += max(1, ansi.StringWidth(string(runes[position])))
	}
	for delta > 0 && position < len(runes) {
		delta -= max(1, ansi.StringWidth(string(runes[position])))
		position++
	}
	input.SetCursor(position)
}

func (m *ControlPaneModel) updateMouseWheel(message tea.MouseWheelMsg) {
	mouse := message.Mouse()
	if m.selector != nil || m.persistence.mode != persistenceInactive || m.exporting ||
		m.reportSearching || m.helpOpen ||
		mouse.X < 2 || mouse.X >= m.width-2 || mouse.Y < 6 || mouse.Y >= 6+max(4, m.height-9) {
		return
	}
	delta := 3
	if mouse.Button == tea.MouseWheelUp {
		delta = -delta
	} else if mouse.Button != tea.MouseWheelDown {
		return
	}
	m.scrollActivePane(delta)
}

func (m *ControlPaneModel) scrollActivePane(delta int) {
	rows := max(4, m.height-9)
	maximum := 0
	switch m.area {
	case controlPaneConfig:
		lines := strings.Split(ansi.Wordwrap(m.configurationContent(), max(1, m.width-4), " "), "\n")
		maximum = max(0, len(lines)-rows)
		m.configScroll = max(0, min(m.configScroll+delta, maximum))
	case controlPaneExecution:
		m.scrollExecution(delta)
	case controlPaneReport:
		m.reportScroll = max(0, min(m.reportScroll+delta, m.maximumReportScroll()))
	}
}

func (m ControlPaneModel) updateFocusedInput(message tea.Msg) (tea.Model, tea.Cmd) {
	switch m.focus {
	case controlPaneURLFocus:
		previous := m.input.Value()
		var command tea.Cmd
		m.input, command = m.input.Update(message)
		if m.input.Value() != previous {
			m.validation = ""
			m.ensureControlFocusVisible()
		}
		return m, command
	case controlPaneMaximumFocus:
		index := m.focus - controlPaneMinimumFocus
		previous := m.tlsInputs[index].Value()
		var command tea.Cmd
		m.tlsInputs[index], command = m.tlsInputs[index].Update(message)
		if m.tlsInputs[index].Value() != previous {
			m.validation = ""
			m.ensureControlFocusVisible()
		}
		return m, command
	case controlPaneDiscoveryVersionsFocus:
		previous := m.tlsInputs[7].Value()
		var command tea.Cmd
		m.tlsInputs[7], command = m.tlsInputs[7].Update(message)
		if m.tlsInputs[7].Value() != previous {
			m.validation = ""
			m.ensureControlFocusVisible()
		}
		return m, command
	case controlPaneCAFocus:
		previous := m.caInput.Value()
		var command tea.Cmd
		m.caInput, command = m.caInput.Update(message)
		if m.caInput.Value() != previous {
			m.caStatus = ""
			m.validation = ""
			m.ensureControlFocusVisible()
		}
		return m, command
	case controlPaneConfigPathFocus:
		var command tea.Cmd
		m.persistence.path, command = m.persistence.path.Update(message)
		return m, command
	default:
		return m, nil
	}
}

func (m ControlPaneModel) moveFocus(backward bool) (tea.Model, tea.Cmd) {
	fields := m.focusOrder()
	if !backward && m.focus == fields[len(fields)-1] {
		m.tabFocus = true
		m.tabHeading = m.area
		m.setFocus(controlPaneTabFocus)
		return m, nil
	}
	position := 0
	for index, field := range fields {
		if field == m.focus {
			position = index
			break
		}
	}
	if backward {
		position = (position - 1 + len(fields)) % len(fields)
	} else {
		position = (position + 1) % len(fields)
	}
	m.setFocus(fields[position])
	return m, m.focusCommand()
}

func (m ControlPaneModel) focusOrder() []int {
	fields := []int{
		controlPaneOperationFocus, controlPaneBackendFocus,
		controlPaneURLFocus, controlPaneTrustFocus, controlPaneCAFocus, controlPaneCAReplaceFocus,
		controlPaneMinimumFocus, controlPaneVersionsEditFocus,
		controlPaneCipherFocus, controlPaneCipherEditFocus,
		controlPaneTLS13CipherFocus, controlPaneTLS13EditFocus,
		controlPaneGroupsFocus, controlPaneGroupsEditFocus,
		controlPaneSignatureFocus, controlPaneSignatureEditFocus,
	}
	if m.configOperation == testconfig.DiscoveryOperation && m.versionMode == "" && m.tlsInputs[7].Value() != "" {
		fields = append(fields, controlPaneDiscoveryVersionsFocus)
	}
	return append(fields, controlPaneLegacyFocus, controlPaneInsecureFocus, controlPaneHybridFocus,
		controlPaneConfigPathFocus, controlPaneSaveFocus, controlPaneLoadFocus, controlPaneStartFocus)
}

func (m *ControlPaneModel) setFocus(focus int) {
	m.tabFocus = focus == controlPaneTabFocus
	m.input.Blur()
	m.caInput.Blur()
	m.persistence.path.Blur()
	for i := range m.tlsInputs {
		m.tlsInputs[i].Blur()
	}
	m.focus = focus
	switch focus {
	case controlPaneURLFocus:
		m.input.Focus()
	case controlPaneMaximumFocus:
		m.tlsInputs[focus-controlPaneMinimumFocus].Focus()
	case controlPaneCAFocus:
		m.caInput.Focus()
	case controlPaneConfigPathFocus:
		m.persistence.path.Focus()
	case controlPaneDiscoveryVersionsFocus:
		m.tlsInputs[7].Focus()
	}
	m.ensureControlFocusVisible()
}

func (m *ControlPaneModel) ensureControlFocusVisible() {
	if m.area != controlPaneConfig || m.width < 1 || m.height < 1 {
		return
	}
	lines := strings.Split(ansi.Wordwrap(m.configurationContent(), max(1, m.width-4), " "), "\n")
	rows := max(4, m.height-9)
	if len(lines) <= rows {
		m.configScroll = 0
		return
	}
	marker := m.focusedControlLine(lines)
	if marker >= 0 {
		span := m.focusedControlSpan(lines, marker)
		if marker < m.configScroll {
			m.configScroll = marker
		} else if marker+span > m.configScroll+rows {
			m.configScroll = marker + span - rows
		}
	}
	m.configScroll = max(0, min(m.configScroll, len(lines)-rows))
}

func (m ControlPaneModel) focusedControlSpan(lines []string, marker int) int {
	if isControlButtonFocus(m.focus) {
		return min(3, len(lines)-marker)
	}
	end := marker + 1
	for end < len(lines) && lines[end] != "" &&
		!strings.HasPrefix(lines[end], "  ") && !strings.HasPrefix(lines[end], "› ") {
		end++
	}
	return end - marker
}

func (m ControlPaneModel) focusedControlLine(lines []string) int {
	label := ""
	switch m.focus {
	case controlPaneURLFocus:
		label = "HTTPS URL:"
	case controlPaneMinimumFocus:
		label = "TLS versions:"
	case controlPaneCipherFocus:
		label = "Cipher suites ≤1.2:"
	case controlPaneTLS13CipherFocus:
		label = "TLS 1.3 cipher suites:"
	case controlPaneLegacyFocus:
		label = "Allow legacy TLS 1.0/1.1:"
	case controlPaneInsecureFocus:
		label = "Allow insecure cipher suites:"
	case controlPaneGroupsFocus:
		label = "Key exchange groups:"
	case controlPaneHybridFocus:
		label = "Disable hybrid key exchange:"
	case controlPaneSignatureFocus:
		label = "TLS signature schemes:"
	case controlPaneCAFocus:
		label = "CA PEM file:"
	case controlPaneCAReplaceFocus:
		label = "Replace CA from file"
	case controlPaneVersionsEditFocus:
		label = "Edit selections (TLS versions)"
	case controlPaneCipherEditFocus:
		label = "Edit selections (cipher suites ≤1.2)"
	case controlPaneTLS13EditFocus:
		label = "Edit selections (TLS 1.3 cipher suites)"
	case controlPaneGroupsEditFocus:
		label = "Edit selections (key exchange groups)"
	case controlPaneSignatureEditFocus:
		label = "Edit selections (TLS signature schemes)"
	case controlPaneConfigPathFocus:
		label = "Configuration file:"
	case controlPaneOperationFocus:
		label = "Operation:"
	case controlPaneBackendFocus:
		label = "Backend:"
	case controlPaneTrustFocus:
		label = "Trust:"
	case controlPaneStartFocus:
		label = "Start "
	case controlPaneSaveFocus:
		label = "Save configuration"
	case controlPaneLoadFocus:
		label = "Load configuration"
	case controlPaneDiscoveryVersionsFocus:
		label = "Discovery versions"
	}
	if label == "" {
		return -1
	}
	for index, line := range lines {
		if strings.Contains(line, "› ") && strings.Contains(line, label) {
			if isControlButtonFocus(m.focus) {
				return max(0, index-1)
			}
			return index
		}
	}
	return -1
}

func (m *ControlPaneModel) scrollControlPaneToText(text string) {
	lines := strings.Split(ansi.Strip(ansi.Wordwrap(
		m.configurationContent(), max(1, m.width-4), " ")), "\n")
	rows := max(4, m.height-9)
	for index, line := range lines {
		if strings.Contains(line, text) {
			m.configScroll = max(0, min(index, len(lines)-rows))
			return
		}
	}
}

func (m ControlPaneModel) focusCommand() tea.Cmd {
	switch m.focus {
	case controlPaneURLFocus:
		return m.input.Focus()
	case controlPaneMaximumFocus:
		return m.tlsInputs[m.focus-controlPaneMinimumFocus].Focus()
	case controlPaneCAFocus:
		return m.caInput.Focus()
	case controlPaneConfigPathFocus:
		return m.persistence.path.Focus()
	case controlPaneDiscoveryVersionsFocus:
		return m.tlsInputs[7].Focus()
	default:
		return nil
	}
}

func (m *ControlPaneModel) cycleTrust(direction int) {
	m.trust = trustMode((int(m.trust) + direction + int(trustModeCount)) % int(trustModeCount))
	if !m.trust.usesCA() && m.focus == controlPaneCAFocus {
		m.setFocus(controlPaneTrustFocus)
	}
	m.validation = ""
}

func (m *ControlPaneModel) replaceCAFromFile() {
	path := strings.TrimSpace(m.caInput.Value())
	data, err := readCAFile(path)
	if err == nil {
		err = testconfig.ValidateCAPEM(data)
	}
	if err != nil {
		m.caStatus = "CA replacement failed: " + err.Error()
		m.scrollControlPaneToText("CA replacement failed:")
	} else {
		m.embeddedCAPEM = append([]byte(nil), data...)
		m.hasEmbeddedCA = true
		m.caSource = path
		m.caStatus = "CA material replaced from " + path + "."
		m.scrollControlPaneToText("CA material replaced from")
	}
}

func (m *ControlPaneModel) loadGroupSelection() {
	value := strings.TrimSpace(m.tlsInputs[5].Value())
	mode, selections := m.groupMode, m.groupSelections
	if mode == "" {
		mode = "default"
		if value != "" && !strings.EqualFold(value, "default") {
			mode = "explicit"
			selections = value
		}
	}
	if selections == "" && mode == "explicit" {
		selections = value
	}
	m.defaultGroupSelected = mode != "explicit"
	m.selectedGroups = make([]bool, len(controlPaneGroupNames))
	for _, name := range strings.Split(selections, ",") {
		for index, group := range controlPaneGroupNames {
			if strings.TrimSpace(name) == group {
				m.selectedGroups[index] = true
			}
		}
	}
}

func (m *ControlPaneModel) syncGroupInput() {
	var selected []string
	for index, group := range controlPaneGroupNames {
		if m.selectedGroups[index] {
			selected = append(selected, group)
		}
	}
	m.groupSelections = strings.Join(selected, ",")
	if m.defaultGroupSelected {
		m.groupMode = "default"
		m.tlsInputs[5].SetValue("default")
		return
	}
	m.groupMode = "explicit"
	if len(selected) == 0 {
		m.tlsInputs[5].SetValue("none")
		return
	}
	m.tlsInputs[5].SetValue(strings.Join(selected, ","))
}

func (m ControlPaneModel) groupChoiceUnavailable(name string) string {
	if err := httpscheck.ValidateBackend(m.backend); err != nil {
		return err.Error()
	}
	if httpscheck.SelectedBackend(m.backend) == httpscheck.BackendOpenSSL {
		return "OpenSSL explicit group selection is unavailable"
	}
	settings := testconfig.TLSSettings{
		Minimum: "1.2", Maximum: "1.3", Groups: name,
		GroupMode: "explicit", GroupSelections: name,
		DisableHybrid: m.tlsInputs[6].Value(),
		AllowLegacy:   m.tlsInputs[3].Value(),
		AllowInsecure: m.tlsInputs[4].Value(),
		CipherSuites:  m.tlsInputs[2].Value(),
	}
	if m.configOperation == testconfig.DiscoveryOperation {
		settings.Minimum, settings.Maximum, settings.VersionMode = "", "", "default"
	}
	config := testconfig.Config{
		FormatVersion: testconfig.CurrentFormatVersion,
		Operation:     m.configOperation,
		URL:           "https://example.test/",
		TrustPolicy:   testconfig.TrustSystem,
		TLS:           settings,
	}
	if err := config.Validate(); err != nil {
		return err.Error()
	}
	groups, _, err := testconfig.ParseGroups(name)
	if err != nil {
		return err.Error()
	}
	disableHybrid, err := testconfig.ParseOptIn(m.tlsInputs[6].Value())
	if err != nil {
		return err.Error()
	}
	suites, _, err := testconfig.ParseCipherSuites(m.tlsInputs[2].Value())
	if err != nil {
		return err.Error()
	}
	if m.configOperation == testconfig.DiscoveryOperation {
		suites = nil
	}
	if err := (httpscheck.TLSOptions{
		MaxVersion: tls.VersionTLS13, Groups: groups,
		DisableHybrid: disableHybrid, CipherSuites: suites,
	}).ValidateKeyExchange(); err != nil {
		return err.Error()
	}
	return ""
}

func (m ControlPaneModel) groupChoiceInactive(string) bool {
	settings := m.Model.inputSnapshot(httpscheck.TLSOptions{}).settings
	versions, err := settings.ActiveVersions()
	if err != nil {
		return false
	}
	for _, version := range versions {
		if version == tls.VersionTLS13 {
			return false
		}
	}
	return true
}

func (m ControlPaneModel) groupCategoryStatus() string {
	disableHybrid, err := testconfig.ParseOptIn(m.tlsInputs[6].Value())
	if err != nil {
		return err.Error()
	}
	if m.groupMode != "explicit" && !disableHybrid {
		return ""
	}
	if err := httpscheck.ValidateBackend(m.backend); err != nil {
		return err.Error()
	}
	if httpscheck.SelectedBackend(m.backend) == httpscheck.BackendOpenSSL {
		return "OpenSSL explicit group selection is unavailable"
	}
	options, err := m.tlsOptions()
	if err != nil {
		return err.Error()
	}
	snapshot := m.Model.inputSnapshot(options)
	config := testconfig.Config{
		FormatVersion:     testconfig.CurrentFormatVersion,
		Operation:         snapshot.operation,
		URL:               "https://example.test/",
		TrustPolicy:       testconfig.TrustSystem,
		TLS:               snapshot.settings,
		DiscoveryVersions: snapshot.discoveryVersions,
	}
	if err := config.Validate(); err != nil {
		return err.Error()
	}
	if err := validateDiscoveryKeyExchange(snapshot.tls, snapshot.operation == testconfig.DiscoveryOperation); err != nil {
		return err.Error()
	}
	return ""
}

func (m ControlPaneModel) start() (tea.Model, tea.Cmd) {
	if m.running {
		return m, nil
	}
	if m.configOperation == testconfig.DiscoveryOperation {
		return m.startDiscovery()
	}
	snapshot, target, err := m.prepareStartSnapshot()
	if err != nil {
		m.showValidation(err)
		return m, nil
	}
	if err := validateControlPaneRunConfig(snapshot); err != nil {
		m.showValidation(err)
		return m, nil
	}
	m.requestedConfig = snapshot.httpsConfig()
	m.reportConfig = m.requestedConfig
	m.reportURL = target
	m.runUnverified = snapshot.trust == trustUnverified
	m.reportExportFocused = false
	m.result = nil
	m.discovery = nil
	m.executionScroll = 0
	m.reportScroll = 0
	m.resetReportNavigation()
	ctx, cancel := context.WithCancel(context.Background())
	runID := m.beginRun(cancel)
	m.startExecution(snapshot.operation)
	m.status = "Running one HTTPS GET…"
	if m.runUnverified {
		m.status = "WARNING: Running unverified"
	}
	m.area = controlPaneExecution
	m.validation = ""
	command := func() tea.Msg {
		defer cancel()
		return controlPaneResultMsg{
			runID: runID, result: runHTTPSWithCAPEM(ctx, m.service, snapshot, m.embeddedCAPEM),
		}
	}
	if m.runUnverified {
		m.trust = trustSystem
	}
	return m, tea.Batch(m.spinner.Tick, command)
}

func (m *ControlPaneModel) prepareStartSnapshot() (inputSnapshot, string, error) {
	m.syncGroupInput()
	target, reason := urlpolicy.Parse(m.input.Value())
	if reason != urlpolicy.ReasonNone {
		return inputSnapshot{}, "", errors.New(controlPaneValidationMessage(reason))
	}
	options, err := m.tlsOptions()
	if err != nil {
		return inputSnapshot{}, "", err
	}
	snapshot := m.Model.inputSnapshot(options)
	targetURL := target.String()
	snapshot.url = targetURL
	return snapshot, targetURL, nil
}

func (m ControlPaneModel) startDiscovery() (tea.Model, tea.Cmd) {
	if m.running {
		return m, nil
	}
	service, ok := m.service.(discoveryService)
	if !ok {
		m.validation = "server capability discovery is unavailable"
		return m, nil
	}
	snapshot, target, err := m.prepareStartSnapshot()
	if err != nil {
		m.showValidation(err)
		return m, nil
	}
	discovery, err := snapshot.discoveryConfig()
	if err != nil {
		m.showValidation(err)
		return m, nil
	}
	if err := validateControlPaneRunConfig(snapshot); err != nil {
		m.showValidation(err)
		return m, nil
	}
	if snapshot.trust.usesCA() {
		if snapshot.hasEmbeddedCA {
			discovery.Config.AdditionalCAPEM = append([]byte(nil), snapshot.embeddedCAPEM...)
		} else {
			discovery.Config.AdditionalCAPEM, err = readCAFile(snapshot.caPath)
			if err != nil {
				m.showValidation(err)
				return m, nil
			}
		}
	}
	m.requestedConfig = discovery.Config
	m.discoveryConfig = discovery
	m.reportURL = target
	m.runUnverified = snapshot.trust == trustUnverified
	m.reportExportFocused = false
	m.result = nil
	m.discovery = nil
	m.executionScroll = 0
	m.reportScroll = 0
	m.resetReportNavigation()
	m.status = "Running server capability discovery…"
	if m.runUnverified {
		m.status = "WARNING: Running discovery unverified"
	}
	m.area = controlPaneExecution
	m.validation = ""
	ctx, cancel := context.WithCancel(context.Background())
	runID := m.beginRun(cancel)
	m.startExecution(snapshot.operation)
	m.cancelDiscovery = cancel
	m.discoveryProgress = &atomic.Pointer[httpscheck.DiscoveryProgress]{}
	progress := m.discoveryProgress
	m.progressEvents = &progressQueue{}
	events := m.progressEvents
	discovery.Progress = func(update httpscheck.DiscoveryProgress) {
		progress.Store(&update)
		events.add(update)
	}
	if m.runUnverified {
		m.trust = trustSystem
	}
	command := func() tea.Msg {
		defer cancel()
		return controlPaneDiscoveryResultMsg{runID: runID, result: service.Discover(ctx, discovery)}
	}
	return m, tea.Batch(m.spinner.Tick, command)
}

func (m *ControlPaneModel) showValidation(err error) {
	m.validation = err.Error()
	focus := controlPaneValidationFocus(m.validation)
	m.setFocus(focus)
}

func controlPaneValidationFocus(message string) int {
	lower := strings.ToLower(message)
	switch {
	case strings.Contains(lower, "url"):
		return controlPaneURLFocus
	case strings.Contains(lower, "ca "), strings.Contains(lower, "certificate"):
		return controlPaneCAFocus
	case strings.Contains(lower, "backend"), strings.Contains(lower, "openssl"):
		return controlPaneBackendFocus
	case strings.Contains(lower, "signature scheme"):
		return controlPaneSignatureFocus
	case strings.Contains(lower, "hybrid"):
		return controlPaneHybridFocus
	case strings.Contains(lower, "group"):
		return controlPaneGroupsFocus
	case strings.Contains(lower, "tls 1.3 cipher"):
		return controlPaneTLS13CipherFocus
	case strings.Contains(lower, "cipher suite"):
		return controlPaneCipherFocus
	case strings.Contains(lower, "legacy"):
		return controlPaneLegacyFocus
	case strings.Contains(lower, "version"):
		return controlPaneMinimumFocus
	case strings.Contains(lower, "trust"):
		return controlPaneTrustFocus
	default:
		return controlPaneStartFocus
	}
}

func validateControlPaneRunConfig(snapshot inputSnapshot) error {
	if err := httpscheck.ValidateBackend(snapshot.backend); err != nil {
		return err
	}
	if httpscheck.SelectedBackend(snapshot.backend) == httpscheck.BackendOpenSSL {
		config := httpscheck.DiscoveryConfig{Config: snapshot.httpsConfig(), DefaultVersions: true}
		if snapshot.operation == testconfig.DiscoveryOperation {
			var err error
			config, err = snapshot.discoveryConfig()
			if err != nil {
				return err
			}
		}
		if err := httpscheck.ValidateOpenSSLDiscoveryConfig(config); err != nil {
			return err
		}
	}
	var ca []byte
	if snapshot.trust.usesCA() {
		var err error
		if snapshot.hasEmbeddedCA {
			ca = snapshot.embeddedCAPEM
		} else {
			ca, err = readCAFile(snapshot.caPath)
			if err != nil {
				return err
			}
		}
	}
	if err := snapshot.testConfig(ca).Validate(); err != nil {
		return err
	}
	discovery := snapshot.operation == testconfig.DiscoveryOperation
	if err := snapshot.tls.ValidateVersions(discovery); err != nil {
		return err
	}
	if err := validateDiscoveryKeyExchange(snapshot.tls, discovery); err != nil {
		return err
	}
	if err := snapshot.tls.ValidateSignatureSchemes(discovery); err != nil {
		return err
	}
	return nil
}

func (m *ControlPaneModel) beginRun(cancel context.CancelFunc) uint64 {
	m.nextRunID++
	m.activeRunID = m.nextRunID
	m.cancelRun = cancel
	m.running = true
	m.runCancelling = false
	m.quitPending = false
	m.quitConfirm = false
	return m.activeRunID
}

func validateDiscoveryKeyExchange(options httpscheck.TLSOptions, discovery bool) error {
	if discovery {
		options.Versions = nil
		options.MinVersion, options.MaxVersion = tls.VersionTLS12, tls.VersionTLS13
		options.CipherSuites = nil
	}
	return options.ValidateKeyExchange()
}

// View renders the boxed navigation rail and the selected control-pane area.
func (m ControlPaneModel) View() tea.View {
	if m.width < controlPaneMinimumWidth || m.height < controlPaneMinimumHeight {
		lines := []string{
			fmt.Sprintf("Resize to at least %d columns by %d rows.", controlPaneMinimumWidth, controlPaneMinimumHeight),
			"Ctrl+C quits when idle; active runs require confirmation.",
		}
		if m.quitConfirm {
			lines = append(lines, "Enter/Y cancels and quits after cleanup; Esc/N keeps running.")
		} else if m.quitPending {
			lines = append(lines, "Waiting for operation cleanup before quitting.")
		} else if m.running {
			lines = append(lines, "The active operation continues.")
			lines = append(lines, "Ctrl+X cancels the active operation.")
		}
		message := ansi.Hardwrap(strings.Join(lines, "\n"), max(1, m.width), true)
		view := tea.NewView(controlPaneStyles.warning.Render(message))
		view.AltScreen = true
		view.MouseMode = tea.MouseModeCellMotion
		return controlPaneColorView(view)
	}
	visibleRows := max(4, m.height-9)
	contentWidth := max(1, m.width-4)
	content := controlPaneStyles.panel.Width(m.width).
		Render(m.visibleAreaContent(visibleRows, contentWidth))
	status := m.status
	if !m.running && m.area == controlPaneConfig {
		status = fmt.Sprintf("%s • %s", status, controlPaneOperationName(m.configOperation))
	}
	if m.running {
		if m.runUnverified {
			status = "WARNING: Running unverified"
		}
		if m.runCancelling {
			status = m.status
		}
		status = fmt.Sprintf("%s %s", m.spinner.View(), status)
	} else if m.trust == trustUnverified {
		status = "WARNING: Next " + controlPaneOperationName(m.configOperation) + " will be UNVERIFIED"
	} else if m.result != nil || m.discovery != nil {
		status += " • " + controlPaneStyles.focused.Render("Report available (F4)")
	}
	statusLine := "Status: " + status
	if m.tabFocus {
		statusLine = "TABS FOCUSED • Left/Right: choose • Enter: activate"
	}
	tabs := "  " + strings.ReplaceAll(m.tabStrip(), "\n", "\n  ")
	body := controlPaneStyles.focused.Render(" TLS TEST") + "\n" + tabs + "\n" +
		ansi.Truncate(statusLine, m.width, "…") + "\n" + content
	if m.area == controlPaneReport && !m.exporting && !m.helpOpen && !m.quitConfirm && !m.quitPending {
		lines := m.reportLines()
		rows := max(4, m.height-9)
		start := min(m.reportScroll, max(0, len(lines)-rows))
		end := min(start+rows, len(lines))
		message := "No report available to search yet."
		if m.result != nil || m.discovery != nil {
			message = "[Search reports /] • [Clear search c] • n/p: next/previous • Tab: focus"
		}
		if m.reportSearching {
			message = m.reportSearchInput.View() + " • [Clear search c] • Enter: find; Esc: leave"
		} else if m.reportSearchMessage != "" {
			message = "[Search reports /] • [Clear search c] • " + m.reportSearchMessage
		}
		footer := []string{
			fmt.Sprintf("F2/F3/F4: tabs • Report lines %d–%d/%d • F1: help", start+1, end, len(lines)),
			message,
		}
		for i := range footer {
			footer[i] = ansi.Truncate(footer[i], m.width, "…")
		}
		view := tea.NewView(body + "\n" + strings.Join(footer, "\n"))
		if m.reportSearching {
			if cursor := m.reportSearchInput.Cursor(); cursor != nil {
				cursor.Position.Y = strings.Count(body, "\n") + 2
				view.Cursor = cursor
			}
		}
		view.AltScreen = true
		view.MouseMode = tea.MouseModeCellMotion
		return controlPaneColorView(view)
	}
	areaHelp := "Tab/Shift+Tab: focus • Enter: action • F1: help • Ctrl+C: quit"
	if m.area == controlPaneConfig && !m.running && isTextInputFocus(m.focus) &&
		m.selector == nil && m.persistence.mode == persistenceInactive {
		areaHelp = "Tab/Shift+Tab: focus • Left/Right: text editing • F1: help"
	}
	if m.area == controlPaneConfig && m.selector != nil {
		areaHelp = "Tab: focus • Arrows: move • Space: toggle • Esc: cancel"
	} else if m.area == controlPaneConfig && !m.running {
		if _, ok := offerKindForFocus(m.focus); ok {
			areaHelp = "Left/Right or Enter/Space: mode • Tab: edit action • F1: help"
		} else if isPolicyControlFocus(m.focus) {
			areaHelp = "Space/Enter: toggle • Tab: next • F1: help"
		}
	}
	if m.area == controlPaneExecution {
		areaHelp = "Up/Down: events • F: follow • Ctrl+X: cancel • F1: help"
	}
	if m.area == controlPaneReport {
		if m.exporting {
			areaHelp = "Tab: focus • Space: select • Enter: action • Esc: cancel"
		} else {
			areaHelp = "Arrows/Tab: sections • Enter: expand • PgUp/PgDn: scroll • /: search"
		}
	}
	if m.area == controlPaneConfig && m.running {
		areaHelp = "Run active: config edits and Save/Load are locked"
	}
	footer := areaHelp + "\nF2/F3/F4: tabs • F1: help"
	if m.quitConfirm {
		footer = "Confirm quit: Enter/Y cancels the active operation and quits when it returns • Esc/N keeps it running."
	} else if m.quitPending {
		footer = "Cancellation requested; waiting for active operation cleanup before quitting."
	}
	if m.tabFocus {
		footer = "TABS FOCUSED • Left/Right: choose • Enter: activate\nTab: controls • F2/F3/F4: tabs • F1: help"
	}
	if m.helpOpen {
		footer = "Shortcut help is open • Esc closes help"
	}
	footerLines := strings.Split(footer, "\n")
	for i := range footerLines {
		footerLines[i] = ansi.Truncate(footerLines[i], m.width, "…")
	}
	footer = strings.Join(footerLines, "\n")
	view := tea.NewView(body + "\n" + footer)
	view.AltScreen = true
	view.MouseMode = tea.MouseModeCellMotion
	if m.exporting && !m.exportConfirm && m.exportFocus == exportPathFocus && !m.quitConfirm && !m.quitPending {
		cursor := m.exportInput.Cursor()
		if cursor != nil {
			cursor.Position.X += 4
			cursor.Position.Y += 7
			view.Cursor = cursor
		}
	} else if m.area == controlPaneConfig {
		view.Cursor = m.configurationCursor()
	}
	return controlPaneColorView(view)
}

func (m ControlPaneModel) configurationCursor() *tea.Cursor {
	if m.running || m.tabFocus || m.helpOpen || m.quitConfirm || m.quitPending {
		return nil
	}
	var input textinput.Model
	var prompt string
	switch {
	case m.selector != nil:
		if m.selector.focus != selectorFilterFocus {
			return nil
		}
		input = m.selector.filterInput
		prompt = ansi.Strip(input.View())
	case m.persistence.mode == persistenceSavePath || m.persistence.mode == persistenceLoadPath:
		input, prompt = m.persistence.path, m.persistence.path.Prompt
	case m.persistence.mode != persistenceInactive:
		return nil
	case m.focus == controlPaneURLFocus:
		input, prompt = m.input, m.input.Prompt
	case m.focus == controlPaneCAFocus:
		input, prompt = m.caInput, m.caInput.Prompt
	case m.focus == controlPaneConfigPathFocus:
		input, prompt = m.persistence.path, m.persistence.path.Prompt
	case m.focus == controlPaneDiscoveryVersionsFocus:
		input, prompt = m.tlsInputs[7], m.tlsInputs[7].Prompt
	default:
		return nil
	}
	cursor := input.Cursor()
	if cursor == nil || prompt == "" {
		return nil
	}
	content := m.visibleAreaContent(max(4, m.height-9), max(1, m.width-4))
	for row, line := range strings.Split(ansi.Strip(content), "\n") {
		if index := strings.Index(line, prompt); index >= 0 {
			cursor.X += 2 + ansi.StringWidth(line[:index])
			cursor.Y += 6 + row
			return cursor
		}
	}
	return nil
}

func controlPaneColorView(view tea.View) tea.View {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		view.Content = ansi.Strip(view.Content)
	}
	return view
}

func (m ControlPaneModel) quitInstruction() string {
	if m.running {
		return "Ctrl+C: confirm quit"
	}
	return "Ctrl+C: quit"
}

func (m ControlPaneModel) tabStrip() string {
	tabs := m.renderedTabs()
	return lipgloss.JoinHorizontal(lipgloss.Top, tabs[0], " ", tabs[1], " ", tabs[2])
}

func (m ControlPaneModel) renderedTabs() []string {
	names := []string{"Config", "Execution", "Report"}
	keys := []string{"F2", "F3", "F4"}
	tabs := make([]string, 0, len(names))
	for index, name := range names {
		marker := " "
		if index == m.area {
			marker = "*"
		}
		label := fmt.Sprintf("%s %s %s", marker, keys[index], name)
		style := controlPaneStyles.tab
		if m.tabFocus && index == m.tabHeading {
			label = fmt.Sprintf("> %s %s %s", marker, keys[index], name)
			style = controlPaneStyles.tabFocus
		} else if index == m.area {
			style = style.Bold(true).Foreground(lipgloss.Color("#67e8f9")).
				BorderForeground(lipgloss.Color("#67e8f9"))
		}
		tabs = append(tabs, style.Render(label))
	}
	return tabs
}

func (m ControlPaneModel) visibleAreaContent(rows, contentWidth int) string {
	var content string
	if m.quitConfirm {
		content = m.quitConfirmationContent()
	} else if m.quitPending {
		content = "Cancellation requested.\n\nWaiting for the active operation to return before quitting."
	} else if m.helpOpen {
		content = m.helpContent()
	} else if m.area == controlPaneExecution {
		return m.visibleExecutionContent(rows, contentWidth)
	} else {
		switch m.area {
		case controlPaneExecution:
			content = m.executionContent()
		case controlPaneReport:
			if m.exporting {
				content = m.Model.exportContentWithActions(true)
			} else {
				content = m.reportContent()
			}
		default:
			if m.persistence.mode != persistenceInactive {
				content = m.persistenceContent()
			} else {
				content = m.configurationContent()
			}
		}
	}
	if m.helpOpen || m.area != controlPaneReport || m.exporting {
		content = ansi.Wordwrap(content, max(1, contentWidth), " ")
	}
	lines := strings.Split(content, "\n")
	if !m.quitConfirm && !m.quitPending && !m.helpOpen && m.area == controlPaneReport && !m.exporting {
		lines = m.reportLines()
	}
	if len(lines) <= rows {
		return content
	}
	start := 0
	switch m.area {
	case controlPaneConfig:
		start = m.configScroll
	case controlPaneExecution:
		start = m.executionScroll
	case controlPaneReport:
		start = m.reportScroll
		if start+rows > len(lines) {
			start = len(lines) - rows
		}
	}
	start = max(0, min(start, len(lines)-rows))
	return strings.Join(lines[start:start+rows], "\n")
}

func (m ControlPaneModel) helpContent() string {
	var out strings.Builder
	out.WriteString(controlPaneStyles.title.Render("Shortcut help"))
	out.WriteString("\n\n")
	out.WriteString("Tabs: F2 Config • F3 Execution • F4 Report\n")
	out.WriteString("Tab / Shift+Tab: move focus, including the tab strip\n")
	out.WriteString("When tabs are focused: Left/Right chooses; Enter/Space activates\n")
	switch m.area {
	case controlPaneConfig:
		out.WriteString("Configuration: Up/Down or Tab moves controls; Enter activates; Left/Right edits or changes choices\n")
		out.WriteString("Selectors: / filters; arrows move; Space toggles; Tab reaches Apply/Cancel; Esc cancels\n")
		out.WriteString("Ctrl+O saves • Ctrl+R loads • Ctrl+T cycles trust • Ctrl+L opens cipher catalog\n")
	case controlPaneExecution:
		out.WriteString("Execution: Up/Down, PgUp/PgDn or wheel scrolls events; F follows latest\n")
		out.WriteString("Cancel or Ctrl+X cancels either operation; F2/F4 navigates while it runs\n")
	case controlPaneReport:
		out.WriteString("Report: arrows or Tab select sections • Space/Enter expands or collapses\n")
		out.WriteString("PgUp/PgDn, Ctrl+U/D or wheel scroll • /: search • n/p: next/previous • c: clear\n")
		out.WriteString("Tab after the last section focuses export • Enter exports\n")
	}
	out.WriteString("\nEsc: close help. Focus and report state are retained.")
	return out.String()
}

func (m ControlPaneModel) quitConfirmationContent() string {
	var out strings.Builder
	out.WriteString(controlPaneStyles.title.Render("Quit while an operation is active?"))
	out.WriteString("\n\n")
	out.WriteString("Quitting will request cancellation and wait for the service to return.\n")
	out.WriteString("The actual terminal outcome is retained until cleanup finishes.\n\n")
	writeControlButtonPair(&out, false, "Cancel operation and quit", false, "Keep running")
	return out.String()
}

func (m ControlPaneModel) maximumReportScroll() int {
	rows := max(4, m.height-9)
	return max(0, len(m.reportLines())-rows)
}

func (m ControlPaneModel) reportLines() []string {
	content := m.reportContent()
	if m.width > 0 {
		content = ansi.Wordwrap(content, max(1, m.width-4), " ")
	}
	return strings.Split(content, "\n")
}

func (m ControlPaneModel) configurationContent() string {
	if m.selector != nil {
		return m.selectorContent()
	}
	var out strings.Builder
	fmt.Fprintf(&out, "%s\n", controlPaneStyles.title.Render("Configuration — "+controlPaneOperationName(m.configOperation)))
	m.writeConfigurationHeading(&out, "Test / target")
	writeControlField(&out, m.focus == controlPaneOperationFocus,
		fmt.Sprintf("%-*s%s (←/→ or Enter to change)", controlPaneLabelWidth, "Operation:", controlPaneOperationName(m.configOperation)))
	fmt.Fprintf(&out, "  %s\n", controlPaneOperationDescription(m.configOperation))
	writeControlField(&out, m.focus == controlPaneBackendFocus,
		fmt.Sprintf("%-*s%s (←/→ or Enter to change)", controlPaneLabelWidth, "Backend:", httpscheck.SelectedBackend(m.backend)))
	fmt.Fprintf(&out, "  %s\n", controlPaneBackendDescription())
	if m.running {
		out.WriteString("Run in progress: configuration edits and Save/Load are locked until completion.\n")
	}
	if m.backend == httpscheck.BackendOpenSSL {
		if httpscheck.ValidateBackend(m.backend) != nil {
			out.WriteString("OpenSSL is unavailable; select Go to run a test.\n")
		} else {
			out.WriteString("OpenSSL supports default offers and configured trust; HTTPS supports HTTP/1.1 and HTTP/2.\n")
		}
	}
	writeControlField(&out, m.focus == controlPaneURLFocus, m.input.View())
	m.writeConfigurationHeading(&out, "Trust")
	trust := fmt.Sprintf("%-*s%s", controlPaneLabelWidth, "Trust:", m.trust.String())
	if m.focus == controlPaneTrustFocus {
		trust += " (←/→ or Enter to change)"
	}
	writeControlField(&out, m.focus == controlPaneTrustFocus, trust)
	fmt.Fprintf(&out, "  %s\n", controlPaneTrustDescription(m.trust))
	if m.trust == trustUnverified {
		fmt.Fprintf(&out, "\nWARNING: The next %s will be UNVERIFIED; certificate and hostname checks are disabled.",
			controlPaneOperationName(m.configOperation))
	}
	if m.validation != "" && m.focus != controlPaneStartFocus {
		out.WriteString("\n")
		out.WriteString(controlPaneStyles.warning.Render("Input error: " + m.validation))
		out.WriteByte('\n')
	}
	if m.hasEmbeddedCA {
		if m.caSource == "" {
			out.WriteString("CA material: embedded in configuration")
		} else {
			fmt.Fprintf(&out, "CA material: selected file %s", m.caSource)
		}
	} else if strings.TrimSpace(m.caInput.Value()) != "" {
		out.WriteString("CA material: file path pending; read on Save or Replace, and on Start when active")
	} else {
		out.WriteString("No custom CA source or embedded material is selected")
	}
	if !m.trust.usesCA() {
		out.WriteString(" (inactive under current trust policy)")
	}
	out.WriteString(". Saved configurations embed CA material.\n")
	writeControlField(&out, m.focus == controlPaneCAFocus, m.caInput.View())
	writeControlButton(&out, m.focus == controlPaneCAReplaceFocus, "Replace CA from file")
	if m.caStatus != "" {
		fmt.Fprintf(&out, "%s\n", m.caStatus)
	}
	m.writeConfigurationHeading(&out, "TLS offers")
	mode := m.offerMode("versions")
	selections := m.versionSelections
	if m.versionMode == "" && (m.tlsInputs[0].Value() != "" || m.tlsInputs[1].Value() != "") {
		selections = m.tlsInputs[0].Value() + "–" + m.tlsInputs[1].Value()
	}
	writeControlField(&out, m.focus == controlPaneMinimumFocus,
		fmt.Sprintf("TLS versions: %s", m.offerModeControls(mode, offerSelectionSummary(selections))))
	writeControlButton(&out, m.focus == controlPaneVersionsEditFocus, "Edit selections (TLS versions)")
	if problem := m.versionCategoryStatus(); problem != "" {
		fmt.Fprintf(&out, "  TLS versions: %s\n", problem)
	}
	cipherSelections := offerSelectionSummary(m.tlsInputs[2].Value())
	writeControlField(&out, m.focus == controlPaneCipherFocus,
		fmt.Sprintf("Cipher suites ≤1.2: %s",
			m.offerModeControls(m.offerMode("cipher"), cipherSelections)))
	writeControlButton(&out, m.focus == controlPaneCipherEditFocus, "Edit selections (cipher suites ≤1.2)")
	if problem := m.cipherCategoryStatus(); problem != "" {
		fmt.Fprintf(&out, "  Cipher suites: %s\n", problem)
	}
	tls13Mode := m.offerMode("tls13-cipher-suites")
	tls13Selections := offerSelectionSummary(m.tls13CipherSuites)
	writeControlField(&out, m.focus == controlPaneTLS13CipherFocus,
		fmt.Sprintf("TLS 1.3 cipher suites: %s", m.offerModeControls(tls13Mode, tls13Selections)))
	writeControlButton(&out, m.focus == controlPaneTLS13EditFocus, "Edit selections (TLS 1.3 cipher suites)")
	if problem := m.tls13CipherSuiteCategoryStatus(); problem != "" {
		fmt.Fprintf(&out, "  TLS 1.3 cipher suites: %s\n", problem)
	}
	writeControlField(&out, m.focus == controlPaneGroupsFocus,
		fmt.Sprintf("Key exchange groups: %s",
			m.offerModeControls(m.offerMode("groups"), offerSelectionSummary(m.offerSelections("groups")))))
	writeControlButton(&out, m.focus == controlPaneGroupsEditFocus, "Edit selections (key exchange groups)")
	if problem := m.groupCategoryStatus(); problem != "" {
		fmt.Fprintf(&out, "  Key exchange groups: %s\n", problem)
	}
	writeControlField(&out, m.focus == controlPaneSignatureFocus,
		fmt.Sprintf("TLS signature schemes: %s",
			m.offerModeControls(m.offerMode("signatures"), offerSelectionSummary(m.offerSelections("signatures")))))
	writeControlButton(&out, m.focus == controlPaneSignatureEditFocus, "Edit selections (TLS signature schemes)")
	if problem := m.signatureCategoryStatus(); problem != "" {
		fmt.Fprintf(&out, "  TLS signature schemes: %s\n", problem)
	}
	if m.configOperation == testconfig.DiscoveryOperation && m.versionMode == "" && m.tlsInputs[7].Value() != "" {
		writeControlField(&out, m.focus == controlPaneDiscoveryVersionsFocus, m.tlsInputs[7].View())
		out.WriteString("Discovery TLS versions must be explicit and inside the selected TLS range.\n")
	}
	m.writeConfigurationHeading(&out, "Policy options")
	writeControlField(&out, m.focus == controlPaneLegacyFocus,
		policyControlText("Allow legacy TLS 1.0/1.1:", m.tlsInputs[3].Value(),
			"effective gate for legacy versions and insecure suites"))
	writeControlField(&out, m.focus == controlPaneInsecureFocus,
		policyControlText("Allow insecure cipher suites:", m.tlsInputs[4].Value(),
			"stored separately; current execution gates use via legacy policy"))
	writeControlField(&out, m.focus == controlPaneHybridFocus,
		policyControlText("Disable hybrid key exchange:", m.tlsInputs[6].Value(),
			"retained when inactive; conflicts with selected hybrid groups"))
	out.WriteString("\nGo HTTPS requires contiguous versions; discovery probes exact versions. SSL is unsupported.")
	if m.catalog {
		writeTLSControls(&out, m.tlsInputs, true, m.catalogPage)
	}
	m.writeConfigurationHeading(&out, "Configuration / actions")
	if m.validation != "" && m.focus == controlPaneStartFocus {
		out.WriteByte('\n')
		out.WriteString(controlPaneStyles.warning.Render("Input error: " + m.validation))
	}
	out.WriteByte('\n')
	if m.configOperation == testconfig.DiscoveryOperation {
		if count, ok := m.discoveryCombinationCount(); ok {
			fmt.Fprintf(&out, "Requested combinations: %d", count)
			if count > httpscheck.DiscoveryMaxAttempts {
				fmt.Fprintf(&out, "; limit %d means some may be unattempted", httpscheck.DiscoveryMaxAttempts)
			}
			out.WriteString(".\n")
		}
		out.WriteString("WARNING: Discovery makes multiple TLS connections (up to ")
		fmt.Fprintf(&out, "%d in %d seconds)", httpscheck.DiscoveryMaxAttempts,
			int(httpscheck.DiscoveryMaxDuration.Seconds()))
		out.WriteString(" to test selected combinations; no HTTP request. Run only on systems you own or are authorized to assess, keep scope limited, and consider rate and impact.\n")
	}
	if m.running {
		fmt.Fprintf(&out, "Configuration file: %s (locked: operation active)\n",
			m.persistence.path.Value())
		writeLockedControlButton(&out, "Save configuration")
		writeLockedControlButton(&out, "Load configuration")
		writeLockedControlButton(&out, "Start "+controlPaneStartLabel(m.configOperation))
	} else {
		writeControlField(&out, m.focus == controlPaneConfigPathFocus, m.persistence.path.View())
		if m.persistence.status != "" && m.persistence.mode == persistenceInactive {
			fmt.Fprintf(&out, "Configuration result: %s\n", m.persistence.status)
		}
		if m.persistence.lastPath != "" {
			fmt.Fprintf(&out, "Baseline: %s", m.persistence.lastPath)
		} else {
			out.WriteString("Baseline: unsaved configuration")
		}
		if m.configurationDirty() {
			out.WriteString(" (modified)")
		}
		out.WriteByte('\n')
		writeControlButtonPair(&out, m.focus == controlPaneSaveFocus, "Save configuration",
			m.focus == controlPaneLoadFocus, "Load configuration")
		writeControlButton(&out, m.focus == controlPaneStartFocus, "Start "+controlPaneStartLabel(m.configOperation))
	}
	return out.String()
}

func (m ControlPaneModel) writeConfigurationHeading(out *strings.Builder, title string) {
	rule := strings.Repeat("─", max(10, m.width-4))
	fmt.Fprintf(out, "\n%s\n%s\n", controlPaneStyles.title.Render(title),
		lipgloss.NewStyle().Foreground(lipgloss.Color("#7c93b5")).Render(rule))
}

func (m ControlPaneModel) persistenceContent() string {
	var out strings.Builder
	out.WriteString(controlPaneStyles.title.Render("Configuration"))
	out.WriteString("\n\n")
	out.WriteString(m.persistenceViewWithActions(true))
	return out.String()
}

func writeControlField(out *strings.Builder, focused bool, value string) {
	marker := "  "
	if focused {
		marker = "› "
		value = controlPaneStyles.focused.Render(marker + value)
		marker = ""
	}
	fmt.Fprintf(out, "%s%s\n", marker, value)
}

func writeControlButton(out *strings.Builder, focused bool, label string) {
	rendered := strings.ReplaceAll(renderControlButton(focused, label), "\n", "\n  ")
	fmt.Fprintf(out, "  %s\n", rendered)
}

func writeControlButtonPair(out *strings.Builder, firstFocused bool, first string, secondFocused bool, second string) {
	row := lipgloss.JoinHorizontal(lipgloss.Top, renderControlButton(firstFocused, first),
		" ", renderControlButton(secondFocused, second))
	fmt.Fprintf(out, "  %s\n", strings.ReplaceAll(row, "\n", "\n  "))
}

func renderControlButton(focused bool, label string) string {
	style := controlPaneStyles.button
	if strings.HasPrefix(label, "Start ") {
		style = style.Bold(true).Foreground(lipgloss.Color("#67e8f9")).
			BorderForeground(lipgloss.Color("#67e8f9"))
	} else if strings.HasPrefix(label, "Cancel operation") || label == "Overwrite" || label == "Discard and load" {
		style = style.Foreground(lipgloss.Color("#fca5a5")).
			BorderForeground(lipgloss.Color("#f87171"))
	}
	if focused {
		label = "› " + label
		style = style.Bold(true).Foreground(lipgloss.Color("#a5f3fc")).
			BorderForeground(lipgloss.Color("#67e8f9"))
	}
	return style.Render(label)
}

func writeLockedControlButton(out *strings.Builder, label string) {
	fmt.Fprintf(out, "  %s (locked: operation active)\n", label)
}

func (m ControlPaneModel) executionContent() string {
	return m.executionSummary() + "\n" + strings.Join(m.executionEventLines(), "\n")
}

func (m ControlPaneModel) reportContent() string {
	var out strings.Builder
	if m.discovery != nil {
		out.WriteString(controlPaneStyles.title.Render("Server capability discovery report"))
	} else {
		out.WriteString(controlPaneStyles.title.Render("Report"))
	}
	out.WriteString("\n\n")
	if m.result == nil && m.discovery == nil {
		if m.exportMessage != "" {
			fmt.Fprintf(&out, "%s\n", m.exportMessage)
		}
		if m.running {
			if m.configOperation == testconfig.DiscoveryOperation {
				out.WriteString("Server capability discovery report pending — waiting for the current run to return. No observations are streamed.")
			} else {
				out.WriteString("HTTPS test report pending — waiting for the active run to return.")
			}
			return out.String()
		}
		if m.configOperation == testconfig.DiscoveryOperation {
			out.WriteString("No server capability discovery report yet. Configure discovery and activate Start.")
			return out.String()
		}
		out.WriteString("No HTTPS test report yet. Configure a URL and activate Start.")
		return out.String()
	}
	if m.runUnverified || m.discovery != nil && m.discoveryConfig.Config.SkipVerification ||
		m.result != nil && m.result.Verification.Status == httpscheck.StatusUnverified {
		out.WriteString(controlPaneStyles.warning.Render("!!! UNVERIFIED: certificate and hostname verification were disabled !!!\n"))
	}
	m.writeReportSections(&out)
	out.WriteByte('\n')
	if m.exportMessage != "" {
		fmt.Fprintf(&out, "%s\n", m.exportMessage)
	}
	writeReportExportAction(&out, m.reportExportFocused)
	return out.String()
}

func (m ControlPaneModel) reportOutcomeSummary() string {
	var out strings.Builder
	if m.discovery != nil {
		fmt.Fprintf(&out, "Outcome: %s\nTarget: %s\nBackend: %s\nTest type: Server capability discovery\n",
			controlPaneDiscoveryStatus(*m.discovery), m.reportURL, httpscheck.SelectedBackend(m.discoveryConfig.Config.Backend))
		fmt.Fprintf(&out, "Requested TLS: %s; TLS 1.0–1.2 ciphers: %s; TLS 1.3 ciphers: %s\n",
			requestedTLSVersions(m.discoveryConfig.Config.TLS),
			requestedCipherSuites(m.discoveryConfig.Config.TLS.CipherSuites),
			requestedTLS13CipherSuites(m.discoveryConfig.Config.TLS.TLS13CipherSuites))
		fmt.Fprintf(&out, "Requested groups: %s; hybrid disabled: %t\n",
			requestedGroups(m.discoveryConfig.Config.TLS.Groups), m.discoveryConfig.Config.TLS.DisableHybrid)
		fmt.Fprintf(&out, "Requested signature schemes: %s\n",
			requestedSignatureSchemes(m.discoveryConfig.Config.TLS.SignatureSchemes))
		fmt.Fprintf(&out, "Legacy TLS opted in: %t; insecure cipher suites opted in: %t\n",
			m.discoveryConfig.Config.TLS.AllowLegacy, m.discoveryConfig.Config.TLS.AllowInsecureCiphers)
		versions := make([]string, 0, len(m.discoveryConfig.Versions))
		for _, version := range m.discoveryConfig.Versions {
			versions = append(versions, tls.VersionName(version))
		}
		if m.discoveryConfig.DefaultVersions {
			versions = append(versions, "default offer (not an exhaustive inventory)")
		}
		fmt.Fprintf(&out, "Requested discovery TLS versions: %s\n", strings.Join(versions, ", "))
		fmt.Fprintf(&out, "Trust policy: %s\n", trustForConfig(m.discoveryConfig.Config))
		fmt.Fprintf(&out, "Completed observations: %d\n", len(m.discovery.Observations))
		if m.discovery.Stopped != "" {
			out.WriteString("Incomplete discovery: untested combinations remain unknown.\n")
			if len(m.discovery.Observations) > 0 {
				out.WriteString("Partial results: completed observations are retained.\n")
			}
		}
		return out.String()
	}
	if m.result == nil {
		return ""
	}
	if m.result.Failure != nil {
		fmt.Fprintf(&out, "Outcome: HTTPS test failed at %s stage\nReason: %s\n", m.result.Failure.Stage, m.result.Failure.Message)
	} else {
		out.WriteString("Outcome: HTTPS test completed\nHTTP: ")
		out.WriteString(reportValue(string(m.result.HTTP.Status)))
		if m.result.HTTP.StatusCode != 0 {
			fmt.Fprintf(&out, " (%d)", m.result.HTTP.StatusCode)
		}
		out.WriteByte('\n')
	}
	fmt.Fprintf(&out, "Target: %s\nBackend: %s\nTest type: HTTPS test\nTLS version: %s\nCipher suite: %s\nVerification: %s\n",
		m.reportURL, httpscheck.SelectedBackend(m.requestedConfig.Backend),
		observedReportValueOrLegacy(m.result.TLS.VersionObservation, m.result.TLS.Version),
		observedReportValueOrLegacy(m.result.TLS.CipherSuiteObservation, m.result.TLS.CipherSuite),
		reportValue(string(m.result.Verification.Status)))
	fmt.Fprintf(&out, "Requested signature schemes: %s\n",
		requestedSignatureSchemes(m.requestedConfig.TLS.SignatureSchemes))
	fmt.Fprintf(&out, "Group: %s; ALPN: %s\n",
		observedReportValue(m.result.TLS.NegotiatedGroup),
		observedReportValueOrLegacy(m.result.TLS.ALPNObservation, m.result.TLS.ALPN))
	return out.String()
}

func writeReportExportAction(out *strings.Builder, focused bool) {
	writeControlButton(out, focused, "Export Markdown")
}

func (m ControlPaneModel) startControlPaneExport() (tea.Model, tea.Cmd) {
	if m.result != nil {
		m.reportConfig = m.requestedConfig
	}
	next, command := m.Model.startExport()
	m.Model = next.(Model)
	styleControlInput(&m.exportInput)
	m.exportInput.SetWidth(max(10, m.width-36))
	m.reportScroll = 0
	return m, command
}

func defaultValue(value uint16) string {
	if value == 0 {
		return "backend default"
	}
	return tls.VersionName(value)
}

func requestedCipherSuites(suites []uint16) string {
	if suites == nil {
		return "backend default"
	}
	if len(suites) == 0 {
		return "none (invalid for TLS 1.0–1.2)"
	}
	names := make([]string, 0, len(suites))
	for _, id := range suites {
		names = append(names, tls.CipherSuiteName(id))
	}
	return strings.Join(names, ", ")
}

func requestedTLS13CipherSuites(suites []uint16) string {
	if suites == nil {
		return "backend default"
	}
	if len(suites) == 0 {
		return "none (invalid when TLS 1.3 is active)"
	}
	names := make([]string, 0, len(suites))
	for _, id := range suites {
		names = append(names, httpscheck.TLS13CipherSuiteName(id))
	}
	return strings.Join(names, ", ")
}

func requestedGroups(groups []tls.CurveID) string {
	if groups == nil {
		return "backend default"
	}
	if len(groups) == 0 {
		return "none (invalid)"
	}
	names := make([]string, 0, len(groups))
	for _, id := range groups {
		names = append(names, id.String())
	}
	return strings.Join(names, ", ")
}

func requestedSignatureSchemes(schemes []uint16) string {
	if schemes == nil {
		return "backend default"
	}
	if len(schemes) == 0 {
		return "none"
	}
	names := make([]string, 0, len(schemes))
	for _, id := range schemes {
		name := "unsupported"
		for _, scheme := range httpscheck.SignatureSchemeCatalog() {
			if scheme.ID == id {
				name = scheme.Name
				break
			}
		}
		names = append(names, name)
	}
	return strings.Join(names, ", ")
}

func trustForConfig(config httpscheck.Config) string {
	switch {
	case config.SkipVerification:
		return "unverified"
	case config.TrustOnlyCustomRoots:
		return "custom CA only"
	case config.CustomCARequested:
		return "system + custom CA"
	default:
		return "system roots (verified)"
	}
}

func reportValue(value string) string {
	if value == "" {
		return "not attempted"
	}
	return value
}

// ViewContent returns the control pane's rendered content.
func (m ControlPaneModel) ViewContent() string {
	return m.View().Content
}

func controlPaneStatus(result httpscheck.Result) string {
	if result.Failure != nil {
		return fmt.Sprintf("HTTPS test failed at %s stage.", executionFailureStage(result.Failure.Stage))
	}
	if result.HTTP.Status == httpscheck.StatusHTTPError {
		return fmt.Sprintf("HTTPS test completed with HTTP error (%d).", result.HTTP.StatusCode)
	}
	if result.HTTP.Status == httpscheck.StatusRedirect {
		return fmt.Sprintf("HTTPS test completed with redirect (%d; not followed).", result.HTTP.StatusCode)
	}
	return fmt.Sprintf("HTTPS test completed with HTTP %d.", result.HTTP.StatusCode)
}

func controlPaneValidationMessage(reason urlpolicy.RejectionReason) string {
	switch reason {
	case urlpolicy.ReasonMalformedURL:
		return "invalid HTTPS URL"
	case urlpolicy.ReasonHTTPSRequired, urlpolicy.ReasonAbsoluteURLRequired:
		return "URL must be an absolute HTTPS URL with a host"
	case urlpolicy.ReasonUserInfoNotAllowed:
		return "URL user information is not allowed"
	case urlpolicy.ReasonInvalidPort:
		return "URL port must be between 1 and 65535"
	default:
		return "invalid HTTPS URL"
	}
}
