package tui

import (
	"context"
	"fmt"
	"strings"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/urlpolicy"
)

const (
	controlPaneMinimumWidth  = 80
	controlPaneMinimumHeight = 25
)

const (
	controlPaneConfig = iota
	controlPaneExecution
	controlPaneReport
)

const (
	controlPaneURLFocus = iota
	controlPaneStartFocus
)

var controlPaneStyles = struct {
	panel   lipgloss.Style
	title   lipgloss.Style
	heading lipgloss.Style
	active  lipgloss.Style
	button  lipgloss.Style
	warning lipgloss.Style
}{
	panel: lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		Padding(0, 1),
	title:   lipgloss.NewStyle().Bold(true).Underline(true),
	heading: lipgloss.NewStyle().Bold(true),
	active:  lipgloss.NewStyle().Bold(true).Reverse(true),
	button:  lipgloss.NewStyle().Bold(true).Border(lipgloss.RoundedBorder()).Padding(0, 1),
	warning: lipgloss.NewStyle().Bold(true),
}

// ControlPaneModel is the explicitly opted-in, limited HTTPS test pane.
type ControlPaneModel struct {
	service    Service
	urlInput   textinput.Model
	spinner    spinner.Model
	focusCmd   tea.Cmd
	focus      int
	area       int
	width      int
	height     int
	running    bool
	status     string
	validation string
	reportURL  string
	result     *httpscheck.Result
}

type controlPaneResultMsg httpscheck.Result

// NewControlPaneModel creates the temporary, limited control-pane interface.
func NewControlPaneModel(service Service) ControlPaneModel {
	input := textinput.New()
	input.Prompt = "HTTPS URL: "
	input.Placeholder = "https://example.test/"
	input.SetWidth(48)
	focusCmd := input.Focus()
	return ControlPaneModel{
		service:  service,
		urlInput: input,
		spinner:  spinner.New(spinner.WithSpinner(spinner.MiniDot)),
		focusCmd: focusCmd,
		width:    controlPaneMinimumWidth,
		height:   controlPaneMinimumHeight,
		status:   "Ready — no request has been made.",
	}
}

// Init focuses the URL field without starting a request.
func (m ControlPaneModel) Init() tea.Cmd {
	return m.focusCmd
}

// Update handles navigation, URL editing, and explicit HTTPS test starts.
func (m ControlPaneModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch message := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = message.Width, message.Height
		m.urlInput.SetWidth(max(10, m.width-34))
		return m, nil
	case controlPaneResultMsg:
		result := httpscheck.Result(message)
		m.result = &result
		m.running = false
		m.status = controlPaneStatus(result)
		return m, nil
	case spinner.TickMsg:
		if !m.running {
			return m, nil
		}
		var command tea.Cmd
		m.spinner, command = m.spinner.Update(message)
		return m, command
	case tea.KeyPressMsg:
		if (message.Code == 'c' && message.Mod&tea.ModCtrl != 0) || message.Code == tea.KeyEscape {
			return m, tea.Quit
		}
		if message.Mod&tea.ModAlt != 0 && message.Code >= '1' && message.Code <= '3' {
			m.area = int(message.Code - '1')
			return m, nil
		}
		if message.Code == tea.KeyTab || message.Code == tea.KeyUp || message.Code == tea.KeyDown {
			backward := message.Mod&tea.ModShift != 0 || message.Code == tea.KeyUp
			return m.moveControlPaneFocus(backward)
		}
		if message.Code == tea.KeyEnter {
			if m.running || m.area != controlPaneConfig || m.focus != controlPaneStartFocus {
				return m, nil
			}
			return m.start()
		}
		if m.running || m.area != controlPaneConfig || m.focus != controlPaneURLFocus {
			return m, nil
		}
		return m.updateURLInput(message)
	default:
		if m.running || m.area != controlPaneConfig || m.focus != controlPaneURLFocus {
			return m, nil
		}
		return m.updateURLInput(msg)
	}
}

func (m ControlPaneModel) updateURLInput(msg tea.Msg) (tea.Model, tea.Cmd) {
	previous := m.urlInput.Value()
	var command tea.Cmd
	m.urlInput, command = m.urlInput.Update(msg)
	if m.urlInput.Value() != previous {
		m.validation = ""
	}
	return m, command
}

func (m ControlPaneModel) moveControlPaneFocus(backward bool) (tea.Model, tea.Cmd) {
	if m.area != controlPaneConfig {
		return m, nil
	}
	if backward {
		m.focus = controlPaneURLFocus
	} else {
		m.focus = controlPaneStartFocus
	}
	var command tea.Cmd
	if m.focus == controlPaneURLFocus {
		command = m.urlInput.Focus()
	} else {
		m.urlInput.Blur()
	}
	return m, command
}

func (m ControlPaneModel) start() (tea.Model, tea.Cmd) {
	target, reason := urlpolicy.Parse(m.urlInput.Value())
	if reason != urlpolicy.ReasonNone {
		m.validation = controlPaneValidationMessage(reason)
		return m, nil
	}

	m.validation = ""
	m.result = nil
	m.running = true
	m.status = "Running one HTTPS GET…"
	m.area = controlPaneExecution
	m.reportURL = target.String()
	config := httpscheck.Config{URL: target.String()}
	return m, tea.Batch(
		m.spinner.Tick,
		func() tea.Msg {
			return controlPaneResultMsg(m.service.Run(context.Background(), config))
		},
	)
}

// View renders the boxed navigation rail and the selected control-pane area.
func (m ControlPaneModel) View() tea.View {
	if m.width < controlPaneMinimumWidth || m.height < controlPaneMinimumHeight {
		message := fmt.Sprintf(
			"Resize to at least %d columns by %d rows. Ctrl+C quits; an active HTTPS test continues.",
			controlPaneMinimumWidth, controlPaneMinimumHeight,
		)
		return tea.NewView(controlPaneStyles.warning.Render(message))
	}

	railWidth := 18
	contentWidth := max(24, m.width-railWidth-9)
	rail := controlPaneStyles.panel.Width(railWidth).Render(m.navigationRail())
	content := controlPaneStyles.panel.Width(contentWidth).Render(m.areaContent())
	body := lipgloss.JoinHorizontal(lipgloss.Top, rail, content)
	status := m.status
	if m.running {
		status = fmt.Sprintf("%s %s", m.spinner.View(), status)
	}
	footer := fmt.Sprintf(
		"Status: %s\nAlt+1/2/3: areas • Tab/Shift+Tab or Up/Down: controls\nEnter: focused Start only • Left/Right: URL editing • Ctrl+C: quit",
		status,
	)
	return tea.NewView(body + "\n" + footer)
}

func (m ControlPaneModel) navigationRail() string {
	var out strings.Builder
	out.WriteString(controlPaneStyles.heading.Render("TLS test"))
	out.WriteString("\n\n")
	areas := []string{"Configuration", "Execution", "Report"}
	for index, area := range areas {
		if index == m.area {
			fmt.Fprintf(&out, "› %s\n", controlPaneStyles.active.Render(area))
		} else {
			fmt.Fprintf(&out, "  %s\n", area)
		}
	}
	return out.String()
}

func (m ControlPaneModel) areaContent() string {
	switch m.area {
	case controlPaneExecution:
		return m.executionContent()
	case controlPaneReport:
		return m.reportContent()
	default:
		return m.configurationContent()
	}
}

func (m ControlPaneModel) configurationContent() string {
	var out strings.Builder
	out.WriteString(controlPaneStyles.title.Render("Configuration"))
	out.WriteString("\n\n")
	if m.focus == controlPaneURLFocus {
		out.WriteString("› ")
	} else {
		out.WriteString("  ")
	}
	out.WriteString(m.urlInput.View())
	out.WriteString("\n\n")
	if m.focus == controlPaneStartFocus {
		out.WriteString("› ")
	} else {
		out.WriteString("  ")
	}
	button := "[ Start HTTPS test ]"
	if m.focus == controlPaneStartFocus {
		button = controlPaneStyles.button.Render(button)
	}
	out.WriteString(button)
	out.WriteString("\n\n")
	out.WriteString(controlPaneStyles.warning.Render(
		"WARNING: This temporary pane supports only one HTTPS GET with system trust.",
	))
	out.WriteString("\n\nTLS version, cipher, group and custom-CA controls, verification opt-out, discovery, configuration save/load, and report export are unavailable here.")
	if m.validation != "" {
		out.WriteString("\n\n")
		out.WriteString(controlPaneStyles.warning.Render("Input error: " + m.validation))
	}
	return out.String()
}

func (m ControlPaneModel) executionContent() string {
	var out strings.Builder
	out.WriteString(controlPaneStyles.title.Render("Execution"))
	out.WriteString("\n\n")
	if m.running {
		out.WriteString("Running one bounded HTTPS GET…\n")
	} else {
		fmt.Fprintf(&out, "%s\n", m.status)
	}
	if m.reportURL != "" {
		fmt.Fprintf(&out, "Target: %s\n", m.resultTarget())
	}
	if m.running {
		out.WriteString("\nConfiguration is read-only while the request runs. Area navigation remains available.")
	}
	return out.String()
}

func (m ControlPaneModel) reportContent() string {
	var out strings.Builder
	out.WriteString(controlPaneStyles.title.Render("Report"))
	out.WriteString("\n\n")
	if m.result == nil {
		out.WriteString("No HTTPS test report yet. Configure a URL and activate Start.")
		return out.String()
	}
	fmt.Fprintf(&out, "Target: %s\n", m.reportURL)
	if m.result.Failure != nil {
		fmt.Fprintf(&out, "Outcome: HTTPS test failed at %s stage\n", m.result.Failure.Stage)
		fmt.Fprintf(&out, "Failure: %s\n", m.result.Failure.Message)
	} else {
		out.WriteString("Outcome: HTTPS test completed\n")
	}
	fmt.Fprintf(&out, "TLS: %s\n", reportValue(string(m.result.TLS.Status)))
	if m.result.TLS.Version != "" {
		fmt.Fprintf(&out, "TLS version: %s\n", m.result.TLS.Version)
	}
	fmt.Fprintf(&out, "Certificate verification: %s\n", reportValue(string(m.result.Verification.Status)))
	fmt.Fprintf(&out, "HTTP: %s", reportValue(string(m.result.HTTP.Status)))
	if m.result.HTTP.StatusCode != 0 {
		fmt.Fprintf(&out, " (%d)", m.result.HTTP.StatusCode)
	}
	out.WriteByte('\n')
	if m.result.HTTP.BodyTruncated {
		fmt.Fprintf(&out, "Response body: %d bytes retained (truncated)\n", len(m.result.HTTP.Body))
	} else if len(m.result.HTTP.Body) > 0 {
		fmt.Fprintf(&out, "Response body: %d bytes retained; contents omitted\n", len(m.result.HTTP.Body))
	}
	out.WriteString("Redirects are reported without following them; response content is bounded to 64 KiB.")
	return out.String()
}

func (m ControlPaneModel) resultTarget() string {
	return m.reportURL
}

func controlPaneStatus(result httpscheck.Result) string {
	if result.Failure != nil {
		return fmt.Sprintf("HTTPS test failed at %s stage.", result.Failure.Stage)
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

func reportValue(value string) string {
	if value == "" {
		return "not attempted"
	}
	return value
}
