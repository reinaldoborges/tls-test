package tui

import (
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/x/ansi"
	"github.com/reinaldoborges/tls-test/internal/operation"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

const executionHistoryLimit = 1000

type executionEvent struct {
	at   time.Time
	text string
}

type executionHistory struct {
	entries   []executionEvent
	discarded int
	unread    int
	follow    bool
}

type progressQueue struct {
	mu        sync.Mutex
	entries   []executionEvent
	discarded int
}

func (q *progressQueue) add(progress operation.DiscoveryProgress) {
	event := executionEvent{time.Now(), fmt.Sprintf(
		"Progress: %d/%d combinations processed; %d handshakes.",
		progress.Completed, progress.Planned, progress.Attempted)}
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.entries) == executionHistoryLimit {
		q.entries = q.entries[1:]
		q.discarded++
	}
	q.entries = append(q.entries, event)
}

func (m *ControlPaneModel) startExecution(operation testconfig.Operation) {
	m.runOperation = operation
	m.runStarted = time.Now()
	m.runElapsed = 0
	m.progressEvents = nil
	m.events = executionHistory{follow: true}
	m.executionScroll = 0
	m.appendEvent(m.runStarted, "Started "+controlPaneOperationName(operation)+".")
	if m.runUnverified {
		m.appendEvent(m.runStarted, "Warning: certificate and hostname verification disabled.")
	}
}

func (m *ControlPaneModel) appendEvent(at time.Time, text string) {
	if len(m.events.entries) == executionHistoryLimit {
		m.events.entries = m.events.entries[1:]
		m.events.discarded++
		m.executionScroll = max(0, m.executionScroll-1)
	}
	m.events.entries = append(m.events.entries, executionEvent{at, text})
	if !m.events.follow {
		m.events.unread++
	}
}

func (m *ControlPaneModel) drainProgress() {
	if m.progressEvents == nil {
		return
	}
	q := m.progressEvents
	q.mu.Lock()
	entries, discarded := q.entries, q.discarded
	q.entries, q.discarded = nil, 0
	q.mu.Unlock()
	m.events.discarded += discarded
	if !m.events.follow {
		m.events.unread += discarded
	}
	for _, entry := range entries {
		m.appendEvent(entry.at, entry.text)
	}
}

func (m *ControlPaneModel) recordHTTPSResult(result operation.HTTPSResult) {
	now := time.Now()
	if len(result.Warnings) > 0 {
		m.appendEvent(now, fmt.Sprintf("Warnings returned: %d; details in Report.", len(result.Warnings)))
	}
	if result.Failure != nil {
		m.appendEvent(now, fmt.Sprintf("Failure at %s stage; details in Report.", executionFailureStage(result.Failure.Stage)))
	}
	m.appendEvent(now, "Ended: "+m.status)
}

func executionFailureStage(stage operation.FailureStage) string {
	switch stage {
	case operation.FailureInput, operation.FailureConnection, operation.FailureTLS,
		operation.FailureVerification, operation.FailureHTTP, operation.FailureResponse:
		return string(stage)
	default:
		return "unknown"
	}
}

func (m *ControlPaneModel) recordDiscoveryResult(result operation.DiscoveryResult) {
	now := time.Now()
	if len(result.Warnings) > 0 {
		m.appendEvent(now, fmt.Sprintf("Warnings returned: %d; details in Report.", len(result.Warnings)))
	}
	counts := make(map[string]int)
	for _, observation := range result.Observations {
		if observation.FailureStage != "" {
			counts[executionFailureStage(observation.FailureStage)]++
		}
	}
	for _, stage := range []string{"input", "connection", "TLS", "verification", "HTTP", "response", "unknown"} {
		if count := counts[stage]; count > 0 {
			m.appendEvent(now, fmt.Sprintf("Attempts with %s-stage failures: %d; details in Report.", stage, count))
		}
	}
	if result.Stopped != "" {
		m.appendEvent(now, "Discovery stopped with incomplete observations; details in Report.")
	} else {
		m.appendEvent(now, "Discovery completed; observations available in Report.")
	}
}

func executionTarget(target string) string {
	u, err := url.Parse(target)
	if err != nil {
		return "(unavailable)"
	}
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	return u.String()
}

func (m ControlPaneModel) executionSummary() string {
	var out strings.Builder
	out.WriteString("Execution\n")
	if m.runStarted.IsZero() {
		if !m.hasHTTPSExecutor() ||
			m.configOperation == testconfig.DiscoveryOperation && !m.hasDiscoveryExecutor() {
			out.WriteString("No backend is available; Start cannot issue a request or create a result.\n")
			return out.String()
		}
		out.WriteString("Ready — no request has been made.\n")
		return out.String()
	}
	elapsed := m.runElapsed
	if m.running {
		elapsed = time.Since(m.runStarted)
	}
	fmt.Fprintf(&out, "Operation: %s\n", controlPaneOperationName(m.runOperation))
	fmt.Fprintf(&out, "Target: %s\n", executionTarget(m.reportURL))
	status := m.status
	if m.running {
		status = m.spinner.View() + " " + status
	}
	fmt.Fprintf(&out, "Status: %s\nElapsed: %s\n", status, elapsed.Round(time.Second))
	if m.runOperation == testconfig.DiscoveryOperation {
		if m.discoveryProgress != nil && m.discoveryProgress.Load() != nil {
			p := m.discoveryProgress.Load()
			fmt.Fprintf(&out, "%d/%d combinations processed; %d handshakes.\n", p.Completed, p.Planned, p.Attempted)
		} else if m.discovery != nil {
			if m.discovery.PlannedKnown {
				fmt.Fprintf(&out, "%d/%d combinations processed; %d handshakes.\n",
					len(m.discovery.Observations), m.discovery.Planned, m.discovery.Attempted)
			} else {
				fmt.Fprintf(&out, "%d combinations processed; %d handshakes; plan unknown.\n",
					len(m.discovery.Observations), m.discovery.Attempted)
			}
		} else {
			out.WriteString("Progress: awaiting discovery counts.\n")
		}
		fmt.Fprintf(&out, "Limits: %d handshakes, %s.\n", operation.DiscoveryMaxAttempts, operation.DiscoveryMaxDuration)
	} else if m.running {
		out.WriteString("Running one bounded HTTPS GET; progress indeterminate.\n")
	}
	if m.runUnverified {
		out.WriteString("WARNING: UNVERIFIED operation.\n")
	}
	if m.running {
		writeControlButton(&out, false, "Cancel operation")
	} else if m.result != nil || m.discovery != nil {
		out.WriteString(controlPaneStyles.focused.Render("Report available (F4).") + "\n")
	}
	if m.discovery != nil && m.discovery.Stopped != "" {
		out.WriteString("Incomplete discovery; returned observations may be partial.\n")
	}
	return out.String()
}

func (m ControlPaneModel) executionEventLines() []string {
	lines := make([]string, 0, len(m.events.entries))
	for _, event := range m.events.entries {
		lines = append(lines, event.at.Format("15:04:05")+" "+event.text)
	}
	return lines
}

func (m ControlPaneModel) executionLayout(rows, width int) ([]string, int) {
	summary := strings.Split(strings.TrimSuffix(m.executionSummary(), "\n"), "\n")
	for i := range summary {
		summary[i] = ansi.Truncate(summary[i], width, "…")
	}
	follow := "following"
	if !m.events.follow {
		follow = fmt.Sprintf("paused; %d unread", m.events.unread)
	}
	header := fmt.Sprintf("Event log (%s; %d discarded) [ Follow latest ]", follow, m.events.discarded)
	summary = append(summary, ansi.Truncate(header, width, "…"))
	return summary, max(1, rows-len(summary))
}

func (m ControlPaneModel) visibleExecutionContent(rows, width int) string {
	summary, available := m.executionLayout(rows, width)
	events := m.executionEventLines()
	start := max(0, min(m.executionScroll, len(events)-available))
	if m.events.follow {
		start = max(0, len(events)-available)
	}
	for _, event := range events[start:min(len(events), start+available)] {
		summary = append(summary, ansi.Truncate(event, width, "…"))
	}
	return strings.Join(summary, "\n")
}

func (m *ControlPaneModel) scrollExecution(delta int) {
	_, available := m.executionLayout(max(4, m.height-9), max(1, m.width-4))
	tail := max(0, len(m.events.entries)-available)
	if m.events.follow {
		m.executionScroll = tail
	}
	m.executionScroll = max(0, min(m.executionScroll+delta, tail))
	if delta < 0 {
		m.events.follow = false
	} else if m.executionScroll == tail {
		m.followExecution()
	}
}

func (m *ControlPaneModel) followExecution() {
	m.events.follow = true
	m.events.unread = 0
}
