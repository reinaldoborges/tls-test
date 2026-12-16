package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/x/ansi"
)

func (m Model) viewportLines() []string {
	content := m.content()
	if m.width > 0 {
		content = ansi.Hardwrap(content, m.width, true)
	}
	return strings.Split(strings.TrimSuffix(content, "\n"), "\n")
}

func (m *Model) scrollByPage(down bool) {
	if m.height < 2 {
		return
	}
	page := m.height - 1
	if down {
		m.scroll += page
	} else {
		m.scroll -= page
	}
	m.scroll = max(0, min(m.scroll, max(0, len(m.viewportLines())-page)))
}

func (m Model) visibleContent() string {
	if m.height < 2 || m.width < 1 {
		return m.content()
	}
	lines := m.viewportLines()
	page := m.height - 1
	start := max(0, min(m.scroll, max(0, len(lines)-page)))
	end := min(start+page, len(lines))
	footer := fmt.Sprintf("Ctrl+D/U: scroll (%d-%d/%d)", start+1, end, len(lines))
	return strings.Join(lines[start:end], "\n") + "\n" + ansi.Truncate(footer, m.width, "")
}
