package tui

import (
	"crypto/tls"
	"net/http"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestReportSectionsStartCollapsedAndSupportKeyboardNavigation(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.width, model.height = 120, 80
	model.result = &httpscheck.Result{HTTP: httpscheck.HTTPResult{
		Headers: http.Header{"Example": {"value"}},
		Body:    []byte("response fixture"),
	}}
	model.setFocus(controlPaneMinimumFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	view := ansi.Strip(model.View().Content)
	order := []string{"Outcome", "TLS", "Certificate / verification", "HTTP", "Inputs", "Response headers", "Response body", "Certificate terminology"}
	last := -1
	for _, title := range order {
		index := strings.Index(view, "[+] "+title)
		if index < 0 || index <= last {
			t.Fatalf("collapsed section %q missing or out of order:\n%s", title, view)
		}
		last = index
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyDown})
	if !strings.Contains(ansi.Strip(model.View().Content), "› [+] TLS") {
		t.Fatal("Down did not focus the TLS section")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab})
	if !strings.Contains(ansi.Strip(model.View().Content), "› [+] Certificate / verification") {
		t.Fatal("Tab did not focus the next report section")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyEnter})
	if !strings.Contains(ansi.Strip(model.View().Content), "› [-] Certificate / verification") {
		t.Fatal("Enter did not expand the focused section")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	if !strings.Contains(ansi.Strip(model.View().Content), "› [+] TLS") {
		t.Fatal("Shift+Tab did not focus the previous section")
	}
}

func TestReportDownNavigatesFromConfigurationSelector(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.width, model.height = 120, 80
	model.result = &httpscheck.Result{}
	model.setFocus(controlPaneMinimumFocus)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	before := model.reportSection
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyDown})
	if model.reportSection != before+1 {
		t.Fatal("Down did not select the next report section")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyRight})
	if model.reportSection != before+2 || model.versionMode != "" {
		t.Fatal("Right changed the configuration selector instead of the report section")
	}
}

func TestReportTabFocusTraversesSectionsAndExport(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.result = &httpscheck.Result{}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	for range len(model.reportSections()) {
		model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab})
	}
	if !model.reportExportFocused || !strings.Contains(ansi.Strip(model.View().Content), "› Export Markdown") {
		t.Fatal("Tab did not reach the report export action")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyUp})
	if model.reportExportFocused || model.reportSection != len(model.reportSections())-1 {
		t.Fatal("Up did not return from export to the last section")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	if model.reportExportFocused || model.reportSection != len(model.reportSections())-1 {
		t.Fatal("Shift+Tab did not return from export to the last section")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	for range len(model.reportSections()) {
		model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	}
	if !model.tabFocus {
		t.Fatal("Shift+Tab before the first section did not reach the tab strip")
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyDown})
	if model.tabFocus || model.reportSection != 0 {
		t.Fatal("Down did not return focus from the tab strip to the first report section")
	}
}

func TestExpandedReportSectionsHaveBlankLinesBetweenThem(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.width, model.height = 120, 80
	model.result = &httpscheck.Result{HTTP: httpscheck.HTTPResult{Body: []byte("body fixture")}}
	model.reportCollapsed = map[string]bool{
		"HTTP": false, "Response body": false, "Certificate terminology": false,
	}
	content := ansi.Strip(model.reportContent())
	for _, next := range []string{"Inputs", "Certificate terminology"} {
		if !strings.Contains(content, "\n\n  [+] "+next) &&
			!strings.Contains(content, "\n\n  [-] "+next) {
			t.Errorf("missing blank line before %s:\n%s", next, content)
		}
	}
	if !strings.Contains(content, "\n\n  ╭") {
		t.Errorf("missing blank line after certificate terminology:\n%s", content)
	}
}

func TestHTTPReportHeaderOrderRemainsStableWhileScrolling(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.result = &httpscheck.Result{HTTP: httpscheck.HTTPResult{
		Headers: http.Header{
			"Zebra": {"z"}, "Alpha": {"a1", "a2"}, "Middle": {"m"},
			"Delta": {"d"}, "Echo": {"e"}, "Foxtrot": {"f"},
		},
		Body: []byte("fixture response body"),
	}}
	model.selectArea(controlPaneReport)
	var first string
	for range 100 {
		model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyDown})
		for _, section := range model.reportSections() {
			if section.title != "HTTP" {
				continue
			}
			if first == "" {
				first = section.body
			} else if section.body != first {
				t.Fatalf("HTTP headers changed order while scrolling:\nfirst:\n%s\nlater:\n%s", first, section.body)
			}
		}
	}
	if !strings.Contains(first, "Alpha: a1\nAlpha: a2\nDelta: d\nEcho: e\nFoxtrot: f\nMiddle: m\nZebra: z\n") {
		t.Fatalf("headers are not in stable alphabetical order with values preserved:\n%s", first)
	}
	if !strings.Contains(first, "\n\nResponse body") {
		t.Fatalf("response body is not separated from headers:\n%s", first)
	}
}

func TestReportSectionHeadingsAreColored(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
	model := NewControlPaneModel(&controlPaneTestService{})
	model.result = &httpscheck.Result{}
	var out strings.Builder
	model.writeReportSections(&out)
	lines := strings.Split(out.String(), "\n")
	for _, title := range []string{"TLS", "Certificate / verification", "HTTP"} {
		found := false
		for _, line := range lines {
			if strings.Contains(ansi.Strip(line), "[+] "+title) || strings.Contains(ansi.Strip(line), "[-] "+title) {
				found = true
				if line == ansi.Strip(line) {
					t.Errorf("section %q has no color", title)
				}
				break
			}
		}
		if !found {
			t.Errorf("section %q is missing", title)
		}
	}
	t.Setenv("NO_COLOR", "1")
	model.selectArea(controlPaneReport)
	model.height = 100
	view := model.View().Content
	if view != ansi.Strip(view) {
		t.Fatal("NO_COLOR report contains ANSI styles")
	}
	for _, title := range []string{"TLS", "Certificate / verification", "HTTP"} {
		if !strings.Contains(view, title) {
			t.Errorf("NO_COLOR report lost section %q", title)
		}
	}
}

func TestReportSummaryShowsObservedConnection(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{result: httpscheck.Result{
		TLS:          httpscheck.TLSResult{Status: httpscheck.StatusSucceeded, Version: "TLS 1.3", CipherSuite: "fixture-suite"},
		Verification: httpscheck.VerificationResult{Status: httpscheck.StatusSucceeded},
		HTTP:         httpscheck.HTTPResult{Status: httpscheck.StatusSucceeded},
	}})
	model.input.SetValue("https://summary.example/")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model = expandReportSection(t, model, "Outcome")
	view := model.View().Content
	for _, want := range []string{"Outcome:", "summary.example", "Backend: go", "Test type: HTTPS test", "TLS 1.3", "fixture-suite", "Verification: succeeded"} {
		if !strings.Contains(view, want) {
			t.Errorf("summary missing %q:\n%s", want, view)
		}

	}
}

func TestReportSectionsProjectCanonicalFailureDetails(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.reportURL = "https://failure.example/"
	model.requestedConfig = httpscheck.Config{Backend: httpscheck.BackendGo}
	model.reportConfig = model.requestedConfig
	model.result = &httpscheck.Result{
		Failure: &httpscheck.Failure{Stage: httpscheck.StageConnection, Message: "canonical failure detail"},
	}

	var sectionText strings.Builder
	for _, section := range model.reportSections() {
		sectionText.WriteString(section.title)
		sectionText.WriteByte('\n')
		sectionText.WriteString(section.body)
	}
	if !strings.Contains(sectionText.String(), "canonical failure detail") {
		t.Fatalf("report sections omit canonical failure detail: %s", sectionText.String())
	}
}

func TestReportSearchFindsCollapsedDiscoveryAttemptAndSurvivesResize(t *testing.T) {
	service := &controlPaneDiscoveryService{discoveryResult: httpscheck.DiscoveryResult{
		Stopped: "attempt limit reached",
		Observations: []httpscheck.DiscoveryObservation{
			{Version: tls.VersionTLS12, Outcome: httpscheck.DiscoveryRejected, Detail: "first attempt"},
			{Version: tls.VersionTLS13, Outcome: httpscheck.DiscoveryInconclusive, Detail: "distinctive needle"},
		},
	}}
	model := NewControlPaneModel(service)
	model.input.SetValue("https://discovery.example/")
	model.tlsInputs[7].SetValue("1.2,1.3")
	model = focusControlPaneOperation(t, model)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: ' '})
	model, _ = pressControlPaneKey(t, model, tea.KeyRight)
	model, _ = pressControlPaneKey(t, model, tea.KeyRight)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: ' '})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '/'})
	next, _ := model.Update(tea.PasteMsg{Content: "distinctive needle"})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if view := strings.Join(strings.Fields(ansi.Strip(model.View().Content)), " "); !strings.Contains(view, "distinctive needle") || !strings.Contains(view, "Attempt 2") {
		t.Fatalf("search did not reveal the matching attempt: %s", view)
	}

	next, _ = model.Update(tea.WindowSizeMsg{Width: 60, Height: 20})
	model = next.(ControlPaneModel)
	if !strings.Contains(model.View().Content, "80") {
		t.Fatalf("missing resize guidance: %s", model.View().Content)
	}
	next, _ = model.Update(tea.WindowSizeMsg{Width: 80, Height: 25})
	model = next.(ControlPaneModel)
	if view := model.View().Content; !strings.Contains(view, "distinctive needle") || !strings.Contains(view, "Attempt 2") {
		t.Fatalf("resize lost search position or results: %s", view)
	}
}

func TestReportSectionNavigationAndSearchFeedback(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{result: httpscheck.Result{
		HTTP: httpscheck.HTTPResult{Status: httpscheck.StatusSucceeded},
		TLS:  httpscheck.TLSResult{PeerCertificates: []httpscheck.CertificateInfo{{Subject: "CN=hidden.example"}}},
	}})
	model.input.SetValue("https://example.test/")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model, _ = pressControlPaneKey(t, model, tea.KeyRight)
	model, _ = pressControlPaneKey(t, model, tea.KeyRight)
	if !strings.Contains(model.View().Content, "› [+] Certificate / verification") {
		t.Fatalf("certificate section not selected: %s", model.View().Content)
	}

	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: ' '})
	if !strings.Contains(model.View().Content, "› [-] Certificate / verification") {
		t.Fatalf("certificate section not expanded: %s", model.View().Content)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '/'})
	next, _ := model.Update(tea.PasteMsg{Content: "not present"})
	model = next.(ControlPaneModel)
	if !strings.Contains(ansi.Strip(model.View().Content), "Search: not present") {
		t.Fatalf("search input is not visible: %s", model.View().Content)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if !strings.Contains(model.View().Content, `No match for "not present"`) {
		t.Fatalf("missing search feedback: %s", model.View().Content)
	}
}

func TestReportSearchCountsEveryLiteralOccurrence(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.result = &httpscheck.Result{Warnings: []string{"Needle appears; needle appears again"}}
	canonical, err := model.canonicalReportMarkdown()
	if err != nil {
		t.Fatal(err)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '/'})
	next, _ := model.Update(tea.PasteMsg{Content: "needle"})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if !strings.Contains(model.View().Content, "Match 1/2") {
		t.Fatalf("report search did not count both case-insensitive occurrences: %s", model.View().Content)
	}
	if !strings.Contains(model.View().Content, "Clear search") {
		t.Fatalf("report search has no visible clear action: %s", model.View().Content)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'n'})
	if !strings.Contains(model.View().Content, "Match 2/2") {
		t.Fatalf("next did not select the second occurrence: %s", model.View().Content)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'p'})
	if !strings.Contains(model.View().Content, "Match 1/2") {
		t.Fatalf("previous did not select the first occurrence: %s", model.View().Content)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'c'})
	if model.reportQuery != "" || !strings.Contains(model.View().Content, "Search reports") {
		t.Fatalf("clear did not restore an empty visible search action: %s", model.View().Content)
	}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeySpace})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '/'})
	next, _ = model.Update(tea.PasteMsg{Content: "needle."})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	if !strings.Contains(model.View().Content, `No match for "needle."`) {
		t.Fatalf("search interpreted literal punctuation as a pattern: %s", model.View().Content)
	}
	after, err := model.canonicalReportMarkdown()
	if err != nil || after != canonical {
		t.Fatalf("search/collapse changed canonical report content: err=%v", err)
	}
}

func TestReportSearchInputUsesNativeTerminalCursor(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.result = &httpscheck.Result{Warnings: []string{"cursor fixture"}}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '/'})
	view := model.View()
	cursor := view.Cursor
	if cursor == nil {
		t.Fatal("focused report search does not expose a native terminal cursor")
	}
	if cursor.Position.Y != strings.Count(view.Content, "\n") || cursor.Position.X != len("Search: ") {
		t.Fatalf("native report search cursor is misplaced: position=%+v", cursor.Position)
	}
}

func TestReportViewStylesCanonicalMarkdownWithoutSettingBackground(t *testing.T) {
	const marker = "highlighted canonical failure"
	model := NewControlPaneModel(&controlPaneTestService{})
	model.reportURL = "https://failure.example/"
	model.requestedConfig = httpscheck.Config{Backend: httpscheck.BackendGo}
	model.reportConfig = model.requestedConfig
	model.result = &httpscheck.Result{Failure: &httpscheck.Failure{
		Stage: httpscheck.StageConnection, Message: marker,
	}}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '/'})
	next, _ := model.Update(tea.PasteMsg{Content: marker})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'n'})

	view := model.View().Content
	plain := ansi.Strip(view)
	if !strings.Contains(plain, "highlighted canonical") || !strings.Contains(plain, "failure") {
		t.Fatalf("canonical report match is not rendered: %s", view)
	}
	markerPosition := strings.Index(view, "highlighted")
	if !strings.Contains(view[max(0, markerPosition-24):markerPosition], "\x1b[") {
		t.Fatalf("canonical Markdown was not styled by Glamour: %s", view)
	}
	if strings.Contains(view, "\x1b[48;") {
		t.Fatalf("report renderer overrides the inherited terminal background: %q", view)
	}
}

func TestReportSearchRevealsCanonicalSummaryOccurrence(t *testing.T) {
	const marker = "canonical failure summary marker"
	model := NewControlPaneModel(&controlPaneTestService{})
	model.reportURL = "https://failure.example/"
	model.requestedConfig = httpscheck.Config{Backend: httpscheck.BackendGo}
	model.reportConfig = model.requestedConfig
	model.result = &httpscheck.Result{Failure: &httpscheck.Failure{
		Stage: httpscheck.StageConnection, Message: marker,
	}}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '/'})
	next, _ := model.Update(tea.PasteMsg{Content: marker})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	view := strings.Join(strings.Fields(ansi.Strip(model.View().Content)), " ")
	if !strings.Contains(view, "Outcome: HTTPS test failed") || !strings.Contains(view, marker) {
		t.Fatalf("first canonical summary match did not reveal the report summary: %s", view)
	}
}

func TestReportSearchNextRevealsTheNextMatchingDiscoveryAttempt(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.discovery = &httpscheck.DiscoveryResult{
		Observations: []httpscheck.DiscoveryObservation{
			{Outcome: httpscheck.DiscoveryAccepted, Detail: "shared report marker"},
			{Outcome: httpscheck.DiscoveryRejected, Detail: "shared report marker"},
		},
	}
	model.discoveryConfig.Config.Backend = httpscheck.BackendGo
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '/'})
	next, _ := model.Update(tea.PasteMsg{Content: "shared report marker"})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'n'})
	if !strings.Contains(ansi.Strip(model.View().Content), "Match 2/2: Attempt 2") {
		t.Fatalf("next occurrence did not reveal the second attempt: %s", ansi.Strip(model.View().Content))
	}
}

func TestReportSearchAndClearActionsAreMouseAccessible(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.result = &httpscheck.Result{Warnings: []string{"mouse search fixture"}}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	sectionLine := -1
	sectionContent := ""
	for index, line := range model.reportLines() {
		if strings.Contains(line, "[+] TLS") {
			sectionLine, sectionContent = index, line
			break
		}
	}
	for sectionLine >= model.reportScroll+max(4, model.height-9) {
		model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: 'd', Mod: tea.ModCtrl})
	}
	if sectionLine >= 0 {
		x := 2 + ansi.StringWidth(sectionContent[:strings.Index(sectionContent, "TLS")])
		next, _ := model.Update(tea.MouseClickMsg{X: x, Y: 6 + sectionLine - model.reportScroll, Button: tea.MouseLeft})
		model = next.(ControlPaneModel)
	}
	if model.isReportCollapsed("TLS") {
		t.Fatal("mouse click did not expand the selected report section")
	}
	click := func(label string) {
		t.Helper()
		for y, line := range strings.Split(ansi.Strip(model.View().Content), "\n") {
			if x := strings.Index(line, label); x >= 0 {
				next, _ := model.Update(tea.MouseClickMsg{X: x, Y: y, Button: tea.MouseLeft})
				model = next.(ControlPaneModel)
				return
			}
		}
		t.Fatalf("mouse action %q is not visible: %s", label, ansi.Strip(model.View().Content))
	}

	click("Search reports")
	if !model.reportSearching {
		t.Fatal("clicking Search reports did not focus the report search input")
	}
	next, _ := model.Update(tea.PasteMsg{Content: "mouse"})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	click("Clear search")
	if model.reportSearching || model.reportQuery != "" {
		t.Fatal("clicking Clear search did not clear the query and leave input mode")
	}
}

func TestEscapeLeavesReportSearchWithoutDiscardingTheReport(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.result = &httpscheck.Result{Warnings: []string{"escape report fixture"}}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '/'})
	next, _ := model.Update(tea.PasteMsg{Content: "escape"})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyEscape})
	if model.reportSearching || model.reportQuery != "escape" || model.result == nil {
		t.Fatalf("Esc discarded report search state or report: searching=%t query=%q result=%v",
			model.reportSearching, model.reportQuery, model.result)
	}
}

func TestReportViewFallsBackToPlainTextWhenNoColorIsSet(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	model := NewControlPaneModel(&controlPaneTestService{})
	model.result = &httpscheck.Result{Warnings: []string{"plain report fixture"}}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: '/'})
	next, _ := model.Update(tea.PasteMsg{Content: `"Warnings"`})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyEnter)
	view := model.View().Content
	for _, line := range strings.Split(view, "\n") {
		if strings.Contains(ansi.Strip(line), "Warnings") && strings.Contains(line, "\x1b[") {
			t.Fatalf("NO_COLOR report body contains ANSI styles: %q", line)
		}
	}
	if !strings.Contains(view, "Warnings") {
		t.Fatalf("plain fallback lost canonical report data: %s", view)
	}
}

func TestReportSummaryIncludesOtherObservedParameters(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{result: httpscheck.Result{
		TLS: httpscheck.TLSResult{
			Status: httpscheck.StatusSucceeded, Version: "TLS 1.3", CipherSuite: "suite",
			NegotiatedGroup:    httpscheck.ObservedValue{Available: true, Value: "X25519"},
			HandshakeSignature: httpscheck.ObservedValue{Available: true, Value: "sig"},
			ALPN:               "h2",
		},
		Verification: httpscheck.VerificationResult{Status: httpscheck.StatusSucceeded},
	}})
	model.input.SetValue("https://example.test/")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model = expandReportSection(t, model, "Outcome")
	view := model.View().Content
	for _, want := range []string{"X25519", "sig", "h2"} {
		if !strings.Contains(view, want) {
			t.Errorf("summary missing observed %q: %s", want, view)
		}
	}
}

func TestReportTabExplainsPendingHTTPSReportTruthfully(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.running = true
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	view := ansi.Strip(model.View().Content)
	if !strings.Contains(view, "report pending") || strings.Contains(view, "activate Start") {
		t.Fatalf("active run is described as an unavailable/old report: %s", view)
	}
}

func TestReportTabExplainsPendingDiscoveryWithoutInventingObservations(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.configOperation = testconfig.DiscoveryOperation
	model.running = true
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	view := ansi.Strip(model.View().Content)
	if !strings.Contains(view, "report pending") || !strings.Contains(view, "No observations are streamed") ||
		strings.Contains(view, "Completed observations:") {
		t.Fatalf("pending discovery invented observations or lacked availability guidance: %s", view)
	}
}

func TestReportCollapseStateSurvivesTabsAndResize(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.result = &httpscheck.Result{TLS: httpscheck.TLSResult{
		PeerCertificates: []httpscheck.CertificateInfo{{Subject: "CN=persistent.example"}},
	}}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model, _ = pressControlPaneKey(t, model, tea.KeyRight)
	model, _ = pressControlPaneKey(t, model, tea.KeyRight)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeySpace})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF2})
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	next, _ := model.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	model = next.(ControlPaneModel)
	model, _ = pressControlPaneKey(t, model, tea.KeyLeft)
	model, _ = pressControlPaneKey(t, model, tea.KeyRight)
	if !strings.Contains(ansi.Strip(model.View().Content), "› [-] Certificate / verification") {
		t.Fatalf("report collapse state was lost across tab navigation or resize: %s", ansi.Strip(model.View().Content))
	}
}

func TestLongReportStaysWithinMinimumTerminalHeight(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{})
	model.result = &httpscheck.Result{Warnings: []string{strings.Repeat("long report content ", 80)}}
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	lines := strings.Split(ansi.Strip(model.View().Content), "\n")
	if len(lines) > 25 {
		t.Fatalf("report view exceeds 80x25 terminal height: %d lines", len(lines))
	}
}

func TestReportExportFocusIsVisibleAfterScrolling(t *testing.T) {
	model := NewControlPaneModel(&controlPaneTestService{result: httpscheck.Result{
		TLS: httpscheck.TLSResult{PeerCertificates: []httpscheck.CertificateInfo{{Subject: strings.Repeat("long ", 40)}}},
	}})
	model.input.SetValue("https://example.test/")
	model = focusControlPaneStart(t, model)
	model, command := pressControlPaneKey(t, model, tea.KeyEnter)
	model, _ = applyControlPaneCommand(t, model, command)
	model, _ = pressControlPaneKey(t, model, tea.KeyPressMsg{Code: tea.KeyF4})
	model, _ = pressControlPaneKey(t, model, tea.KeyRight)
	model = focusReportExport(t, model)
	if !strings.Contains(model.View().Content, "› Export Markdown") {
		t.Fatalf("focused export action is not visible: %s", model.View().Content)
	}
}
