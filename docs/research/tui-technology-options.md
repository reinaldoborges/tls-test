# Go TUI technology options

Research date: 2026-12-16. No library or design is selected. This is source
research, not a prototype, benchmark, build or cross-terminal test.

## Context

TLS Test uses Go 1.27.0, toolchain 1.27.5, Bubble Tea v2.3.0, Bubbles v2.2.2
and indirect Lip Gloss v2.0.6. Its model handles keyboard focus, resize, run
state, results and export. Configuration, status and reports currently share
a scrolling content stream. Discovery returns its result after the service
finishes; per-attempt live progress is not demonstrated.

Sources: [go.mod](https://github.com/reinaldoborges/tls-test/blob/4f691af/go.mod),
[TUI model](https://github.com/reinaldoborges/tls-test/blob/4f691af/internal/tui/model.go),
[viewport](https://github.com/reinaldoborges/tls-test/blob/4f691af/internal/tui/viewport.go),
[discovery command](https://github.com/reinaldoborges/tls-test/blob/4f691af/internal/tui/discovery.go).

## Options

| Concern | Existing Bubble Tea and Bubbles | tview | termui |
| --- | --- | --- | --- |
| Keyboard | Bubble Tea dispatches messages to the model; Bubbles supplies configurable bindings. The application owns focus and routing. | Forms support Enter, Escape, Tab and Backtab; primitives dispatch to the focused item and global input capture is available. | Advertises keyboard events; workflow and event handling remain application work. |
| Layout | Respond to window-size messages, resize viewports and compose rendered blocks. Breakpoints and small-screen behavior are application work. | Flex and Grid provide layout primitives; Pages switches named views. These do not automatically guarantee a usable small-screen workflow. | Offers relative grids, absolute positioning and resize events; adaptation remains application work. |
| Status and reports | Spinner, progress, table, list and viewport components are available. Progress needs real progress data. | TextView supports wrapping and pager keys; tables and forms are available. Background updates need proper event-loop synchronization. | Dashboard widgets include gauges, lists, trees, tables and tabs; form and report interactions need validation. |
| Switching cost | No library migration; the existing interface and tests already use v2. Redesign still needs implementation and tests. | Likely requires adapting model, focus, async commands, views and UI tests to another event loop. UI-independent packages may be reusable, subject to verification. | Similarly implies a UI/event-loop rewrite, with additional validation for forms, focus and reports. No migration estimate was measured. |

Primary sources: [Bubble Tea model](https://github.com/charmbracelet/bubbletea/blob/v2.3.0/tea.go),
[Bubbles viewport keymap](https://github.com/charmbracelet/bubbles/blob/v2.2.2/viewport/keymap.go),
[Bubbles components](https://github.com/charmbracelet/bubbles/blob/v2.2.2/README.md),
[Lip Gloss layout](https://github.com/charmbracelet/lipgloss/blob/v2.0.6/join.go),
[tview forms](https://github.com/rivo/tview/blob/v0.42.0/form.go),
[tview application](https://github.com/rivo/tview/blob/v0.42.0/application.go),
[tview Flex](https://github.com/rivo/tview/blob/v0.42.0/flex.go),
[tview Grid](https://github.com/rivo/tview/blob/v0.42.0/grid.go),
[tview Pages](https://github.com/rivo/tview/blob/v0.42.0/pages.go),
[tview TextView](https://github.com/rivo/tview/blob/v0.42.0/textview.go),
[termui README](https://github.com/gizak/termui/blob/master/README.md).

## Maintenance and compatibility

- Bubble Tea v2.3.0 and Bubbles v2.2.2 declare Go 1.26.0; tview v0.42.0
  declares Go 1.18. These declared minimum versions are below the project's
  Go version, but are not a build or runtime compatibility test.
  Sources: [Bubble Tea go.mod](https://github.com/charmbracelet/bubbletea/blob/v2.3.0/go.mod),
  [Bubbles go.mod](https://github.com/charmbracelet/bubbles/blob/v2.2.2/go.mod),
  [tview go.mod](https://github.com/rivo/tview/blob/v0.42.0/go.mod).
- On the research date, GitHub's latest-release metadata reported Bubble Tea
  v2.4.1 and Bubbles v2.2.2. This observation is not an upgrade recommendation.
  Sources: [Bubble Tea releases](https://api.github.com/repos/charmbracelet/bubbletea/releases/latest),
  [Bubbles releases](https://api.github.com/repos/charmbracelet/bubbles/releases/latest).
- tview's latest-release metadata reported v0.42.0, published 2025-08-27;
  its latest default-branch commit was dated 2026-08-11. The maintainer
  describes a backward-compatibility goal with exceptions.
  Sources: [release metadata](https://api.github.com/repos/rivo/tview/releases/latest),
  [commit metadata](https://api.github.com/repos/rivo/tview/commits?per_page=1),
  [compatibility statement](https://github.com/rivo/tview/blob/master/README.md#backwards-compatibility).
- termui's latest default-branch commit was dated 2025-07-10, and its
  maintainer warns that updates may be inconsistent. Dates are activity
  signals, not guarantees of support or quality.
  Sources: [commit metadata](https://api.github.com/repos/gizak/termui/commits?per_page=1),
  [maintainer note](https://github.com/gizak/termui/blob/master/README.md).
- tview v0.42.0 uses tcell v2, not v3. Keyboard distinctions such as Ctrl+I
  versus Tab can depend on terminal protocol support, so test actual terminals
  rather than assuming modifiers are distinguishable.
  Sources: [tview go.mod](https://github.com/rivo/tview/blob/v0.42.0/go.mod),
  [tcell keyboard documentation](https://github.com/gdamore/tcell/blob/main/README.md).

## Evaluation implications

No evidence establishes that switching libraries alone solves workflow
clarity. Compare focus restoration, shortcut discoverability, input editing
versus navigation, long report values and resizing in narrow and short
terminals. Preserve explicit starts, cancellation, warnings, partial results
and report privacy. The existing project's
[tests](https://github.com/reinaldoborges/tls-test/blob/4f691af/internal/tui/model_test.go)
include explicit-start and duplicate-run checks; the
[scroll test](https://github.com/reinaldoborges/tls-test/blob/4f691af/internal/tui/scroll_test.go)
exercises certificate details at 80 by 10, not every terminal size.
