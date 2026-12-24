# TUI workflow specification

**Status:** durable specification for the backend-free pivot. The
[pivot verification record](evidence/issue-114-pivot-verification.md)
documents checks of the implemented baseline at its recorded revision. The
[historical TUI acceptance record](history.md#historical-tui-acceptance)
describes the pre-pivot product and must not be read as pivot acceptance.

## Authority and precedence

The accepted design sources are:

- [Navigation and responsive layout, issue #74](https://github.com/reinaldoborges/tls-test/issues/74#issuecomment-7997684057)
- [Configuration and explicit offers, issue #75](https://github.com/reinaldoborges/tls-test/issues/75#issuecomment-7998016850)
- [Execution, logs, and reports, issue #78](https://github.com/reinaldoborges/tls-test/issues/78#issuecomment-7998226135)
- [Accepted prototype refinements, issue #76](https://github.com/reinaldoborges/tls-test/issues/76#issuecomment-8002938737)
- [Implementation handoff, issue #79](https://github.com/reinaldoborges/tls-test/issues/79#issuecomment-8003224799)
- [Backend-free baseline, issue #104](https://github.com/reinaldoborges/tls-test/issues/104#issuecomment-8041118990)
- [Pivot execution plan, issue #109](https://github.com/reinaldoborges/tls-test/issues/109#issuecomment-8042158897)

The earlier TUI contracts describe design intent. Issue #104 takes precedence
for what the backend-free baseline can do; old execution behavior is not
silently treated as implemented or required. This page keeps three categories
separate: pivot-baseline behavior, deferred behavior for any future execution
backend, and superseded pre-pivot details.

## Pivot-baseline behavior

### Navigation, layout, and accessible interaction

- Keep persistent **Config / Execution / Report** tabs and the status/help
  footer. Keep logs inside Execution, not in a fourth tab or permanent sidebar.
- Keep the same navigation model at 80x25 and larger sizes. Use a single
  vertically scrollable, sectioned Config form; below minimum size, show
  compact resize guidance and preserve state.
- Support F2/F3/F4 for Config/Execution/Report and ordinary-key tab-strip
  navigation (focus strip, Left/Right, Enter/Space). Ctrl+Tab aliases are
  optional only where distinct key events are forwarded. Plain Tab keeps its
  ordinary focus-traversal meaning.
- Tab/Shift+Tab traverse enabled controls in visual order. Show focus
  distinctly; bring the focused control into view. Preserve per-tab focus,
  draft text, selection, and scroll when switching tabs.
- Do not globally steal arrows, Home, or End from text editing. Focused
  selectors/reports own local navigation first; PageUp/PageDown scroll the
  active pane when appropriate. Show overflow without relying on color.
- F1 opens contextual help; Esc closes help or cancels an open editor and
  restores its launcher focus. Modals capture navigation and mouse input.
- Mouse tab/field/action targets work; wheel scrolling acts on the pane under
  the pointer without changing keyboard focus.
- Use restrained terminal-aware color plus text labels/markers for tab,
  focus, status, and overflow. Retain the native cursor and inherited terminal
  background. Keep visual hierarchy and Filter → list → Apply → Cancel focus
  traversal from accepted prototype refinement; pixel-identical rendering is
  not required.

### Configuration and persistence

- Keep generic configuration editing and configuration save/load, but remove
  the Go/OpenSSL backend selector and backend-specific availability claims.
- TLS offer fields may be edited and retained as **draft inputs**. Do not
  imply that any available backend can execute them or assess backend
  compatibility.
- Save/load checks are limited to backend-independent input and file-format
  errors. Explain that backend compatibility cannot currently be assessed.
- Current saved-configuration compatibility is not required by the pivot
  baseline. Do not promise preservation of old backend-specific files or
  claim that a loaded offer is executable.
- The accepted pre-pivot configuration contract's backend choice, execution
  availability, legacy normalization behavior, and preservation of old schema
  compatibility are not carried forward as pivot requirements.

### Start and empty views

- Keep Start reachable for HTTPS test and server capability discovery.
- On activation, explain immediately that no backend is available. Stay on
  the current screen; make no network request; create no execution event,
  fabricated result, or report; preserve any genuine existing report.
- Execution and Report empty states explain that limitation. Export is
  disabled when no genuine report exists.
- Do not generate, import, or display sample outcomes as if observed.

## Deferred design intent (not current functionality)

If execution is introduced by a later decision, the accepted issue #78/#79
design remains a reference, subject to an explicit future specification:

- immutable input snapshots, one run at a time, visible lock and honest
  lifecycle states;
- cancellation and run identity for both operations, with a Cancelling state
  retained until the matching result, stale-message rejection, and real
  partial results only;
- truthful event logs based on actual controller/service events, bounded to
  1,000 entries, with follow/unread state and no sensitive payload dumps;
- real report navigation, sections, full logical-content search, and complete
  canonical Markdown export with privacy options and overwrite/error feedback.

Spinner activity is not a log event; HTTPS stages, percentages, discovery
observations, partial outcomes, or successful reports must never be invented.
Do not treat these deferred behaviors as currently running or passing tests.
There is no run-history feature or separate log export in the accepted design.

## Historical design evidence and refinements

The earlier accepted interaction design included all three tabs, persistent
editing/navigation, focus and mouse behavior, responsive resize, explicit
offer editors, and a real execution/report workflow. The accepted prototype
is visual/design evidence only, not production execution evidence. Its source
is pinned to
[commit `1e11bb34373aac5f04084c84370c6f50d1a16834`](https://github.com/reinaldoborges/tls-test/blob/1e11bb34373aac5f04084c84370c6f50d1a16834/cmd/tui-prototype/main.go)
on the historical `prototype/tui-interaction` branch.

Issue #76 refinements preserve cyan/border visual hierarchy, inherited
background, native cursor, unmistakable tab-strip focus, and modal
Filter → list → Apply → Cancel traversal. They do not require copying the
prototype wholesale, its simulated persistence/results, or pixel-identical
rendering.

The original production acceptance report remains at
[docs/evidence/issue-88-tui-acceptance.md](evidence/issue-88-tui-acceptance.md).
Its tests and walkthrough apply to the historical backend-enabled code and
listed environment only. Pivot verification must freshly cover keyboard
navigation, accessibility, editing, persistence, no-color cues, and the
backend-free empty states. Mouse tab/field/action targets and wheel scrolling
remain intended functionality, but a fresh human mouse review and
direct-terminal review are optional under issue #109. Do not claim either
review was performed unless it was. Execution-dependent scenarios are
deferred, not passed for the pivot. Detailed dates, environments, source pins,
and release gate scope are in the [history](history.md).

## Fresh pivot verification checklist

This carry-forward list records the status at the time of the documentation
task. See the [pivot verification record](evidence/issue-114-pivot-verification.md)
for the later checks and their scope.

| Area | Pivot check | Status in this documentation task |
|---|---|---|
| Navigation/accessibility | Fresh checks: keyboard focus and tab fallback, help, editing keys, modal capture, no-color distinctions, 80x25 and resize recovery. Mouse targets/scroll remain intended behavior; a fresh human mouse or direct-terminal review is optional under issue #109. | Not run; production verification belongs to implementation. |
| Configuration | Generic editing and save/load, file/input errors, draft offers, and explicit absence of backend-compatibility guarantees. | Not run. |
| Start/empty views | Both operations explain backend absence without navigation, network request, event, new report, or loss of a genuine report. | Not run. |
| Execution/report empty state | Clear limitation; no fabricated data; export disabled without a genuine report. | Not run. |
| Deferred workflows | Cancellation, live logs, actual results, partial reports, search/export behavior. | Deferred; not a pivot-baseline pass criterion. |
| Release | Existing target-specific release gates remain unchanged and blocked pending explicit reassessment. | See [issue #67 evidence](evidence/issue-67-release-matrix.md). |
