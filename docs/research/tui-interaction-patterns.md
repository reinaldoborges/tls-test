# Terminal control-pane interaction patterns

Research for the TLS Test control-pane wayfinding effort. These are options and
tradeoffs, not a selected design or validated usability results.

## Context

An HTTPS test performs one GET; server capability discovery performs bounded
TLS handshakes. The application starts neither automatically. Discovery
cancellation retains completed observations, and reports can be incomplete.
The current interface blocks most navigation while running and receives
discovery results after completion, rather than streaming observations.
Navigating while a run is active or showing incremental observations would
therefore require more than rearranging the display.

Sources: [glossary](https://github.com/reinaldoborges/tls-test/blob/4f691af/GLOSSARY.md),
[usage guide](https://github.com/reinaldoborges/tls-test/blob/4f691af/docs/usage.md),
[model](https://github.com/reinaldoborges/tls-test/blob/4f691af/internal/tui/model.go),
[discovery command](https://github.com/reinaldoborges/tls-test/blob/4f691af/internal/tui/discovery.go).

## Navigation and layout

| Pattern | Potential advantage | Tradeoff |
| --- | --- | --- |
| One scrolling page | Preserves surrounding context and allows direct comparison. | Long forms and reports can move active controls or errors off-screen. |
| Separate selectable areas, such as tabs | Provides more space per area and makes workflow areas explicit. | Hidden areas need a visible run/completion indication; navigation must not accidentally start a run. |
| Split panes | Shows configuration, status and reports together on wide terminals. | Competes for width and height; small terminals need another presentation. |
| Sequential steps | Guides users through the workflow. | A strict wizard can make revisiting configuration or an in-progress report cumbersome. |

The [W3C tabs pattern](https://www.w3.org/WAI/ARIA/apg/patterns/tabs/)
describes manual and automatic activation, recommending automatic activation
on focus only when panels appear without noticeable latency. The
[Bubble Tea tabs example](https://github.com/charmbracelet/bubbletea/blob/v2.3.0/examples/tabs/main.go)
shows one implementation, not a complete form-navigation design.

W3C guidance describes web widgets; it is interaction evidence, not proof of
terminal screen-reader behavior or a terminal-specific accessibility standard.

## Focus and keyboard controls

- The [W3C keyboard interface guidance](https://www.w3.org/WAI/ARIA/apg/practices/keyboard-interface/)
  distinguishes focus from selection and discusses predictable focus order.
  Active area, focused field and running operation should be distinguishable.
- Bubble Tea's [multiple-input example](https://github.com/charmbracelet/bubbletea/blob/v2.3.0/examples/textinputs/main.go)
  explicitly focuses and blurs inputs and supports Tab and Shift+Tab.
- The [Bubbles viewport keymap](https://github.com/charmbracelet/bubbles/blob/v2.2.2/viewport/keymap.go)
  includes ordinary letters as well as arrow and page keys. Globally routing
  such letters conflicts with editing; compare focus-scoped shortcuts with
  modified global shortcuts.
- [Bubbles key bindings](https://github.com/charmbracelet/bubbles/blob/v2.2.2/key/key.go)
  associate keys with help text and can be disabled. Contextual help saves
  space, but consider how users learn why an action is unavailable.

Navigation, resizing, loading a configuration and visiting a report must remain
separate from an explicit action to start a test or discovery.

## Status, errors and partial results

Compare a persistent compact status indicator with a dedicated execution area.
The former uses scarce space but makes hidden activity visible; the latter
allows detail but needs an indication when a hidden run finishes or fails.
A spinner signals activity, not measurable completion. The discovery limit of
32 combinations is a ceiling, not necessarily a meaningful percentage
denominator; runs can stop early or encounter locally limited combinations.
See [discovery implementation](https://github.com/reinaldoborges/tls-test/blob/4f691af/internal/httpscheck/discovery.go).

If edits are allowed while running, identify the report with the configuration
snapshot used for that run. Existing code captures configuration before
scheduling the HTTPS or discovery command.

The [W3C alert pattern](https://www.w3.org/WAI/ARIA/apg/patterns/alert/)
describes important messages that do not steal focus or disappear too quickly.
As an analogy for a TUI, compare persistent inline messages with interrupting
confirmations; this does not establish terminal accessibility behavior.

Distinguish invalid configuration, local policy or trust limitations, TLS or
connection failures, and HTTP responses. Go notes that a non-2xx HTTP status
is not itself a [`Client.Do` error](https://pkg.go.dev/net/http#Client.Do).
Discovery reports accepted, rejected, inconclusive and local-limitation
outcomes and a separate stop reason. Present observations with their scope,
requested versus actual parameters and verification warnings; do not imply
an untested or rejected combination proves server-wide non-support.
See [discovery types](https://github.com/reinaldoborges/tls-test/blob/4f691af/internal/httpscheck/discovery.go)
and the [usage caveats](https://github.com/reinaldoborges/tls-test/blob/4f691af/docs/usage.md).
Compare a partial-results summary with expandable details against a full
chronological list; cancellation can retain observations.

## Small terminals and evaluation

Bubble Tea sends a window-size message initially and on resize. Its
[viewport](https://github.com/charmbracelet/bubbles/blob/v2.2.2/viewport/viewport.go)
supports resizing, scrolling and wrapping. Wrapping makes long content
reachable but disrupts alignment; horizontal scrolling preserves columns but
can hide details. The project's existing
[viewport](https://github.com/reinaldoborges/tls-test/blob/4f691af/internal/tui/viewport.go)
wraps content and its [scroll test](https://github.com/reinaldoborges/tls-test/blob/4f691af/internal/tui/scroll_test.go)
checks reaching certificate details at 80 by 10, not every size or resize.

Candidate prototype scenarios include narrow and short windows, resizing
during a simulated run, long cipher and certificate fields, revisiting a
scrolled report, visible focus and cancellation, and reachable errors and
partial-result warnings. No user study or prototype was performed. Actual
terminal, multiplexer and assistive-technology behavior needs direct testing.
