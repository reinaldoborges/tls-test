# Issue #114 pivot verification

**Date:** 2026-12-24

**Revision:** `pivot-1` at `f9b9e3d9629df21d68fb00edc2ed8192be0d7474`

**Scope:** [Issue #114](https://github.com/reinaldoborges/tls-test/issues/114),
following [issue #109's resolution](https://github.com/reinaldoborges/tls-test/issues/109#issuecomment-8042158897).

This records verification of the backend-free local pivot. It is not a release
approval or evidence for a replacement backend. The checks were performed
before this evidence record was committed; nothing was pushed or released.

## Environment and build

- Linux amd64; kernel `7.0.14-sailor.9-x86_64-4k`.
- Go `go1.27.5 linux/amd64`; `GOOS=linux`, `GOARCH=amd64`.
- tmux `3.5a`; `TERM=xterm-256color`; application launched with `NO_COLOR=1`.
- Go temporary files were directed to `.tmp/issue-114-final-f9b9e3d`.
- Built with `go build -mod=readonly -o .tmp/issue-114-final-f9b9e3d/tls-test ./cmd/tls-test`.
  The resulting executable SHA-256 was
  `0d2412e3d94d05f7c6ea6c7732c9d8bf268f0a4952b378114d73705a253b4115`.
  This same built binary was launched in the walkthrough below.

## Test and source checks

| Check | Result |
|---|---|
| Focused validator/config tests: `TMPDIR="$PWD/.tmp/issue-114-final-f9b9e3d" go test -mod=readonly ./internal/operation ./internal/testconfig` | **PASS**; this includes the shared CA validator path. |
| Focused TUI navigation, editing, persistence, report, and unavailable behavior: `TMPDIR="$PWD/.tmp/issue-114-final-f9b9e3d" go test -mod=readonly ./internal/tui -run 'Navigation|Edit|Persist|Report|Unavailable|NoRequest' -count=1` | **PASS** |
| Controlled no-request check: `TMPDIR="$PWD/.tmp/issue-114-final-f9b9e3d" go test -mod=readonly ./internal/tui -run '^TestUnavailableStartDoesNotInvokeExecutorsOrReplaceReports$' -count=1 -v` | **PASS** for HTTPS and Discovery subtests. Executor spies were not called, and counters on a local TLS/HTTP test fixture stayed at zero handshakes and requests. Existing results were preserved. |
| Full retained suite: `TMPDIR="$PWD/.tmp/issue-114-final-f9b9e3d" go test -mod=readonly ./...` | **PASS**: `cmd/tls-test`, `internal/operation`, `internal/report`, `internal/testconfig`, `internal/tui`, and `internal/urlpolicy`. |
| `TMPDIR="$PWD/.tmp/issue-114-final-f9b9e3d" go vet -mod=readonly ./...` | **PASS** |
| `gofmt` check over `git ls-files '*.go'` | **PASS**; no files reported. |
| `git diff --check` | **PASS**; no whitespace errors. |
| Actual TUI build and interactive launch | **PASS**; built binary ran in tmux, not merely compiled as a test. |

Removed backend-specific tests are **inapplicable, not passed**. This includes
the removed `internal/httpscheck` tests, native OpenSSL TUI tests and image
checks, backend selector tests, and `cmd/rc-evidence` tests. The retained suite
above is the complete current Go suite; it does not stand in for those deleted
checks.

## Real tmux walkthrough

Used a dedicated server socket and session, without attaching to or altering
any other tmux server/session:

- Socket: `.tmp/issue-114-final-f9b9e3d/issue114-f9b9e3d-1798140701-1142875/tmux.sock`
- Session: `issue114-f9b9e3d-1798140701-1142875`
- Initial size: **80x25**.

Observed the following on the built executable:

1. Initial Configuration view rendered at 80x25. Resizing to **50x14**
   displayed the minimum-size guidance; restoring **80x25** recovered the
   interactive form without restarting.
2. Used F2/F3/F4 to navigate Configuration, Execution, and Report, plus
   Tab/Shift+Tab to move focus and reach controls.
3. Saved an HTTPS configuration to
   `.tmp/issue-114-final-f9b9e3d/issue114-f9b9e3d-1798140701-1142875/walk-config.json`,
   confirmed the sensitive-URL warning, and loaded that file back. The UI
   reported that the saved HTTPS configuration was loaded into editable inputs.
4. Activated **Start HTTPS test**. The UI reported “No backend is available;
   no network request was made.” Execution remained empty with zero events.
5. Changed the operation to server capability Discovery and activated its
   Start control. The same unavailable/no-request status appeared. Execution
   remained empty; Report stated that no discovery report existed and no
   backend could produce a result.
6. With `NO_COLOR=1`, captured the live pane including escape sequences:
   no ANSI styling sequences were present. Text labels, `*` selected-tab
   marker, and `›` focus marker remained readable.

The actual walkthrough did not include mouse input or human direct-terminal
review. The controlled test above verifies the no-request behavior with local
fixture counters; no packet-level network capture was performed. The dedicated
tmux session and socket were removed after the walkthrough.

## Documentation and provenance

Reviewed `README.md`, `docs/index.md`, `docs/usage.md`, `docs/tui-workflow.md`,
`docs/history.md`, and the research index and summaries. They describe the
current backend-free behavior, unavailable Start paths, the historical
boundary, and unchanged blocked release gates; they do not choose a replacement
backend or present old results as current pivot evidence.

The relative-link scan on this revision covered **68 local links across 22
Markdown files; all 68 paths resolve**. The previously stale issue #65 link
now points to `scripts/interop-test.sh` at the immutable pre-pivot revision
`116c63fe6ed13c8df6d67e0524c9beca5992cb95`; the remote source path was
verified. The locally referenced `Release gates`, `Historical TUI acceptance`,
and `Source provenance` headings were present.

All **11 unique immutable GitHub source commit pins** and **14 referenced
source paths** checked were available remotely; all commit objects were also
present in the local object store. The pre-pivot `cmd/rc-evidence` directory
was verified through its pinned Git tree. Issue #109 is closed with the
resolution linked above; issue #114 remains open.

## Handoff

The local `pivot-1` checkout remains backend-free and unreleased. The existing
target-specific release gates remain blocked pending explicit reassessment.
Code, build, tests, vet, formatting, documentation link/provenance checks, and
the recorded TUI walkthrough passed on this revision. Do not treat this
verification as a release or as completion of removed backend-specific tests.
