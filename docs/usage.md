# Usage and reference

The current Linux TUI is a backend-free baseline for configuring an HTTPS test
or server capability discovery. **Neither operation is available.** Activating
Start explains that no backend is available; it makes no network request,
creates no execution event or report, and preserves any existing genuine
report. No replacement backend has been selected.

## Build and test

The standard scripts require Docker and use a digest-pinned Go 1.27.5 image:

```sh
./scripts/test.sh
./scripts/build.sh
./bin/tls-test-linux-amd64
```

The build produces `bin/tls-test-linux-amd64` and
`bin/tls-test-linux-arm64`. Run the matching executable on Linux; Docker is
not required to run it. Cross-building does not validate native execution.
The scripts enforce `GOTOOLCHAIN=local` and use `-mod=readonly`. Docker may
download the image and dependencies on a cold run; pinning does not promise
byte-identical builds. To use an installed Go 1.27.5 toolchain directly:

```sh
go test -mod=readonly ./...
mkdir -p bin
go build -mod=readonly -o bin/tls-test ./cmd/tls-test
```

The `release/**` pull-request workflow runs source tests only. Green source
checks do not approve a release or satisfy or waive the existing
target-specific gates; those gates remain blocked pending explicit
reassessment. See the [release matrix](evidence/issue-67-release-matrix.md)
and [historical release context](history.md#release-gates).

## Terminal controls

Use a terminal at least 80 columns by 25 rows. Below that size the application
shows resize guidance and retains state. Configuration, Execution, and Report
are accessible with F2, F3, and F4, or by focusing the tab strip and using
Left/Right and Enter or Space. Tab and Shift+Tab traverse controls; F1 opens
contextual help, Esc closes help or cancels an editor, and Ctrl+C quits.
Text editing retains its usual arrow keys. PageUp/PageDown scroll where
appropriate. The interface also supplies text and focus cues without relying
on color.

Both operations retain a reachable Start control. The empty Execution and
Report views explain the backend limitation, and export is disabled without a
genuine report. Startup, editing, navigation, configuration loading, and
Start do not send requests in this baseline.

## Configurations

The Configuration area supports editing generic settings and draft TLS
offers. Drafts are not executable, and backend compatibility cannot currently
be assessed. Enter a path in **Configuration file**, then activate **Save
configuration** or **Load configuration**. Saving validates inputs and warns
that URLs and queries may contain secrets; overwriting and discarding unsaved
changes require confirmation. Configuration files can contain URLs, queries,
and CA certificates: protect them accordingly. Private keys are rejected.
Old backend-specific configuration files are not guaranteed compatible.

For detailed interaction and baseline requirements, see the
[TUI workflow specification](tui-workflow.md).

## Historical packaging and checks

The old Ubuntu private-OpenSSL archive, Ubuntu smoke image, ARM64 image,
interop peers, real-network smoke fixture, and `cmd/rc-evidence` checker were
removed from the pivot. No replacement image or release checker is supplied.
Their instructions and source are preserved at the immutable pre-pivot
revision: [usage and Ubuntu packaging](https://github.com/reinaldoborges/tls-test/blob/116c63fe6ed13c8df6d67e0524c9beca5992cb95/docs/usage.md),
[ARM64 image instructions](https://github.com/reinaldoborges/tls-test/blob/116c63fe6ed13c8df6d67e0524c9beca5992cb95/docs/arm64-image.md),
and [evidence checker](https://github.com/reinaldoborges/tls-test/tree/116c63fe6ed13c8df6d67e0524c9beca5992cb95/cmd/rc-evidence).
These instructions and their results are historical, not current commands or
evidence of pivot readiness. Removing the checker does not waive or replace
the release gates.
