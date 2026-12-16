# Usage and reference

A small Linux terminal application for running one explicitly requested HTTPS
GET. It connects directly, verifies certificates and hostnames, reports
available TLS and HTTP details, does not follow redirects, and reads at most
64 KiB of response content by default. It does not check certificate
revocation. Use only with endpoints you are authorized to test.
Discovery makes multiple connections; confirm the target, scope and rate are
authorized before starting it. Neither a rejected attempt nor a partial run
establishes that a server lacks a capability.

## Build and test

Docker is required for the pinned Go 1.27.5 toolchain:

```sh
./scripts/test.sh
./scripts/build.sh
```

The build produces Linux x86-64 and ARM64 executables under `bin/`. Docker
is not required to run them on the corresponding Linux host:

```sh
./bin/tls-test-linux-amd64
```

For ARM64, use `./bin/tls-test-linux-arm64`. Only Linux x86-64 and ARM64 are
targeted; macOS and Windows are not supported. Cross-building does not validate
execution on the target architecture. The current release-validation status
is in [the issue #18 evidence](evidence/issue-18-release-validation.md).

The scripts pin the Go image by digest, enforce Go 1.27.5 with
`GOTOOLCHAIN=local`, and use the versioned `go.mod` and `go.sum` with
`-mod=readonly`. Docker may download the pinned image and dependencies on a
cold run; deliberately review and update pins for security and stable releases.
These controls do not promise byte-identical builds.

Enter an HTTPS URL and press Enter to run a single GET. The initial screen makes
no network request. Redirects are displayed without following them; HTTP
headers and a bounded response body are shown. The negotiated group is read
from Go's TLS connection state; RSA key exchange has no group. Classification
and components are shown only for recognized groups. The TLS handshake
signature scheme is unavailable through Go's API.

The existing full TUI remains the default. To use the opt-in HTTPS control
pane, run `./bin/tls-test-linux-amd64 --control-pane` (or the ARM64 binary on
ARM64). It requires an 80-by-25 terminal, shows Configuration, Execution, and
Report areas, and starts a request only when the focused Start button is
activated. Use Tab/Shift+Tab or Up/Down to navigate controls, Alt+1/2/3 to
switch areas, Left/Right to edit text, and Ctrl+C to quit. Its TLS and trust
inputs use the same validation, compatibility, local-policy, and service
semantics as the full TUI. The group multi-select uses Space to toggle and
keeps Default exclusive of explicit selections; list order does not determine
Go's negotiation preference. Ctrl+T cycles trust modes. Verification-disabled
operations are warned about before start, marked throughout execution and
reporting, and reset the editable trust setting to system roots after start.

The control pane can save and load HTTPS or discovery configurations. Switching
operations retains shared TLS/trust settings and discovery-specific versions.
Saving warns about sensitive URLs and queries, uses owner-only file permissions,
and confirms overwrites; loading restores the saved operation and inputs but
never starts a connection. Embedded CA certificates remain reusable and
private keys are rejected. Discovery can be cancelled with Ctrl+X, including
below the minimum terminal size; HTTPS cancellation is not available in the
pane. The Report area begins with an outcome summary and provides scrollable
HTTPS details or discovery observations. Use Tab to focus Export report and
Enter to open the guarded export workflow. The existing default TUI remains
available.

Certificate and hostname verification use system roots by default. Press
Ctrl+T to cycle through system roots, system plus custom CAs, custom CAs only,
and verification disabled. For either custom mode, press Tab and enter a path
to a PEM file containing valid CA certificates, then press Enter. Custom roots
apply only to the test and never modify the system trust store. Missing,
invalid, expired, or non-CA material is reported as an error.

Disabling verification is dangerous: the endpoint's identity is not checked.
The screen warns before the test and marks its outcome unverified. The choice
resets to system trust after starting that test. Peer certificates and verified
chains are reported separately; verification does not check revocation, and
the TLS handshake signature scheme is unavailable through Go's TLS API.
Use Tab to access TLS controls. The default range is TLS 1.2–1.3. Enter
minimum and maximum versions (1.0, 1.1, 1.2 or 1.3); the range includes every
intermediate version. SSL is unsupported. TLS 1.0 and 1.1 are obsolete and
require an explicit `yes` opt-in.

Use Ctrl+L to show the implemented TLS 1.0–1.2 cipher catalog and Ctrl+N to
page through it. Enter comma-separated exact suite names, `default`, or `none`.
Insecure suites (marked `*`) require a separate `yes` opt-in. An explicit empty
selection is rejected unless the range is TLS 1.3 only. Individual TLS 1.3
cipher selection is unsupported; older-suite restrictions do not constrain
TLS 1.3. Unavailable, incompatible, and unsupported options fail rather than
reverting to defaults. Explicit older-suite selections and legacy versions
are rejected under local FIPS mode, where availability cannot be guaranteed.

Use Ctrl+D and Ctrl+U to scroll through the controls and results.

The group field accepts comma-separated Go group names: `X25519`, `CurveP256`,
`CurveP384`, `CurveP521`, `X25519MLKEM768`, `SecP256r1MLKEM768`,
`SecP384r1MLKEM1024`, and `MLKEM1024`. Use `default` for Go's defaults or
`none` to explicitly select no groups (an error). Pure ML-KEM-1024 requires
explicit selection. The hybrid-disable control uses classical groups unless
an explicit selection is supplied; hybrid entries then conflict. Go chooses
its own preference order and PQ groups require TLS 1.3. Group restrictions
exclude RSA key-exchange suites; explicit conflicting suites are rejected.
To avoid silently filtered selections, explicit group controls are rejected
under FIPS mode or a restrictive `GODEBUG=tlskex` policy. Other local policies
and peer capabilities may still prevent a handshake; failure is not proof of
server non-support.

## Server capability discovery

In the existing default TUI, Enter performs one HTTPS GET and discovery is a
separate action.
In the opt-in control pane, select Server capability discovery in Configuration,
enter the desired discovery versions as a comma-separated list, and use the
shared version range, suite, group, legacy, insecure-suite and trust controls.
Activate the focused Start button to begin; Ctrl+X cancels discovery only.
Startup, editing, navigation and loading never connect. In the existing default
TUI, Ctrl+S starts discovery and Ctrl+X cancels it. The configured range bounds
the selected versions. Explicit suites and groups are tested as individual
combinations; `default` uses the ordinary offer, subject to the other
restrictions, instead of enumerating it. Discovery connects directly to the URL
host and port using fresh TLS handshakes, without session reuse or HTTP
requests.

Discovery stops after at most 32 combinations, 30 seconds total, or 5 seconds
per handshake. Cancellation retains completed observations. Each observation
shows requested and actual parameters; accepted means every explicitly
requested parameter matched. A rejected combination does not establish
server-wide non-support. Timeouts, trust failures and ambiguous errors are
inconclusive. Local limitations are reported separately; in particular Go
cannot enumerate or restrict individual TLS 1.3 cipher suites, so combining
an explicit older suite with TLS 1.3 is reported as a local limitation rather
than silently dropping the suite. Results are partial observations, not a
complete inventory. Verification opt-out applies to one discovery run and
is prominently marked unverified.

## Exporting reports

After an HTTPS test or discovery finishes (including a failure or cancellation),
the default TUI uses Ctrl+E; in the control pane, open Report with Alt+3, focus
Export report with Tab, and press Enter. Enter a destination and press Enter
to export. Existing files require confirmation before overwrite; filesystem
errors are shown in the export screen. Ctrl+G cancels. No report is written
automatically.

Reports mask response-header values and URL queries by default, including in
errors. Masked text is labelled; conservative query masking may omit additional
text after a question mark. Response-body contents and CA material are omitted.
The terminal itself displays response headers and body, which may contain
sensitive data; protect your terminal and exported files.
For each export, Ctrl+B independently opts into whole response-header values
and Ctrl+Q opts into original URL queries. Full headers may themselves contain
URL queries and other sensitive data even when Ctrl+Q is off. Both choices
reset for the next export.

## Test configurations

In the existing default TUI, press Ctrl+O to save a reusable HTTPS or discovery
configuration; Ctrl+P switches operation and Ctrl+R loads it. In the opt-in
control pane, select Save or Load configuration and activate the focused
button. Saving warns that URLs and queries may contain secrets, asks for a
destination, and requires confirmation before overwriting an existing file.
Configuration files are created with owner-only permissions.

Loading never starts a request. The default TUI uses Enter for an HTTPS test
and Ctrl+S for discovery; the control pane requires the focused Start button.
Saved settings retain the URL, TLS and discovery selections, trust policy, and
supplied CA certificate bytes, so an embedded CA remains available if its
original file is removed. Private keys are rejected and never saved. A
configuration that disables verification shows the unverified warning again
after it is loaded.

The exchange classification and components describe key agreement, not the
certificate key or its signature, the symmetric cipher, or TLS authentication.
ML-KEM numbers identify parameter sets, not security-bit counts. Go supports
pure ML-DSA certificate authentication when the peer, chain, and local policy
permit it; hybrid exchange does not imply hybrid authentication.
Availability and interoperability depend on the Go version, local policy and
peer implementation; support in a library is not a guarantee of
interoperability. Some PQC TLS combinations may be draft or evolving. Hybrid
or composite certificate signatures are not supported.

## Controlled PQC interoperability evidence

Run `./scripts/interop-test.sh` on Linux with Docker to exercise pinned local
OpenSSL peers for hybrid and pure ML-KEM exchange, then test trusted ML-DSA TLS
authentication using Rustls 0.23.49 with AWS-LC 1.20.0. The runner reports
negotiated groups and sends TLS probes only to loopback peers. Cold runs may
download the pinned images and locked Cargo dependencies. Exit status `2` means
the end-to-end ML-DSA TLS authentication check remains blocked.
See [the recorded issue #14 evidence](evidence/issue-14-pqc-interoperability.md).
