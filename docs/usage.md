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
The separately documented [ARM64 image candidate](arm64-image.md) includes
experimental OpenSSL support but is not yet validated for release.

The scripts pin the Go image by digest, enforce Go 1.27.5 with
`GOTOOLCHAIN=local`, and use the versioned `go.mod` and `go.sum` with
`-mod=readonly`. Docker may download the pinned image and dependencies on a
cold run; deliberately review and update pins for security and stable releases.
These controls do not promise byte-identical builds.

The default terminal interface has Configuration, Execution, and Report areas
and requires at least 80 columns by 25 rows. It starts an operation only when
the focused Start button is activated; Enter in a text field, startup,
navigation, and configuration loading never start a request. Activating Start
does not add a per-run confirmation prompt. Use Tab/Shift+Tab or Up/Down to
navigate controls, F2/F3/F4 to switch areas, Left/Right to edit text, and
Ctrl+C to quit. Configuration controls follow their displayed order; initial
focus is on the URL so it can be entered immediately. The boxed navigation
rail and area help remain readable
without color. The key-exchange group selector supports backend defaults or an
exact multi-selection, search, and Apply/Cancel. Filtering preserves hidden
choices; switching to defaults retains the prior explicit list. Backend or
local-policy limitations are shown without discarding selections. Ctrl+T cycles
trust modes. Verification-disabled
operations are warned about before start, marked throughout execution and
reporting, and reset the editable trust setting to system roots after start.
The application starts on Configuration and makes no network request until
Start is activated.

The interface can save and load HTTPS or discovery configurations. Switching
operations retains the shared TLS version selection and trust settings.
The Backend control selects Go (the default) or OpenSSL for either operation.
The standard build uses Go only. An experimental Linux cgo build may run
OpenSSL **default-offer discovery and HTTPS GET** with system, system plus custom,
or custom-only trust and hostname/IP verification. Explicit unverified mode
disables verification with a warning. OpenSSL HTTPS advertises HTTP/2 and HTTP/1.1, uses the negotiated
ALPN (or HTTP/1.1 when ALPN is absent), and reports it. HTTP/2 over TLS 1.2
is supported with ECDHE RSA or ECDSA AES-GCM or ChaCha20-Poly1305 suites;
other TLS 1.2 suites are explicitly refused for HTTP/2 after the handshake.
An OpenSSL write requiring further TLS input is also refused, not retried
with another backend. This experimental path does not establish release readiness.
Explicit TLS selections fail locally. There is no automatic fallback to Go. The
selected backend is saved and restored; files missing a backend or containing
an unknown backend are rejected.

For a native source build, install a C compiler and matching OpenSSL 3.5
development headers and shared libraries, then run
`CGO_ENABLED=1 go build -tags openssl ./cmd/tls-test`. Run native tests with
`CGO_ENABLED=1 go test -tags openssl ./...`. `scripts/build.sh` produces
Go-only developer binaries with `CGO_ENABLED=0`; it is not the Ubuntu archive
packager. A binary linked to OpenSSL may fail at process startup if its shared
libraries are missing; install the matching libraries or use the Go-only build.
The experimental build requires the runtime libcrypto version to match its
headers exactly, requires the resolved libssl and libcrypto paths to be in the
same directory, reports both paths and their loaded ELF build IDs, validates
a restricted OpenSSL configuration and loads system trust when selected. It refuses an
empty eagerly loaded system trust store. It constrains the offer to TLS 1.2–1.3
without weakening a stricter configured protocol range.
Before contacting the target, an in-process controlled TLS 1.3 handshake
checks the peer-signature-name API against a known signature; its temporary
test root exists only in that self-test's context. Provider,
configuration, runtime or self-test failures are local errors. No global
loader, provider or trust configuration is changed. These checks do not prove
safe same-SONAME coexistence, exact libssl patch identity, target packaging,
or release readiness. A local policy that prevents the TLS 1.3 self-test also
prevents both operations, even if TLS 1.2 alone might otherwise work.

The experimental OpenSSL path currently uses only its default TLS offer:
explicit versions, both cipher-suite categories, key-exchange groups and
handshake signature schemes are rejected as local limitations before target
networking. Unsupported active choices loaded from a configuration or retained
when switching backends remain editable drafts; switch their mode to Default
before starting. Selections can also be removed while editing. Default mode
retains its explicit list without applying it. Legacy opt-in alone does not change the default
offer or override local policy. It does not silently substitute a
different offer or fall back to Go. The default offer's actual negotiated
group and peer handshake signature are reported when OpenSSL exposes them;
this is not evidence that a particular PQ algorithm is available or
interoperable on every runtime/provider. The controlled PQC checks below
validate the Go baseline against independent peers, not PQ support in the
application's OpenSSL backend.

The Ubuntu 24.04 AMD64 private-runtime archive is built and checked with
`./scripts/package-ubuntu2404-amd64.sh` and
`./scripts/check-ubuntu-private-openssl.sh`. It bundles matching OpenSSL 3.5.10
shared libraries and its upstream legacy provider; the default provider is
built into libcrypto. Use the archive's `tls-test` wrapper, not its internal
binary, so loaded-library identity is checked against the private directory.
The packager runs only on a clean native Ubuntu 24.04 AMD64 tree, uses the
checksum-pinned Go 1.27.5 Linux AMD64 archive and the host C toolchain/libc, and
does not use Docker.

For a disposable local Ubuntu smoke test, run
`./scripts/build-ubuntu-test-image.sh`, then
`docker run --rm -it tls-test:ubuntu24.04`. The image contains the Ubuntu
archive's OpenSSL-enabled launcher. It builds the committed `HEAD` only and
warns if uncommitted changes are excluded; set `IMAGE` to change the tag.
The build requires Docker and network access. Container results, including
emulated AMD64 execution, do not satisfy the native Ubuntu release gate.

`tls-test --openssl-diagnostics` prints runtime paths/build IDs, runtime
version, default-provider availability, a legacy-provider load self-test,
configured TLS bounds, loaded trust certificates, and the 3.5
peer-signature-name self-test result without making a network request.

The private build uses Ubuntu's standard `/usr/lib/ssl` config and trust
defaults, which link to `/etc/ssl` configuration and trust targets.
The launcher sets a process-local `OPENSSL_MODULES` path when the caller has
not supplied a non-empty override. It preserves explicit non-empty caller
`OPENSSL_MODULES`, `OPENSSL_CONF`, `SSL_CERT_FILE`, and `SSL_CERT_DIR`; no
global loader, trust, or provider setting is changed.
The package check exercises the default host config/trust, a custom CA file,
bundled legacy-provider loading under a TLS 1.3 minimum policy, unavailable
provider failure, provider dependency resolution and same-SONAME system-library
interposition rejection.
These checks do not establish compatibility with every host policy. The
package is not automatically updated by Ubuntu; install refreshed project
archives as OpenSSL 3.5 LTS patches are published. Missing link-time
dependencies can prevent startup before diagnostics are available; verify the
archive checksum, fully extract it, and ensure Ubuntu's standard `libc6` and
ELF loader are present. OpenSSL libraries/providers are bundled; do not
replace system OpenSSL to repair a damaged archive. Alternatively, select an
explicitly built Go-only binary. Release status and uncompleted native
validation are recorded in
[issue #51 evidence](evidence/issue-51-private-openssl.md).

The configuration must be a readable regular file, at most 1 MiB. The
experimental backend supports the built-in default provider, the OpenSSL
legacy provider when explicitly configured, and an optional `system_default`
policy containing only `MinProtocol` and `MaxProtocol`.
Includes, pragmas, escapes, environment expansions, other provider settings,
configuration modules and TLS commands are refused, not ignored. The backend
uses an isolated OpenSSL library context and applies the supported policy
explicitly; it disables OpenSSL's automatic configuration loading within this
process. It does not edit the host's configuration. A changed configuration or
`OPENSSL_MODULES` path requires restarting the program. These checks do not validate arbitrary host
policy or an Omarchy archive; see [Omarchy investigation and diagnostics](evidence/issue-53-omarchy.md).

In the issue #49 development environment, system OpenSSL 3.5.7 was present but
its development headers were absent. Testing used matching locally extracted
Debian development files and the system 3.5.7 libraries.

Saving warns about sensitive URLs and queries, uses owner-only file permissions,
and confirms overwrites; loading restores the saved operation and inputs but
never starts a connection. Embedded CA certificates remain reusable and
private keys are rejected. Either operation can be cancelled with Ctrl+X,
including below the minimum terminal size; the pane waits for the actual
result. Execution shows elapsed time and a bounded log of actual events.
HTTPS progress is indeterminate; discovery reports received counts. Use
Up/Down, Page Up/Down, or the mouse wheel to inspect events; scrolling up
pauses following. Press F or click Follow latest to resume. The log shows
unread and discarded counts, retains the latest 1,000 entries, and excludes
query values, response data, and backend debug output. A valid new Start
clears the log; invalid input leaves it intact.

Report sections start collapsed, beginning with Outcome. Arrow keys or
Tab/Shift+Tab select a TLS, certificate, HTTP, discovery, or individual
attempt section; Space or Enter expands or collapses it. Page Up/Down,
Ctrl+U/D, and the mouse wheel scroll. Press `/`, type
text and press Enter to search section and attempt details, including collapsed
ones; `n` finds the next matching section. Escape cancels search. The selected
section is marked with `›` and its expansion state with `[+]` or `[-]`.
HTTP response headers are displayed alphabetically by name; the HTTP backends
do not retain their original wire order.
Use Tab after the last section to focus Export Markdown and Enter to open the guarded export workflow.
Export includes the complete report regardless of collapsed sections.

Certificate and hostname verification use system roots by default. Press
Ctrl+T to cycle through system roots, system plus custom CAs, custom CAs only,
and verification disabled. For either custom mode, navigate to CA PEM file and
enter a path to a PEM file containing valid CA certificates. Activate Replace
CA from file to load it immediately, or start the test to load it then. Custom
roots apply only to the test and never modify the system trust store. Missing,
invalid, expired, or non-CA material is reported as an error.

Disabling verification is dangerous: the endpoint's identity is not checked.
The screen warns before the test and marks its outcome unverified. The choice
resets to system trust after starting that test. Reports distinguish certificates
sent by the peer from chains built by verification, which may include roots the
peer did not send. They show each certificate's public key and issuer-signature
algorithm separately from the TLS handshake signature scheme. RSA sizes are
modulus bits, EC sizes are curve bits, and Ed25519 size is the encoded public
key size; these are not security-strength estimates. Verification failures
retain the peer certificates and include the reason when available.
Verification does not check revocation. Reports include the selected backend, negotiated
TLS version, cipher suite,
key-exchange group, ALPN and session-resumption result when the backend exposes
them. Values unavailable from a backend, inapplicable to the negotiated
parameters, and not yet observed are labelled separately. Partial TLS
observations and their failure stage remain available if verification,
handshake completion, or the later HTTP response fails. Go's TLS API does not
expose the peer handshake signature scheme, so that value is explicitly
unavailable with Go. Experimental OpenSSL discovery reports the peer handshake
signature when available, separately from certificate issuer signatures.

For recognized observed suites, reports also identify the record cipher,
its key length, mode or AEAD, and the suite hash with its protocol role.
For TLS 1.3 the hash is used by HKDF and the handshake transcript; for
TLS 1.2 it identifies the PRF, while CBC and stream suites also identify
their separate record MAC. TLS 1.0/1.1 use the MD5/SHA-1 PRF. These
are not the certificate or handshake signature algorithms. Group details
describe classical curve sizes and identify ML-KEM parameter sets separately;
parameter-set numbers are not security bits, and hybrid components have no
invented combined size. Unknown suites and groups are not guessed. The
same qualified details appear for each discovery attempt and in exports.

Use Tab to focus an offer's Default/Explicit control and Left/Right, Enter, or Space to
change the mode. Tab to its bordered Edit selections action and press Enter to open
the selector. In the selector, press `d` for backend defaults or `e` for an
explicit set, Up/Down to move, Space to toggle, `/` to filter, Enter to apply,
and Esc to cancel. Tab/Shift+Tab moves between the filter, list, Apply, and
Cancel. Enter returns from the filter without clearing it; Esc cancels the
editor. Filtering preserves hidden selections and switching to
defaults retains the explicit list. The known Go default snapshot, TLS
1.2–1.3, pre-fills the first explicit selection; it is labeled as a snapshot.
OpenSSL defaults are not enumerated or assumed. The selected mode
and explicit list are saved with the configuration.

The TLS signature-scheme selector uses the same searchable, exact-set
semantics; list order is not a preference. Defaults and prior selections are
retained across backend changes and saved with the configuration. Signature
schemes do not apply to TLS 1.0/1.1, so selections remain inactive there. The
Go TLS client currently exposes no control for constraining its advertised
`signature_algorithms` offer, and experimental OpenSSL discovery does not yet
support explicit signature selections.
Consequently, explicit selections active for TLS 1.2 or newer are clearly
blocked as a local limitation before networking; they are never silently
ignored. No separate certificate-chain signature policy is provided.

Go HTTPS tests require a contiguous explicit selection and reject gaps before
connecting; discovery can probe noncontiguous versions separately. SSL is
unsupported. TLS 1.0 and 1.1 are obsolete and require an explicit `yes`
legacy opt-in before selection.

Use Ctrl+L to show the implemented TLS 1.0–1.2 cipher catalog and Ctrl+N to
page through it. Enter comma-separated exact suite names, `default`, or `none`.
Insecure suites (marked `*`) require a separate `yes` opt-in. An explicit empty
selection is rejected unless the range is TLS 1.3 only. Older-suite
restrictions do not constrain TLS 1.3. Unavailable, incompatible, and
unsupported options fail rather than reverting to defaults. Explicit
older-suite selections and legacy versions are rejected under local FIPS mode,
where availability cannot be guaranteed.

Use Tab to focus TLS 1.3 cipher suites and Enter to open their independent
default/exact selector. Search with `/`; filtering does not discard hidden
choices. Switching to defaults retains the prior explicit list. Entering
explicit mode snapshots the known Go defaults when available; the snapshot is
identified in the selector. Go cannot enforce an exact TLS 1.3 suite list, so
an active explicit selection is flagged and blocked before networking.
OpenSSL defaults are unknown and explicit suite selections are unavailable; selections
remain saved and are flagged rather than silently changed when switching
backends. The five standard TLS 1.3 suites are selectable: AES-128-GCM,
AES-256-GCM, ChaCha20-Poly1305, AES-128-CCM, and AES-128-CCM-8.

Use Ctrl+D and Ctrl+U to scroll through the controls and results.

The key-exchange group selector offers backend defaults or an exact allowed
group set. It includes classical X25519 and NIST curves, hybrid
X25519/P-256/P-384 with ML-KEM, and pure ML-KEM-1024. Hybrid groups combine key
exchange mechanisms, not certificate signatures. PQ groups require TLS 1.3;
when TLS 1.3 is inactive they remain visible and retained, but are marked
inactive. Go chooses its own negotiation preference order, not the selector
list order. TLS 1.3 allowed groups are distinct from initial key shares, so an
allowed group can be negotiated after a HelloRetryRequest. The hybrid-disable
control is retained for default mode; explicitly selecting a hybrid group while
hybrid exchange is disabled is rejected. Group restrictions exclude RSA
key-exchange suites; explicit conflicting suites are rejected. Duplicate,
empty, unknown, locally unavailable, or policy-filtered active groups fail
before networking where detectable, including under FIPS mode or a restrictive
`GODEBUG=tlskex` policy. Other peer limitations can still prevent a handshake;
failure is not proof of server non-support.

## Server capability discovery

Select Server capability discovery in Configuration and use the shared version
selector, suite, group, legacy, insecure-suite and trust controls. Activate the focused
Start button to begin; Ctrl+X requests cancellation. Startup, editing,
navigation and loading never connect. Ctrl+S does not start an operation. The
version selector offers either a single default offer or the exact selected
versions as separate probes. Explicit suites and groups are tested as individual
combinations; `default` uses the ordinary offer, subject to the other
restrictions, instead of enumerating it. Discovery connects directly to the URL
host and port using fresh TLS handshakes, without session reuse or HTTP
requests.

Discovery stops after at most 32 network handshakes, 30 seconds total, or 5 seconds
per handshake. Local limitations and inapplicable combinations do not consume
the handshake budget. The execution screen shows progress, and cancellation
retains completed observations and identifies unattempted combinations. Each observation
shows requested and actual parameters; accepted means every explicitly
requested parameter matched. A rejected combination does not establish
server-wide non-support. Timeouts, trust failures and ambiguous errors are
inconclusive. TLS 1.0–1.2 and TLS 1.3 suite selections are independent.
Applicable combinations are attempted; selections paired with an inapplicable
version are retained as inapplicable observations without a network attempt.
Go cannot enforce explicit TLS 1.3 suite selections, so those attempts are
recorded as local limitations while other applicable combinations continue.
Explicit signature-scheme selection is blocked at Start for Go because it cannot
enforce that offer; the discovery service records individual selections as
local limitations instead of server rejection. Experimental OpenSSL discovery
accepts only the default offer and is never substituted with Go. Results are partial observations, not a
complete inventory. Verification opt-out applies to one discovery run and
is prominently marked unverified.

## Exporting reports

After an HTTPS test or discovery finishes (including a failure or cancellation),
open Report with F4, focus Export Markdown with Tab, and press Enter. Enter a
destination; Tab and Shift+Tab move between the path, privacy options, Export,
and Cancel. Space selects an option and Enter activates a button (or exports
from the path). Esc or Ctrl+G cancels. Existing files require confirmation
before overwrite; new and overwritten reports use owner-only permissions.
Declining or cancelling confirmation leaves the existing file unchanged.
An approved overwrite truncates the file before writing; a write failure can
leave it incomplete. Filesystem errors are shown in the export screen and the
report remains available. No report is written automatically.

Reports mask response-header values and URL queries by default, including in
errors. Masked text is labelled; conservative query masking may omit additional
text after a question mark. Response-body contents and CA material are omitted.
The terminal itself displays response headers and body, which may contain
sensitive data. Certificate and test details in exported reports may still
contain sensitive data; protect your terminal and exported files.
For each export, select the checkboxes to include full URL queries and/or
response-header values. Full headers may themselves contain URL queries and
other sensitive data even when the query option is off. Both choices are
unchecked for the next export.

## Test configurations

Enter a path in **Configuration file**, then activate **Save configuration** or
**Load configuration**. Saving validates the reusable configuration without a
test run, warns that URLs and queries may contain secrets, and requires
confirmation before overwriting an existing file. Configuration files are
created with owner-only permissions. Loading validates the whole file before
changing the form; if the form has unsaved changes, confirm discard or cancel.
The displayed baseline identifies the last successful save or load.

Loading never starts a request. Both operations require activation of the
focused Start button. Saved settings retain the URL, TLS and discovery
selections, trust policy, and supplied CA certificate bytes, so an embedded CA
remains available if its original file is removed. Private keys are rejected
and never saved. The CA status distinguishes embedded material from a selected
file and shows when it is inactive under the current trust policy. To replace
existing material, enter a CA PEM path and activate **Replace CA from file**;
an invalid or unreadable replacement leaves the previous material intact.
Changing trust does not discard CA material. A configuration that disables
verification shows the unverified warning again after it is loaded.

## Real-terminal keyboard and resize smoke check

Use only a loopback fixture. Build the binary and create a short-lived
self-signed certificate with an IP subject alternative name:

```sh
./scripts/build.sh
mkdir -p .tmp/tui-smoke
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -keyout .tmp/tui-smoke/key.pem -out .tmp/tui-smoke/cert.pem \
  -subj /CN=127.0.0.1 -addext subjectAltName=IP:127.0.0.1
chmod 600 .tmp/tui-smoke/key.pem
```

Run the repository's delayed HTTPS fixture in a second terminal. The pinned
Go image is used because this project does not require Go on the host; the
fixture binds only to loopback and delays each handshake so resize and
cancellation can be exercised:

```sh
docker run --rm --network host \
  --volume "$PWD:/src" --workdir /src \
  --env GOTOOLCHAIN=local --env GOSUMDB=sum.golang.org \
  golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f \
  go run -mod=readonly ./scripts/tui-smoke-fixture \
  .tmp/tui-smoke/cert.pem .tmp/tui-smoke/key.pem
```

In another real terminal, set its size to at least 80×25 and run
`./bin/tls-test-linux-amd64`. Verify Configuration, Execution, and Report
appear; type `https://127.0.0.1:18443/` and use Tab/Shift+Tab or Up/Down to
reach Start. Editing, Enter in a text field, area switching with Alt+1/2/3,
and loading a configuration must not connect; activating Start performs one
HTTPS GET without an extra confirmation. Since the fixture certificate is
self-signed, cycle trust with Ctrl+T to unverified and confirm the warning
appears before the run and in its report. Open Report with Alt+3 and confirm
the fixture result and guarded Export action.

While the HTTPS operation is active, resize below 80 columns or 25 rows and
verify resize guidance replaces the pane while the request continues; restore
the minimum size and inspect its report. Then select Server capability
discovery, select explicit TLS 1.2 and 1.3, and start it against the same fixture.
After roughly four seconds, press Ctrl+X while the second delayed handshake is
active; verify the completed observation is retained and cancellation is
reported. Ctrl+C quits even below the minimum. This check uses only the
loopback fixture; do not substitute a third-party target.

Verified 2026-12-16 in tmux 3.5a on Linux with the pinned Go 1.27.5 fixture and
the production Linux x86-64 binary: startup and Enter in the URL field made no
request; Tab reached Start; the unverified warning was visible; Start completed
one local HTTPS GET with HTTP 200; Alt+3 showed the report; resizing to 79×24
during an active request showed resize guidance without interrupting it.
During discovery resize, the guidance retained Ctrl+X; discovery of TLS 1.2 and
1.3 was cancelled with Ctrl+X after the first delayed loopback handshake, and
the accepted TLS 1.2 observation remained in the report. Ctrl+C exited while
the terminal was below minimum size.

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
See [the issue #65 run evidence](evidence/issue-65-pqc-interoperability.md)
and [the detailed issue #14 history](evidence/issue-14-pqc-interoperability.md).
The two key-exchange probes use ECDSA certificates to isolate exchange from
authentication. Trusted ML-DSA authentication is a separate Rustls peer test;
Go also validates the ML-DSA chain separately. These checks preserve the
pre-native Go baseline and do not claim that OpenSSL's default offer supports
the same groups or authentication algorithms.
