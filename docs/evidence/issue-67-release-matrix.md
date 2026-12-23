# Issue #67: release-candidate validation matrix

**Release status: BLOCKED for all three artifacts.** No release-candidate
archive or image was supplied or exercised on any required native target in
this run. Source tests and earlier evidence are not release approval. If any
required case is failed, skipped or unverified, do not release that target;
if compatibility cannot be established, explicitly revisit packaging or the
backend strategy. Never disable OpenSSL, weaken host policy, or fall back.

| Target | Required candidate and native execution | Current evidence |
|---|---|---|
| `ubuntu-24.04-amd64` | Ubuntu 24.04 AMD64 archive, clean native Ubuntu 24.04 AMD64 | BLOCKED: no candidate/native run. See [#51](issue-51-private-openssl.md). |
| `omarchy-amd64` | Omarchy AMD64 archive, clean native Omarchy AMD64 | BLOCKED: no candidate/native run or validated release recipe. See [#53](issue-53-omarchy.md). |
| `linux-arm64-image` | ARM64 image, native ARM64 host **and** daemon; no emulation | BLOCKED: no candidate/native run. See [#52](issue-52-arm64-image.md). |

The earlier [#18](issue-18-release-validation.md), [#14](issue-14-pqc-interoperability.md),
[#51](issue-51-private-openssl.md), [#52](issue-52-arm64-image.md),
[#53](issue-53-omarchy.md), and [#65](issue-65-pqc-interoperability.md)
records describe other commits, environments or source-level tests. The
historical “RELEASE GATE PASSED” text in the PQC logs means only that narrow
source-level PQC peer check; it is not the #46/#43 artifact release gate.
In particular, #65's OpenSSL limitations describe that run, not necessarily
the current candidate.

## Evidence procedure

1. Select the exact committed candidate revision and build the actual artifact
   using its release packaging procedure, not `scripts/build.sh`'s Go-only
   binaries. Preserve the archive SHA-256 or image immutable ID/digest, source
   revision, build inputs and provenance. For an image also save the exact
   tested image as an OCI/Docker archive (`docker image save`) and hash it;
   record the image ID and registry manifest digest separately. Verify that
   the tested container ID/image ID and image revision label match the record.
2. On each clean native host record `uname -a`, `/etc/os-release`, architecture,
   native-host/daemon and no-emulation evidence, package manager versions,
   `go version -m` on the packaged executable, and its identity. For ARM64
   also record `docker info`, image inspection, CA package, library and
   provider versions. An architecture string alone does not establish native
   execution. Use the actual installed/extracted archive launcher or image for
   every application test, not a separately compiled test binary.
3. Generate an evidence manifest for each target:

   ```sh
   go run ./cmd/rc-evidence -template ubuntu-24.04-amd64 > ubuntu.json
   go run ./cmd/rc-evidence -template omarchy-amd64 > omarchy.json
   go run ./cmd/rc-evidence -template linux-arm64-image > arm64.json
   ```

   Set `revision` to the full 40-hex source commit, `date` to the run date,
   `environment` to the native host, app, library, provider, policy, trust,
   fixture and independent-peer versions/configuration, and `artifact.path`
   and `artifact.sha256` to the tested archive (or saved image). Paths are
   absolute or relative to the manifest. For every check below, record its
   exact reproducible commands, observations, and one or more nonempty log
   files with their `sha256sum`. Record failure/skip reasons rather than
   marking them `pass`. A group is `pass` only when **every** listed subcase
   has passed on that exact candidate; use additional evidence files as needed.
   Never place private keys, sensitive report values or secrets in published
   evidence. Review/redact logs without removing facts needed for validation,
   then hash the published bytes.
4. Require the exact intended target and source revision when checking:

   ```sh
   go run ./cmd/rc-evidence -require ubuntu-24.04-amd64 "$REVISION" ubuntu.json
   go run ./cmd/rc-evidence -require omarchy-amd64 "$REVISION" omarchy.json
   go run ./cmd/rc-evidence -require linux-arm64-image "$REVISION" arm64.json
   ```

   Set `REVISION` to the actual candidate's full commit ID. Missing, failed,
   skipped, duplicate, unknown or incomplete checks,
   missing artifacts/logs, or digest changes return nonzero. The checker only
   verifies structure and file integrity: it cannot authenticate the native
   host, prove that a log belongs to the candidate, assess completeness of
   observations, or establish that a test passed. Independent human review
   must verify those facts and the full subcase list. A zero exit is **not**
   release approval. Publish manifests, review, and evidence together.

## Required checks per target

Each `go.*` and `openssl.*` row applies independently to both HTTPS and
discovery as relevant. Unsupported choices are a passing *rejection check*
only if rejected clearly before target networking where detectable. Such a
rejection does not establish support for a required feature; if the spec
requires that feature, it remains a release blocker. Preserve requested and
observed details, reasons, timestamps, peer and application output.

| Manifest ID | Required subcases and independent observations |
|---|---|
| `platform.install` | Clean install/extract or image pull and run the actual artifact with both explicit backends. Record executable/image identities, provenance, dependencies, licenses and updates. Startup must not make network requests. |
| `platform.runtime` | Actual loaded libssl/libcrypto paths, build IDs and version, headers, provider identities/dependencies and CA store; exercise actual 3.5 peer-signature-name API using a known handshake signature, not just version/SONAME. Ubuntu: private libraries and system same-SONAME coexistence, interposition/refusal, provider dependency resolution and unchanged system libraries. Omarchy: system-managed `openssl-3` package ownership, headers, runtime and provider configuration. ARM64: architecture-matched image loader, libs, providers and maintained image CA store. |
| `platform.policy` | Document exact supported default trust/provider/policy, explicit custom trust, and at least one applicable restrictive policy on the target. Exercise each on both backends as applicable; record config and effective wire behavior. For OpenSSL, verify that unsupported/unverifiable policy is refused locally, never ignored or weakened. Do not claim arbitrary host policies or FIPS. |
| `platform.failures` | Missing/incompatible library or header/runtime, absent provider/module, invalid or changed policy/trust and empty trust store; capture loader failures before startup as well as local application diagnostics. Explicit Go remains available only if the process starts; no automatic fallback. |
| `platform.tui-export` | Keyboard workflow at 80×25, filter with hidden selections, apply/cancel, backend switch, save/load without networking, warnings, resize and cancellation, collapsed report search and attempt inspection. Export complete report, query/header masking, body omission, explicit unmask opt-in, overwrite confirmation, owner-only permissions and sensitive-detail warning. |
| `*.offers` | Defaults and explicit versions, pre-1.3 suites, 1.3 suites, groups and handshake signatures. Instrument the independent peer or capture ClientHello to verify exact sets, unsupported/inexpressible rejection and noncontiguous version handling; compare independent negotiation. Distinguish allowed TLS 1.3 groups from initial shares, including an allowed group not initially shared. Test secure defaults and legacy opt-in/warnings under restrictive policy. |
| `*.reports` | Compare selected backend, version, suite and correctly labelled cipher/hash, group and component sizes, peer handshake signature, ALPN and resumption against peer observations. Separate peer certificates from verified chain and certificate key/issuer signature from handshake signature. Check unobserved, unavailable, inapplicable and failure stages; retain partial TLS after HTTP failure; no revocation claim. |
| `*.discovery` | Handshakes only, instrument peer request counter to prove zero HTTP. Exercise match, mismatch, rejection, inconclusive, local limitation, inapplicable and unattempted cases; show per-attempt request/observation/certificates/reason and summary, including backend-default non-exhaustiveness. Distinguish alerts, verification failures, policy errors and ambiguous errors; never generalize a single rejection. |
| `*.trust` | System, custom-plus-system, custom-only and explicitly unverified; valid chain, unknown CA, expired cert, wrong DNS, valid and invalid IP SAN. Verify both positive and negative outcomes and appropriate failure stages. |
| `*.http` | One GET, HTTP/1.1 and HTTP/2 where baseline supports them; verify ALPN and peer request count; HTTP errors after successful TLS retain TLS observations. |
| `*.limits` | 32 actual network handshakes, 30 seconds overall, 5 seconds per handshake, timeout versus alert, cancellation during a run, completed observations, skipped/unattempted work and stop reason. Use controlled delayed peers; local rejections do not consume network budget. |
| `go.pqc` | Separate independent-peer tests: trusted classical-certificate hybrid `X25519MLKEM768`, pure `MLKEM1024`, and trusted ML-DSA certificate authentication. Record both peer and packaged Go application observations. |
| `openssl.pqc` | Exercise actual runtime/provider capabilities and gaps separately for exchange and ML-DSA authentication; accurately report local unsupported selections and default negotiations. No requirement for algorithm parity with Go, but no invented support or fallback. |

## Repeatable checks and their boundaries

The source CI workflow runs `go test -mod=readonly ./...` and the non-ARM64
image guards. Locally, with matching OpenSSL 3.5 headers and runtime, run
`CGO_ENABLED=1 go test -mod=readonly -tags openssl -count=1 ./...`. Source
tests, mocks, build success and CI runners alone do not validate artifacts.
Some source tests intentionally skip absent interop peers; inspect individual
results and never count skips as artifact evidence.

* Ubuntu: on the native target run `./scripts/package-ubuntu2404-amd64.sh`
  from the clean candidate revision, then
  `./scripts/check-ubuntu-private-openssl.sh dist/tls-test-ubuntu-24.04-amd64.tar.gz`.
  This checks part of runtime/policy/coexistence, not the complete matrix.
* ARM64: on a native ARM64 host/daemon build with
  `./scripts/build-arm64-image.sh`, then run
  `IMAGE=<candidate-id> ./scripts/validate-arm64-image.sh`. The latter
  intentionally fails after its implemented checks while required cases are
  unimplemented. `--implemented-only` collects partial evidence only.
* Omarchy: [#53](issue-53-omarchy.md) gives development diagnostics, not a
  release package recipe or evidence. The absence of a validated candidate
  blocks the target.
* `./scripts/interop-test.sh` pins independent OQS/OpenSSL and Rustls/AWS-LC
  peers and exercises the **source** Go client, not the packaged candidate.
  Repeat the separate checks using the actual candidate and capture both
  sides; a passing script alone cannot fill `go.pqc`.

For manual artifact checks, generate a short-lived local test CA and server
certificate with explicit DNS and IP SANs, run a loopback-only independently
implemented TLS/HTTP peer, and save its version, exact commands, certificate
fingerprints and peer transcript alongside the application's exported reports.
Use peer ClientHello tracing for offers and counters for HTTP requests.
Create distinct expired, wrong-name, IP-SAN and untrusted fixtures; do not
disable verification except for the explicitly unverified test. Run the
packaged TUI against these fixtures, not a public service. The existing
`scripts/tui-smoke-fixture` is useful for keyboard/timeout smoke checks but is
not an independent implementation or a complete fixture matrix. The required
actual-artifact independent peer drivers and several target-native scenarios
are not automated yet; missing observations **block** rather than silently
skip them.

For example, the following loopback-only HTTP/1.1 fixture checks one trusted
DNS/IP certificate and captures ClientHello messages. Use a disposable
directory, never publish its key, and record the peer's `openssl version -a`.
The peer's OpenSSL must be independent of the tested application runtime.

```sh
mkdir fixture
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -nodes -days 1 -subj '/CN=localhost' \
  -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,digitalSignature,keyCertSign' \
  -keyout fixture/peer.key -out fixture/peer.pem
openssl version -a
openssl s_server -accept 127.0.0.1:18443 -cert fixture/peer.pem \
  -key fixture/peer.key -www -alpn http/1.1 -state -msg
```

In another terminal, launch the actual packaged application, explicitly
select a backend, select custom-only trust using `fixture/peer.pem`, and start
one HTTPS test at `https://localhost:18443/`. Repeat for the other backend,
then with `127.0.0.1`, and compare each report with the peer transcript.
Record and inspect the server output; stop the server after testing. This is
only one fixture: it does not cover HTTP/2, failure certificates, initial
shares, discovery limits, PQC, image trust installation, or the rest of the
matrix. For a container, explicitly make the peer and custom certificate
reachable without altering its system trust; document the network and mount.

## This implementation run

On 2026-12-23, source base `ed07cffa02d5fa58fbecfe3e6205f7b31c08a0d1`
ran on Debian-based Docker Hardened Images 13, Linux x86-64, Go 1.27.5,
OpenSSL headers/runtime 3.5.10 and Docker client/server 29.10.0 with an
`linux/x86_64` daemon. `go test -mod=readonly -count=1 ./...` and
`CGO_ENABLED=1 go test -mod=readonly -tags openssl -count=1 ./...` passed as
source tests; they are not candidate or target evidence and include
environment-dependent tests that may skip. The ARM64 guard test passed.
The Ubuntu packager and ARM64 validator each refused this host with exit 1,
as required. No Ubuntu, Omarchy, or native ARM64 candidate was built, installed
or tested, no target configuration is newly claimed as supported, and no
release is approved.
