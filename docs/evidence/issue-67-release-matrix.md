# Issue #67: release-candidate validation matrix

**Release status: BLOCKED for all three artifacts.** An Ubuntu archive was
built and partially exercised in an Ubuntu container on a Debian host, not on
the required native Ubuntu host. No Omarchy archive or native ARM64 image was
exercised. Source tests and partial evidence are not release approval. If any
required case is failed, skipped or unverified, do not release that target;
if compatibility cannot be established, explicitly revisit packaging or the
backend strategy. Never disable OpenSSL, weaken host policy, or fall back.

| Target | Required candidate and native execution | Current evidence |
|---|---|---|
| `ubuntu-24.04-amd64` | Ubuntu 24.04 AMD64 archive, clean native Ubuntu 24.04 AMD64 | BLOCKED: container-only candidate checks; native host and full matrix missing. See below and [#51](issue-51-private-openssl.md). |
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

## Issue #101 source validation

On 2026-12-24 the issue #101 working tree passed the following source checks
on Debian 13 AMD64 with Go 1.27.5 and matching OpenSSL 3.5.10 headers and
runtime libraries:

```sh
go test -mod=readonly ./...
CGO_ENABLED=1 go test -mod=readonly -tags openssl ./...
go vet ./...
go vet -tags openssl ./...
```

These are source-level tests, not tests of a packaged Ubuntu candidate. No
native Ubuntu 24.04 host or exact release-candidate archive was validated in
this run. The Ubuntu gate above remains blocked until its complete native
matrix is recorded; the Omarchy and ARM64 gates are unchanged.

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

## Earlier implementation run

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

## 2026-12-23: resumed validation of b155ecf

**Still blocked:** none of the required native target environments was
available. The host was Debian 13 x86-64, Docker daemon Linux x86-64 29.10.0,
Go 1.27.5, and host OpenSSL 3.5.10. The local integration branch was at
`b155ecfa87cad10e8aa64d0f9b74eaa02a504cb4`; the remote had no
`integration/spec-46` branch when queried. The evidence below is for that
source revision, not this later documentation commit. It does not complete
any manifest row and does not approve any artifact.

### Ubuntu container candidate

The actual package script ran successfully in the AMD64
`ubuntu:24.04` container image
`sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09`.
This was **container execution on a Debian kernel**, not a native Ubuntu host.
The script's OS/architecture guard accepts this container; its success does
not establish the native-host requirement. The resulting archive was
`dist/tls-test-ubuntu-24.04-amd64.tar.gz`, SHA-256
`ec64e93ea9f888845aaa1da99588eda5c5ad77236e2626bcf77e7e5d7c7201ca`;
it is a local ignored artifact, not a published release. It recorded Ubuntu
24.04.5, libc `2.39-0ubuntu8.13`, GCC `13.3.0`, Go `1.27.5`, and pinned
OpenSSL `3.5.10`. The script's embedded checker passed archive integrity,
private RPATH and provider dependency checks, diagnostics and the known
signature-name self-test, custom CA and TLS 1.3 minimum configuration,
unavailable provider refusal and preloaded system-library refusal. These are
the checks implemented by that script, not proof of all same-SONAME scenarios.

To reproduce the build in an isolated worktree, mount that worktree at the
same absolute path and mount its parent repository's `.git` read-only at the
path named by the worktree's `.git` file. For example, with `WORKTREE` and
`PARENT_GIT` set to those absolute paths:

```sh
mkdir -p "$WORKTREE/.tmp"
docker run --rm --platform linux/amd64 \
  -v "$WORKTREE:$WORKTREE" -v "$PARENT_GIT:$PARENT_GIT:ro" \
  -w "$WORKTREE" -e TMPDIR="$WORKTREE/.tmp" \
  -e DEBIAN_FRONTEND=noninteractive \
  ubuntu@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 \
  sh -ec 'apt-get update -qq
    apt-get install -y build-essential curl binutils ca-certificates openssl git
    git config --global --add safe.directory "$PWD"
    ./scripts/package-ubuntu2404-amd64.sh'
sha256sum dist/tls-test-ubuntu-24.04-amd64.tar.gz
```

In a separate fresh Ubuntu container, the archive was extracted and its
launcher ran with Ubuntu CA package `20261130ubuntu0.24.04.1`, system
OpenSSL `3.0.13-0ubuntu3.18`, and libc `2.39-0ubuntu8.13`. Diagnostics
reported the private 3.5.10 libraries (libssl build ID
`869d588b8fd7f902e945d497a91859c71bb29a44`, libcrypto build ID
`a83ba8bb32a4438440ba8030c8c0d7a50f169452`), 112 trusted certificates,
default and legacy-provider checks and the signature-name self-test.
The packaged `--image-check-ca` fixture was appended to a copy of the
container CA bundle, passed through `SSL_CERT_FILE` with an empty
`SSL_CERT_DIR`, and `--image-check` passed both backends' verified HTTPS,
custom trust and untrusted cases. Its in-process Go peer observed OpenSSL
versions `0304,0303`, TLS 1.3 and `rsa_pss_rsae_sha256`; discovery did not
send HTTP. This peer is not independent and this is not default unmodified
system trust. The commands, after installing `ca-certificates openssl` in the
fresh container and mounting the worktree, were:

```sh
mkdir -p .tmp/ubuntu-clean/extract .tmp/ubuntu-clean/empty
tar -xzf dist/tls-test-ubuntu-24.04-amd64.tar.gz -C .tmp/ubuntu-clean/extract
app="$PWD/.tmp/ubuntu-clean/extract/dist/tls-test-ubuntu-24.04-amd64/tls-test"
"$app" --openssl-diagnostics
"$app" --image-check-ca > .tmp/ubuntu-clean/fixture.pem
cat /etc/ssl/certs/ca-certificates.crt .tmp/ubuntu-clean/fixture.pem \
  > .tmp/ubuntu-clean/bundle.pem
SSL_CERT_FILE="$PWD/.tmp/ubuntu-clean/bundle.pem" \
  SSL_CERT_DIR="$PWD/.tmp/ubuntu-clean/empty" "$app" --image-check
```

With the same bundle and empty directory in another Ubuntu container with
networking disabled, an explicit `OPENSSL_CONF` activating the default and
legacy providers and setting `system_default.MinProtocol = TLSv1.3` made the
packaged executable's controlled peer observe only OpenSSL version `0304`;
both backends' HTTPS and the OpenSSL discovery checks passed. Setting
`OPENSSL_MODULES` to an empty directory under that policy made diagnostics
fail with `cannot load configured OpenSSL provider: legacy; no fallback to
Go`. The policy file and command were:

```sh
cat > .tmp/ubuntu-clean/strict.cnf <<'EOF'
config_diagnostics = 1
openssl_conf = init
[init]
providers = providers
ssl_conf = ssl
[providers]
default = default_provider
legacy = legacy_provider
[default_provider]
activate = 1
[legacy_provider]
activate = 1
[ssl]
system_default = policy
[policy]
MinProtocol = TLSv1.3
EOF
mkdir -p .tmp/ubuntu-clean/no-modules
OPENSSL_CONF="$PWD/.tmp/ubuntu-clean/strict.cnf" \
  SSL_CERT_FILE="$PWD/.tmp/ubuntu-clean/bundle.pem" \
  SSL_CERT_DIR="$PWD/.tmp/ubuntu-clean/empty" "$app" --image-check
OPENSSL_CONF="$PWD/.tmp/ubuntu-clean/strict.cnf" \
  OPENSSL_MODULES="$PWD/.tmp/ubuntu-clean/no-modules" \
  SSL_CERT_FILE="$PWD/.tmp/ubuntu-clean/bundle.pem" \
  SSL_CERT_DIR="$PWD/.tmp/ubuntu-clean/empty" "$app" --openssl-diagnostics
```

The extracted launcher was also run **on the Debian host**, using a tmux
terminal and a separate loopback `openssl s_server` 3.5.10 process, with a
short-lived P-256 self-signed CA/server certificate for `localhost` and
`127.0.0.1`. The process-wide `SSL_CERT_FILE` pointed to that certificate
and `SSL_CERT_DIR` to an empty directory; no system trust was modified. A
readiness `curl` preceded the application tests. Both backends reported
verified HTTP/1.1 200, TLS 1.3 and `X25519MLKEM768`. Go reported
`TLS_AES_128_GCM_SHA256`; OpenSSL reported `TLS_AES_256_GCM_SHA384`.
The peer's `-msg -state` trace showed separate ServerHello cipher IDs
`1301` and `1302` respectively, selected version `0304`, group `11ec`,
and `ALPN protocols selected: http/1.1`. This is a narrow independent-peer
smoke check, not Ubuntu-native or complete offer, trust, discovery or TUI
evidence. The peer was started with the fixture commands in the evidence
procedure above, substituting port `18467`; in the TUI the URL was entered,
Start activated, then Backend changed explicitly and Start activated again.

### Source and guard checks

On the Debian host, both commands passed (the verbose HTTPS test run also
showed independent-peer tests skipped without their fixture variables):

```sh
TMPDIR="$PWD/.tmp" go test -mod=readonly -count=1 ./...
TMPDIR="$PWD/.tmp" CGO_ENABLED=1 go test -mod=readonly -tags openssl -count=1 ./...
./scripts/test-arm64-image-guard.sh
```

In separate controlled **source-client** tests, pinned independent
OpenSSL 3.4.0/OQS provider 0.8.0 peers negotiated verified
`X25519MLKEM768` and `MLKEM1024` with ECDSA certificates. A separate
Rustls 0.23.49/AWS-LC 1.20.0 peer completed verified ML-DSA-65 certificate
authentication over TLS 1.3/X25519; OpenSSL/OQS also verified the generated
chain. The reproducible peer images, fixture setup and test names are in
`scripts/interop-test.sh`. These tests did not use the packaged executable.
On this x86-64 host the Ubuntu native-host packager, ARM64 builder,
diagnostics and validator correctly refused; ARM64 emulation was not used.

Remaining blockers include the complete per-backend artifact matrix on a
native Ubuntu 24.04 host, an Omarchy release recipe and native target run,
and an ARM64 image build and complete validation on a native ARM64 host
and daemon. In particular, the independent PQ peers have not been tested
against the packaged TUI on those targets, nor have the required offer,
failure, limits, policy and export subcases all been observed there.
Issue #67 remains open; revisit packaging/backend strategy if compatibility
cannot be established rather than weakening a guard or falling back.
