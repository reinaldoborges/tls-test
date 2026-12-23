# Issue #51: Ubuntu private OpenSSL packaging

**Status: implementation and reproducible checks are scripted; release is not
verified.** No package was built or exercised on a native Ubuntu 24.04 host.
A disposable Ubuntu 24.04 container was used only to inspect the distro's
OpenSSL configuration/trust symlinks; this is not package or runtime
compatibility evidence. Do not treat the scripted checks or Debian-host test
results as native Ubuntu compatibility evidence. The target artifact remains
blocked until the checks below pass against the release candidate on Ubuntu
24.04 AMD64.

## Implementation-time checks

The host was Debian 13 AMD64, not Ubuntu 24.04. A local OpenSSL 3.5.10 shared
build was compiled from the pinned source with the package configuration,
installed under the worktree's ignored `.tmp/`, and used to compile and run
the native OpenSSL tests. The package checker passed against a hand-assembled
local bundle on that host. This exercised the archive-check logic, private
library loading and diagnostics, default and custom CA loading, default plus
legacy provider loading with a TLS 1.3 minimum, unavailable-provider refusal,
and system-library interposition refusal. It is not Ubuntu packaging or
coexistence evidence. A disposable `ubuntu:24.04` container with the Ubuntu
OpenSSL and CA packages showed `OPENSSLDIR: "/usr/lib/ssl"` and the distro's
`cert.pem`, `certs`, and `openssl.cnf` links into `/etc/ssl`; no package was
built or run there. The native package script correctly refused to run on the
Debian host.

`./scripts/test.sh` passed. The full `CGO_ENABLED=1 go test -count=1 -tags
openssl ./...` suite passed against the pinned OpenSSL 3.5.10 source build and
matching headers/providers. The package checker passed against a hand-assembled
local bundle using the pinned Go 1.27.5 archive. These checks do not replace
Ubuntu target validation.

## Pinned package inputs

The package builder targets OpenSSL 3.5.10, released 2026-12-01. It downloads
the upstream source archive and verifies SHA-256
`809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03`.
The Go 1.27.5 Linux AMD64 toolchain archive is pinned to SHA-256
`174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91`.
The shared libraries and upstream `legacy` provider are built from the same
source; the default provider is built into libcrypto. The build disables
zlib/zstd and includes no third-party provider. The archive records the source
URL and digest, configuration, compiler/build tools and pinned Go toolchain,
and includes the upstream OpenSSL license and an archive checksum. The Go
toolchain is a checksum-pinned official Linux AMD64 archive and is run on the
Ubuntu build host so cgo links against the target libc rather than a different
container libc. This records inputs for repeat runs; it is not a claim that
different build hosts produce byte-identical archives.

Build only on a native Ubuntu 24.04 AMD64 host:

```sh
./scripts/package-ubuntu2404-amd64.sh
```

The resulting `dist/tls-test-ubuntu-24.04-amd64.tar.gz` and `.sha256` file are
ignored build artifacts. Re-run the package check independently with:

```sh
./scripts/check-ubuntu-private-openssl.sh \
  dist/tls-test-ubuntu-24.04-amd64.tar.gz
```

The check verifies the archive checksum and local recursive `DT_RPATH`, checks
that libssl/libcrypto resolve from the archive, runs the app's no-network
runtime diagnostics, checks the legacy provider module's dependency against
private libcrypto, activates that provider under a TLS 1.3 minimum policy,
checks a custom CA-file override, tests fail-closed behavior for an unavailable
configured provider and deliberately preloaded same-SONAME system libraries,
and confirms the system `openssl` utility's version is unchanged. The
interposition case is required to fail safely before network access; it does
not claim that arbitrary applications can load both OpenSSL ABIs in one
process.

## Runtime and policy behavior

The archive uses private `libssl.so.3` and `libcrypto.so.3` without installing
or replacing system libraries, running `ldconfig`, or setting global loader,
trust, or provider configuration. Launch the app through the archive's
`tls-test` wrapper. Its ELF `DT_RPATH` resolves the matching pair from the
archive, while `TLS_TEST_PRIVATE_OPENSSL_DIR` makes the runtime identity check
refuse a different loaded directory. Diagnostics report the loaded library
paths and ELF build IDs, OpenSSL runtime version, default-provider availability,
legacy-provider load self-test, configured TLS bounds, loaded trust
certificates, and the controlled 3.5 peer-signature-name API self-test result.
`--openssl-diagnostics` performs no network requests.

OpenSSL's compiled trust/configuration directory is Ubuntu's `/usr/lib/ssl`,
whose standard config and trust links target `/etc/ssl`. This matches Ubuntu's
packaged OpenSSL defaults; the release checker verifies system trust loads
without environment overrides. The wrapper sets `OPENSSL_MODULES` to its
private provider directory only when the caller has not supplied a non-empty
override; explicit non-empty
`OPENSSL_MODULES`, `OPENSSL_CONF`, `SSL_CERT_FILE`, and `SSL_CERT_DIR` values
remain process-local and are not modified.
The package check exercises the default configuration, the bundled legacy
provider under an explicit restrictive minimum-version policy, and a
custom-CA-file override. A configured provider that is unavailable causes a
clear local failure; the package does not install or activate third-party or
FIPS providers. The backend supports only the built-in default and OpenSSL
legacy providers, simple activation, and a bounded policy subset; other
configured providers or unverifiable settings are refused, not replaced.
See [issue #53](issue-53-omarchy.md) for the current configuration gate.
The package checker must be rerun against the exact integrated candidate; the
earlier hand-assembled result predates that gate. The package does not claim
FIPS support or compatibility with every host OpenSSL policy.

The project must publish refreshed archives as maintained OpenSSL 3.5 LTS
patches are released; users install updated archives. System package-manager
updates do not update this private copy. If a link-time dependency is missing,
the dynamic loader may prevent startup before app diagnostics are available;
verify the archive checksum and fully re-extract the bundle, and ensure the
standard Ubuntu `libc6` package/ELF loader is present. The OpenSSL libraries
and legacy module are bundled; do not install or replace system OpenSSL to
repair a damaged archive. Alternatively use an explicitly built Go-only
binary. The app never falls back between backends.

## Required native release evidence

Record the exact archive checksum, Ubuntu image/host and architecture, source
and application runtime identities, provider/configuration and trust state,
fixture commands, outcomes, and explicit skips. On Ubuntu 24.04 AMD64, the
release candidate still needs clean-install execution and controlled-peer
handshake verification for default and custom trust, default and restrictive
host policy/provider configuration, actual same-SONAME system-library
coexistence/interposition behavior, provider/dependency loading and the
signature-name API. Any failure or unverified required case blocks this
artifact; a path check, cross-build, Debian host, or container-only run does not
replace native release evidence.
