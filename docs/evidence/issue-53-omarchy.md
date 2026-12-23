# Issue #53: Omarchy OpenSSL release gate

**Status: BLOCKED. Do not publish an Omarchy archive.** No Omarchy clean
installation, Omarchy `openssl-3` headers, runtime, or provider configuration
was tested. The current backend is experimental and does not implement
application-configured custom trust. A packaging or
backend decision is required if the missing compatibility cannot be established;
the Go backend is not a substitute for this gate.

## Candidate system dependency and diagnostics

Omarchy is Arch-based. On the target, install the distribution-managed
`openssl-3` with `sudo pacman -S openssl-3`; do not replace `openssl` or
configure a global loader path. `pacman -Q openssl openssl-3`,
`pacman -Ql openssl-3`, and
`pacman -Qkk openssl-3` identify and check the installed package. The Arch
package file list observed on 2026-12-23 contains 3.5 headers under
`/usr/include/openssl-3`, linker names and pkg-config files under
`/usr/lib/openssl-3`, and `libssl.so.3` and `libcrypto.so.3` under `/usr/lib`.
The separate system `openssl` command may belong to a different major version;
its `openssl version` or provider list alone does not establish this backend's
runtime or provider identity. See the
[Arch package file list](https://archlinux.org/packages/core/x86_64/openssl-3/files/).

For **development investigation only**, with Go 1.27.5, a compiler, and the
matching installed package, an x86-64 native host can try:

```sh
export CGO_ENABLED=1
export CGO_CFLAGS="-I/usr/include/openssl-3"
export CGO_LDFLAGS="-L/usr/lib/openssl-3"
go test -mod=readonly -tags openssl ./internal/httpscheck
go build -mod=readonly -tags openssl -o tls-test-omarchy-candidate ./cmd/tls-test
readelf -d tls-test-omarchy-candidate | grep -E 'NEEDED|RPATH|RUNPATH'
ldd tls-test-omarchy-candidate
```

These are not a release recipe or sufficient validation. Record the exact
source commit, compiler and Go version, `pacman -Q` output, header/runtime
versions, loaded library paths and build IDs from discovery warnings, provider
configuration, trust material, and test results. Confirm the loaded files are
the `openssl-3` package's files. Later patch updates require revalidation: the
current backend requires an exact header/runtime version match.

The dynamic loader may fail before the UI starts if `libssl.so.3` or
`libcrypto.so.3` is absent or incompatible, even when Go was intended. Inspect
the diagnostic and `ldd` on a trusted executable and reinstall the correct
system package; do not fix it by changing system loader paths. A Go-only build
can be used separately. Once the program starts, an explicit Go selection does
not use OpenSSL and no automatic fallback is performed.

OpenSSL's normal configuration and provider settings must be preserved. The
backend parses a bounded snapshot of the default configuration path or
`OPENSSL_CONF`, and applies the supported subset in an isolated library
context. It refuses configurations it cannot verify: includes, pragmas,
escapes, environment expansion, providers other than the built-in default and
OpenSSL legacy providers, unsupported modules or TLS commands, and a
pre-existing global `system_default`. Only simple provider activation and
`MinProtocol`/`MaxProtocol` in `system_default` are supported. A changed file,
path or `OPENSSL_MODULES` requires a restart. Automatic OpenSSL
configuration loading is disabled within this process; host files and loader
settings are not changed. This does not claim support for other host policies.
Inspect `OPENSSL_CONF`, `OPENSSL_MODULES`, package ownership, and the actual
host's provider/configuration setup when diagnosing failures; do not silently
override them. `SSL_CERT_FILE` and `SSL_CERT_DIR` are OpenSSL trust overrides,
not the application's custom-trust implementation.

## Investigation evidence, 2026-12-23 UTC

* Source: `ecb34953f4b883c0d85a24d5b3ddf31bd4617a78`, Linux x86-64,
  Debian-based environment, not Omarchy. `openssl` and `libssl3t64` were
  `3.5.7-1~deb13u3+dhi1`; Go was `go1.27.5`. The missing matching
  development package was downloaded and extracted locally, not installed.
* A native test using these matching headers and system libraries reproduced
  the controlled TLS 1.3 signature-name check, `SSL_CERT_FILE` trust override,
  wrong-host rejection, and the TLS-1.3-only minimum policy in
  `TestOpenSSLDiscoveryUsesSystemTrust`. `TestOpenSSLInvalidProviderConfigurationFailsClosed`
  passed with `config_diagnostics = 1`. These are Debian results, not Omarchy
  or clean-install release evidence.
* A separate controlled discovery used an OpenSSL configuration with
  `openssl_conf = init`, `ssl_conf`, `system_default`, and
  `InvalidOption = invalid`, without `config_diagnostics = 1`. It reached the
  peer (`Attempted: 1`) instead of refusing the unverified policy. An attempted
  strict-initialization change did not correct this and was not retained.
  The subsequent policy-validation work rejects this case before networking;
  see the regression tests below.
* An Arch base container (`archlinux:base`, digest
  `sha256:ff915a70e9b20e35d4bd0b596df4d5955ad252c3df03b9fcc8f71890ea5ae334`)
  was started on x86-64, but its clean `pacman` install of `openssl-3`, a
  compiler and Go could not complete: the environment's network proxy returned
  HTTP 403 for Arch repository databases, including an HTTPS mirror. No
  `openssl-3` package or provider was tested there. A container would not by
  itself establish Omarchy host policy compatibility.

The failed installation used an HTTPS mirror with the environment's proxy and
CA bundle. The command below reproduces that **container-only** attempt when
the same network and proxy are available; it does not install anything on the
host. HTTP 403 or inaccessible repositories block validation, not TLS checks
to bypass or a reason to use an unverified substitute.

```sh
docker run --rm --network host \
  -e HTTP_PROXY -e HTTPS_PROXY -e http_proxy -e https_proxy -e NO_PROXY \
  -v /etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro \
  archlinux@sha256:ff915a70e9b20e35d4bd0b596df4d5955ad252c3df03b9fcc8f71890ea5ae334 \
  sh -c 'printf "Server = https://mirror.moson.org/arch/\$repo/os/\$arch\n" > /etc/pacman.d/mirrorlist
         pacman -Syu --noconfirm --needed openssl-3 base-devel go ca-certificates'
```

### Policy regression checks

On the Debian x86-64 environment above, the locally extracted matching
`libssl-dev` headers and system OpenSSL 3.5.7 were used, without installing or
replacing libraries. From a clean checkout, the same local setup and tests are:

```sh
mkdir -p .tmp
(cd .tmp && TMPDIR="$PWD" apt-get download 'libssl-dev=3.5.7-1~deb13u3+dhi1'
 dpkg-deb -x libssl-dev_*.deb ssl-dev
 ln -sf /usr/lib/x86_64-linux-gnu/libssl.so.3 ssl-dev/usr/lib/x86_64-linux-gnu/libssl.so.3
 ln -sf /usr/lib/x86_64-linux-gnu/libcrypto.so.3 ssl-dev/usr/lib/x86_64-linux-gnu/libcrypto.so.3)
TMPDIR="$PWD/.tmp" \
CGO_CFLAGS="-I$PWD/.tmp/ssl-dev/usr/include -I$PWD/.tmp/ssl-dev/usr/include/x86_64-linux-gnu" \
CGO_LDFLAGS="-L$PWD/.tmp/ssl-dev/usr/lib/x86_64-linux-gnu" \
CGO_ENABLED=1 go test -mod=readonly -tags openssl ./internal/httpscheck -count=1
```

The suite checks the supported default provider, trust override, restrictive
TLS 1.3 minimum and peer-signature-name behavior, and rejects invalid policy
without diagnostics, missing includes, a soft-loaded missing provider,
unsupported configuration, and a changed configuration before target
networking, for both discovery and HTTPS. It also checks diagnostics and
explicit Go operation. After integrating `e06d553`, a Debian-built diagnostic
using explicit default and legacy provider activation and `MinProtocol =
TLSv1.3` reported the TLS 1.3 minimum and passed the signature-name self-test.
The installed `openssl-provider-legacy` module and built-in default provider
both reported OpenSSL 3.5.7. These results validate neither Omarchy's package
nor an archive.

Before shipping, implement the remaining OpenSSL features and validate
the full #46/#43 matrix on a clean Omarchy host against
the exact archive, including both backends, system and custom trust, an
applicable restrictive host policy, invalid/unavailable providers and library
versions, and actual runtime/provider identity. Record package revisions,
commands, fixtures and results. Missing evidence remains a release failure.
