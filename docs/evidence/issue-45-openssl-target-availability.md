# Issue #45: OpenSSL target availability

**Research and package snapshots:** 2026-12-22 UTC. Package pages and rolling
repositories change; these are not promises about any particular installation.
Scope is functional availability and integration, not cryptographic analysis.
[#38](https://github.com/reinaldoborges/tls-test/issues/38) is background.

## Decision-relevant findings

| Target | Published distribution packages, x86-64/amd64 | Peer handshake-signature-name API |
|---|---|---|
| Ubuntu 24.04 LTS (Noble) | Ubuntu Main `libssl3t64` shared runtime and `libssl-dev` development files: **3.0.13-0ubuntu3.18** in updates/security. Proposed has .19 and is not the normal stable pocket. [Runtime history](https://launchpad.net/ubuntu/noble/amd64/libssl3t64), [development history](https://launchpad.net/ubuntu/noble/amd64/libssl-dev). | The published .18 **amd64 development header inspected below does not declare the 3.5 API**. A deployment cannot assume it can compile against that package. Runtime support for the new control was not tested; version alone does not disprove a vendor backport. |
| Arch / Omarchy | Arch Core lists [`openssl` **4.1.1-1**](https://archlinux.org/packages/core/x86_64/openssl/) and separate [`openssl-3` **3.5.10-1**](https://archlinux.org/packages/core/x86_64/openssl-3/), both published 2026-12-01. The latter is a system-managed 3.5 LTS option, not merely an AUR recipe. | Upstream [3.5](https://github.com/openssl/openssl/blob/openssl-3.5.0/include/openssl/ssl.h.in#L1484-L1491) and [4.1](https://github.com/openssl/openssl/blob/openssl-4.1.1/include/openssl/ssl.h.in#L1528-L1535) headers expose the API. Arch's 3.5/4.1 package versions and file lists are strong evidence of candidate availability, **not an inspection or compile/run test of the actual Arch headers and libraries**. Check the installed pair. |

The correct API is `SSL_get0_peer_signature_name`, **not**
`SSL_get0_peer_sigalg_name`. OpenSSL says it was introduced in 3.5 and returns
the IANA name used by the peer to sign the handshake, not the certificate's
signature algorithm. It returns 0 if no applicable signature is available or
it is called too early; copy the returned name before the SSL object's lifetime
ends. [OpenSSL 3.5 API documentation](https://docs.openssl.org/3.5/man3/SSL_get_peer_signature_nid/).
In the [3.5 header](https://github.com/openssl/openssl/blob/openssl-3.5.0/include/openssl/ssl.h.in#L1338-L1342)
it is a **macro** wrapping `SSL_ctrl` with a newer control number; searching
for an exported `SSL_get0_peer_signature_name` with `dlsym`/`nm` is not a
valid availability test. Both the compile-time header and the actual runtime's
control implementation must work. Shared SONAME alone does not establish that.

## Ubuntu system installation and observation

Ubuntu identifies 24.04 as an LTS release with standard maintenance through
May 2029; this is Ubuntu's distribution coverage, not an upstream OpenSSL
version upgrade guarantee. [Canonical release cycle](https://ubuntu.com/about/release-cycle).
Upstream says its 3.0 branch is no longer supported directly, while 3.5 LTS
is supported until 2030-04-08; upstream status does **not** establish whether
Canonical maintains patches for a specific package.
[OpenSSL release strategy, modified 2026-05-07](https://openssl-library.org/policies/releasestrat/).
Ubuntu's package revision can carry distribution changes without changing the
upstream-looking 3.0.13 number. Do not equate that number with patch or policy
state, assume a new feature was backported, or assume a private build inherits
Ubuntu's configured policy.

The [Main runtime](https://launchpad.net/ubuntu/noble/amd64/libssl3t64)
provides shared libssl/libcrypto, while
[`libssl-dev`](https://launchpad.net/ubuntu/noble/amd64/libssl-dev) contains
headers and development libraries. On a normal enabled Noble repository the
system-managed development route is `apt install libssl-dev` and the runtime
is `libssl3t64`; package candidates depend on configured pockets, updates,
architecture and pinning. This research does not establish that another
official Noble package provides a newer OpenSSL development ABI; the published
default package is not sufficient for this API.

For a reproducible **package-content check**, the official Ubuntu archive
[`libssl-dev_3.0.13-0ubuntu3.18_amd64.deb`](https://archive.ubuntu.com/ubuntu/pool/main/o/openssl/libssl-dev_3.0.13-0ubuntu3.18_amd64.deb)
was downloaded on 2026-12-22 (SHA-256
`a45c99ce55d665a421ad64762bd9d764c6036e0c88fe8355108522497989e74e`).
`dpkg-deb --fsys-tarfile ... | tar -xO
./usr/include/openssl/ssl.h` showed the older
`SSL_get_peer_signature_nid` macro but no
`SSL_get0_peer_signature_name` or `SSL_CTRL_GET_PEER_SIGNATURE_NAME`.
The matching
[`libssl3t64_3.0.13-0ubuntu3.18_amd64.deb`](https://archive.ubuntu.com/ubuntu/pool/main/o/openssl/libssl3t64_3.0.13-0ubuntu3.18_amd64.deb)
(SHA-256 `c2c941886904b537c1ce781eb0f6a4ff212c57daa699a1c721863693422049b9`)
was unpacked and contains `libssl.so.3` and `libcrypto.so.3`; its runtime
control behavior was **not** tested. These observations concern exactly those
packages, not .19, a patched machine, or future updates.

## Omarchy / Arch system installation

[Omarchy's manual](https://github.com/omacom/omarchy/blob/quattro/manual/17-other-packages.md)
says Omarchy is based on Arch, distinguishes official repositories from the
community AUR, and offers `omarchy pkg add` for official packages.
[Arch's own description](https://archlinux.org/about/) says it is x86-64 and
uses a rolling release, Pacman, and official Core/Extra repositories. Installed
versions and configured repositories can lag or differ: confirm with the
machine's Pacman database rather than treating this snapshot as Omarchy's
immutable release version.

The [4.1 `openssl` file list](https://archlinux.org/packages/core/x86_64/openssl/files/)
contains `/usr/include/openssl/ssl.h`, `/usr/lib/libssl.so.4`,
`libcrypto.so.4`, `pkgconfig` metadata and `legacy.so`. The separate
[3.5 `openssl-3` file list](https://archlinux.org/packages/core/x86_64/openssl-3/files/)
lists `/usr/include/openssl-3/openssl/ssl.h`,
`/usr/lib/libssl.so.3`, `libcrypto.so.3`, unversioned link names and pkg-config
files under `/usr/lib/openssl-3/`, and its own `legacy.so`. Thus Arch lists
**both development files and runtime** for 3.5, rather than only a compatibility
runtime. `pacman -S openssl-3` is the candidate installation path; explicitly
select its header, linker and pkg-config paths instead of accidentally building
against the default 4.1 files. Installation, parallel configuration, header
contents, ABI, runtime loading, and a working handshake were not verified on
an Omarchy/Arch machine. Do not infer provider activation or algorithm
availability merely from a library package or file list.

## Private distribution and coexistence

OpenSSL's [installation guide](https://github.com/openssl/openssl/blob/openssl-3.5.0/INSTALL.md)
documents shared builds and configurable `--prefix`, `--openssldir` and
`--libdir`. An application can distribute a separately built shared 3.5+ pair
under its own prefix (or package that pair in a container) without replacing
system files. A statically linked private build is another build option, but
static linkage alone does not make all dynamically loaded providers or
configuration/trust dependencies disappear. These are **design options, not
validated coexistence or a recommendation to overwrite distro libraries**.

* **Loader and ABI:** point the application at its own matching headers,
  libssl and libcrypto, and inspect its actual loaded objects. The
  [Linux dynamic-loader manual](https://github.com/mkerrisk/man-pages/blob/master/man8/ld.so.8)
  documents `DT_RPATH`/`DT_RUNPATH`, `$ORIGIN`, environment search paths,
  dependencies and secure-execution restrictions; RUNPATH is not a general
  recursive search path for every descendant. Do not use global `ldconfig`
  or global environment overrides as a substitute for application isolation.
  Both Ubuntu's 3.0 and private OpenSSL 3.x can have the same SONAME;
  another component already loaded in the same process, symbol interposition,
  or transitive dependency resolution can defeat a directory-only isolation
  assumption. A separate helper process or container is a possible isolation
  boundary; neither is proven here. OpenSSL promises API/ABI compatibility
  within a major version in the forward upgrade direction, not that a newer
  application's new API works on an older runtime; major 4 is a separate ABI.
  [OpenSSL version policy](https://openssl-library.org/policies/releasestrat/).
* **Providers and system policy:** [OpenSSL](https://docs.openssl.org/3.5/man7/ossl-guide-libraries-introduction/)
  distinguishes built-in and dynamically loaded providers and library
  contexts. Its default provider is built into libcrypto and normally
  auto-loads; if any explicit provider load is attempted, automatic default
  loading no longer applies. [Default provider](https://docs.openssl.org/3.5/man7/OSSL_PROVIDER-default/).
  `OPENSSL_CONF` and `OPENSSL_MODULES` affect configuration and module paths
  ([environment documentation](https://docs.openssl.org/3.5/man7/openssl-env/));
  [provider APIs](https://docs.openssl.org/3.5/man3/OSSL_PROVIDER/) can set a
  context-specific module path. Bundle and validate any required external
  modules, matching their architecture and compatibility; a module file's
  presence does not prove that it loads or supplies a requested feature.
  A private configuration can differ from or bypass administrator/distro
  policy; explicitly decide and test policy behavior rather than claiming
  system equivalence or certification.
* **Trust and updates:** private OpenSSL's compiled-in defaults may not point
  at the OS trust store. [OpenSSL trust documentation](https://docs.openssl.org/3.5/man3/SSL_CTX_load_verify_locations/)
  documents explicit CA file/directory and environment overrides, and notes
  that a missing default location can still report success. Choose and test
  OS-managed trust integration or ship and update a CA bundle; enable peer
  and hostname verification explicitly ([hostname API](https://docs.openssl.org/3.5/man3/SSL_set1_host/)).
  A private library/provider bundle is not automatically updated by the
  distro package manager: its distributor must track upstream support and
  updates, rebuild, redistribute and verify each architecture, as well as
  maintain provenance, licensing and trust-store updates. Container image
  rebuilds and redeployments carry the same responsibility.

## Native Linux ARM64 container

Ubuntu publishes Noble arm64
[`libssl3t64`](https://launchpad.net/ubuntu/noble/arm64/libssl3t64) and
[`libssl-dev`](https://launchpad.net/ubuntu/noble/arm64/libssl-dev) at
3.0.13-0ubuntu3.18 in updates at this snapshot; an arm64 Noble base therefore
does not automatically solve the 3.5 API requirement. Official Arch describes
its distribution as x86-64, so its x86-64 packages are not evidence of an
official native ARM64 package.

For **native execution**, use a Linux ARM64 host/kernel and a `linux/arm64`
image containing the ARM64 application, matching ARM64 shared libraries,
loader, any required provider modules, configuration and trust material;
check their compatibility together. Docker explains that containers share the
host kernel and distinguishes native nodes, cross-compilation and emulation;
an emulated amd64 container is not a native ARM64 result.
[Docker multi-platform builds](https://docs.docker.com/build/building/multi-platform/).
For a Go/cgo integration, cross-compilation additionally needs cgo enabled and
a matching target C compiler, headers, libraries and sysroot, not merely
`GOARCH=arm64`; see [Go cgo documentation](https://pkg.go.dev/cmd/cgo).
An image index with both amd64 and arm64 variants can select the appropriate
image automatically. No native ARM64 build, published image or container
execution was performed here.

## Integration validation still required

On each supported target, record the installed package and exact header,
compile against the intended development files, and execute a handshake with
the exact loaded libssl/libcrypto pair. Check the returned signature name,
including the unavailable/failure case, actual providers and required
capabilities, certificate/hostname verification, and any local policy.
Check loader paths and same-process coexistence; exercise expected
distribution updates, private-bundle updates and trust changes. Repeat on a
native ARM64 runner. Package listings, upstream headers and this research
do not establish working application integration, provider configuration,
HTTP behavior, or interoperability.
