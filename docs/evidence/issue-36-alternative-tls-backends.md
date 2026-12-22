# Issue #36: alternative TLS backends

**Research date:** 2026-12-21. **Repository base:** `4f4917caebc86e7e6f45284044584afbba5dbbe9`.
Scope is functional reporting, configuration, integration and interoperability;
this is not an implementation, benchmark, security assessment or backend decision.
The sources below are API declarations, maintainer documentation, release notes
and existing project evidence, not newly executed interoperability tests.

## Context and decision summary

The existing Go client uses an HTTP transport, trust configuration, ALPN,
cancellation and bounded response handling; it reports the negotiated group but
marks the handshake signature unavailable. A replacement must preserve these
behaviors, including HTTP/2, not merely complete a TLS handshake
([client](../../internal/httpscheck/service.go)). Discovery uses new handshakes
with at most 32 attempts, 30 seconds overall and five seconds per attempt; it
distinguishes rejection, inconclusive outcomes and local limitations
([discovery](../../internal/httpscheck/discovery.go)). Configuration preserves
blank/default values and rejects unknown fields
([configuration](../../internal/testconfig/config.go)). The current Linux
amd64 and arm64 release builds explicitly disable CGO
([build script](../../scripts/build.sh)); a native backend therefore changes
the toolchain and packaging model.

**Recommendation for planning, not selection:** prototype GnuTLS first for
its observation and priority APIs, and compare wolfSSL if its licensing is
acceptable. s2n-tls policies are a poor fit for arbitrary independent
discovery probes; Rustls is promising but the inspected C interface does not
establish all required per-probe controls or signature reporting. All four
need architecture-specific builds and interoperability tests before adoption.
Exact TLS 1.2/1.3 singleton selection, signature semantics, behavior after
verification failures, and HTTP integration remain open.

## GnuTLS

**Inspected version:** maintainer commit
[`09b0893`](https://github.com/gnutls/gnutls/tree/09b0893e9c4c459168a6b05f926e4fc00280311d);
its release history identifies 3.8.14. The C API exposes negotiated protocol,
suite, group and server-side handshake signature via
`gnutls_protocol_get_version`, `gnutls_ciphersuite_get`, `gnutls_group_get`
and `gnutls_sign_algorithm_get`; X.509 APIs expose a certificate public-key
algorithm and bit count. The priority interface controls protocol, group,
signature and cipher categories. This does **not** establish exact singleton
suite selection across both TLS versions or all failure-path semantics; test
them with real peers.
([handshake getters](https://github.com/gnutls/gnutls/blob/09b0893e9c4c459168a6b05f926e4fc00280311d/lib/includes/gnutls/gnutls.h.in#L1355-L1378),
[priorities, suite and protocol](https://github.com/gnutls/gnutls/blob/09b0893e9c4c459168a6b05f926e4fc00280311d/lib/includes/gnutls/gnutls.h.in#L1791-L1851),
[certificate key](https://github.com/gnutls/gnutls/blob/09b0893e9c4c459168a6b05f926e4fc00280311d/lib/includes/gnutls/x509.h#L421-L424)).

The release history describes experimental TLS 1.3 X25519MLKEM768 and
SecP256r1MLKEM768, later SecP384r1MLKEM1024, and a transition to leancrypto
for PQ functionality. Those notes describe MLKEM1024 being offered as a
hybrid, not as evidence of this application's pure MLKEM1024 parity. Feature
availability depends on the actual build
([release history](https://github.com/gnutls/gnutls/blob/09b0893e9c4c459168a6b05f926e4fc00280311d/NEWS#L484-L550)).
The maintainer lists native dependencies including Nettle and p11-kit
([build requirements](https://github.com/gnutls/gnutls/blob/09b0893e9c4c459168a6b05f926e4fc00280311d/README.md#L21-L41)).
A Go integration would need a C binding and a Linux amd64/arm64
cross-toolchain or packaged native libraries; package versions and optional
leancrypto support on each target are unverified.

## wolfSSL

**Inspected version:** [5.9.6](https://github.com/wolfSSL/wolfssl/tree/v5.9.6-stable).
Its headers declare suite and group selection, version bounds, negotiated
group retrieval, peer-signature getters and signature-list setters. Several
interfaces depend on build options such as `OPENSSL_EXTRA`, TLS 1.3 or group
features; the exact handshake-signature scheme returned in each protocol
version requires validation. Certificate algorithm/size reporting via the
selected X.509 interface and TLS 1.2/1.3 suite singleton behavior also need
verification
([signature APIs](https://github.com/wolfSSL/wolfssl/blob/v5.9.6-stable/wolfssl/ssl.h#L1455-L1475),
[groups](https://github.com/wolfSSL/wolfssl/blob/v5.9.6-stable/wolfssl/ssl.h#L1500-L1545),
[version bounds](https://github.com/wolfSSL/wolfssl/blob/v5.9.6-stable/wolfssl/ssl.h#L5797-L5810)).

The header names pure ML-KEM and X25519MLKEM768, SecP256r1MLKEM768 and
SecP384r1MLKEM1024 hybrids, but an enum declaration does not prove a feature
is compiled in or interoperable with this Go client. The build configuration
recognizes x86-64 and AArch64; the exact Linux packages and cross-builds
remain untested
([group identifiers](https://github.com/wolfSSL/wolfssl/blob/v5.9.6-stable/wolfssl/ssl.h#L5235-L5247),
[architectures](https://github.com/wolfSSL/wolfssl/blob/v5.9.6-stable/configure.ac#L1199-L1209)).
Integration requires a C ABI and explicit feature selection. The owner offers
GPLv3 or a commercial license; legal review is needed for this project's
distribution model ([licensing](https://github.com/wolfSSL/wolfssl/blob/v5.9.6-stable/LICENSING#L1-L35)).

## s2n-tls

**Inspected version:** [1.7.16](https://github.com/aws/s2n-tls/tree/v1.7.16).
The C APIs expose negotiated version, cipher, group and a human-readable
handshake signature. The latter explicitly reports `none` when the handshake
has no server signature, for example on some resumed or RSA key-exchange
handshakes; it is not the certificate signature algorithm. Certificate key
algorithm and size reporting through the integration remains to be verified
([signature semantics](https://github.com/aws/s2n-tls/blob/v1.7.16/api/s2n.h#L2832-L2868),
[group](https://github.com/aws/s2n-tls/blob/v1.7.16/api/s2n.h#L3496-L3508),
[version and cipher](https://github.com/aws/s2n-tls/blob/v1.7.16/api/s2n.h#L3280-L3302)).

Configuration is mainly through named policies coupling protocol, suite,
group and signature preferences. The owner says individual suite or protocol
preference ordering is not exposed; independently forcing one exact value in
each category is therefore not established, limiting bounded discovery
([policy API](https://github.com/aws/s2n-tls/blob/v1.7.16/api/s2n.h#L1118-L1124),
[policy documentation](https://github.com/aws/s2n-tls/blob/v1.7.16/docs/usage-guide/topics/ch06-security-policies.md#L58-L74)).
The `default_pq` policy includes three hybrids; `cnsa_2` includes pure
MLKEM1024. PQ key exchange requires AWS-LC rather than OpenSSL libcrypto
([policy matrix](https://github.com/aws/s2n-tls/blob/v1.7.16/docs/usage-guide/topics/ch16-post-quantum.md#L36-L55),
[build requirements](https://github.com/aws/s2n-tls/blob/v1.7.16/docs/BUILD.md#L130-L148)).
It uses a C ABI and selected libcrypto and supports static and shared builds.
Verify native dependencies, cross-builds and runtime behavior on both Linux
architectures; no package availability or interoperability is asserted here.

## Rustls and rustls-ffi

**Inspected versions:** [Rustls 0.23.49](https://github.com/rustls/rustls/tree/v/0.23.49)
and [rustls-ffi 0.15.8](https://github.com/rustls/rustls-ffi/tree/v0.15.8).
Rustls exposes negotiated protocol, suite, group, ALPN and peer certificates;
a resumed TLS 1.2 handshake may lack a negotiated group. Its Rust
`CryptoProvider` has configurable suite and group lists and verification
algorithms
([observation](https://github.com/rustls/rustls/blob/v/0.23.49/rustls/src/common_state.rs#L143-L182),
[provider controls](https://github.com/rustls/rustls/blob/v/0.23.49/rustls/src/crypto/mod.rs#L186-L212)).
The inspected C interface exposes version, suite and group observations,
version selection and suite configuration, but did not establish an individual
group setter, signature setter or negotiated handshake-signature getter; these
are unverified gaps, not proof no workaround exists. It exposes certificate
bytes for separate parsing
([observations](https://github.com/rustls/rustls-ffi/blob/v0.15.8/librustls/src/rustls.h#L1991-L2006),
[negotiation](https://github.com/rustls/rustls-ffi/blob/v0.15.8/librustls/src/rustls.h#L2031-L2084),
[configuration](https://github.com/rustls/rustls-ffi/blob/v0.15.8/librustls/src/rustls.h#L1458-L1481),
[provider builder](https://github.com/rustls/rustls-ffi/blob/v0.15.8/librustls/src/rustls.h#L2193-L2217)).

The AWS-LC provider lists X25519MLKEM768 by default, with additional hybrids
and pure ML-KEM groups available
([provider groups](https://github.com/rustls/rustls/blob/v/0.23.49/rustls/src/crypto/aws_lc_rs/mod.rs#L241-L272)).
The project has recorded a successful Go client to Rustls server TLS 1.3
ML-DSA handshake; this does not establish that a Rustls *client* meets the
reverse-direction requirements
([existing evidence](issue-14-pqc-interoperability.md)).

Integration needs a Rust/C toolchain or custom Rust adapter and explicit trust
root loading. The FFI project recommends static linking because it does not
guarantee ABI stability. AWS-LC documents GNU and musl Linux targets for both
x86-64 and AArch64, but this application's cross-build and available distro
packages are untested
([build](https://github.com/rustls/rustls-ffi/blob/v0.15.8/README.md#L22-L34),
[ABI](https://github.com/rustls/rustls-ffi/blob/v0.15.8/README.md#L163-L170),
[trust roots](https://github.com/rustls/rustls-ffi/blob/v0.15.8/README.md#L435-L448),
[targets](https://github.com/aws/aws-lc-rs/blob/main/aws-lc-sys/README.md#L55-L68)).

## Required follow-up and interpretation

* Prototype independently restricted versions, suites, groups and handshake
  signatures for TLS 1.2 and 1.3; measure actual server interoperability,
  pure/hybrid PQ cases, certificate parsing, and behavior on verification
  failure. Source declarations are not evidence that distribution builds
  enable every feature.
* Verify SNI, ALPN/HTTP/2, trust roots, timeouts, cancellation, bounded reads,
  static/dynamic dependencies and repeatable Linux amd64 and arm64 builds.
  Preserve existing configurations and secure defaults; legacy options should
  be explicitly opted into.
* A group name does not necessarily have one meaningful key size, especially
  for hybrids. Report named components and separately sourced sizes where
  applicable; do not substitute certificate-key or cipher-key size.
* Represent unavailable, not applicable and not attempted separately.
  An individual negotiated connection is an observation; bounded probes and
  failures are not a complete server capability inventory.
