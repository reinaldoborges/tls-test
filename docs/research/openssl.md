# OpenSSL TLS integration: dated findings

**Scope:** API integration research and package/header observations dated
2026-12-22, primarily for OpenSSL 3.5. This summarizes inspected sources and
existing project evidence; it is not a backend choice, an implementation, or a
current-runtime guarantee. Source records are pinned in the
[research index](README.md#source-provenance).

## Observations and controls in the researched API

OpenSSL 3.5 documents APIs for negotiated protocol and cipher, group
observation, peer certificate/key data, and the peer's IANA handshake
signature name (`SSL_get0_peer_signature_name`, introduced in 3.5). The
signature-name call may have no value for an unsigned/incomplete handshake or
when called too early; it is not the certificate issuer's signature. Group
observations may be absent, and a resumed handshake can expose a prior group's
value. Certificate-present, peer-sent-chain, verified-chain, and verification
success are different facts.

The inspected configuration interfaces can set version bounds, TLS 1.2-and
earlier cipher lists, TLS 1.3 cipher suites, groups, and advertised signature
algorithms. A setter succeeding does not prove that every requested value was
accepted or negotiated: strings may ignore unknown items, local policy and
providers constrain choices, and actual negotiated values need checking.
OpenSSL's default verification mode is not equivalent to verified HTTPS; an
integration would need explicit trust, hostname/IP verification, SNI, ALPN,
and failure handling.

The research describes native OpenSSL 3.5 hybrid ML-KEM groups and ML-DSA
primitives. An EVP algorithm listing is not proof that a particular TLS
signature, certificate, provider configuration, or peer combination works.
OQS-provider functionality has separate dependencies and configuration and
must not be inferred from native OpenSSL support.

## Integration and packaging boundaries

The historical application path used Go `net/http`, trust handling, ALPN,
cancellation, bounded response retention, and direct bounded discovery. A
native libssl client would require an explicit C/cgo toolchain and lifecycle,
trust, HTTP/ALPN, error, timeout/cancellation, and packaging integration.
`libssl` availability alone does not provide equivalent HTTP/2 behavior.
An external `openssl s_client` helper also requires runtime compatibility and
structured-output, process-lifecycle, verification, and HTTP design; its
handshake is not metadata for a separate Go connection.

Availability observations in the 2026-12-22 snapshot:

- Ubuntu 24.04's inspected `libssl3t64` / `libssl-dev` package was
  `3.0.13-0ubuntu3.18`; the inspected amd64 development header did not declare
  the 3.5 signature-name API. Runtime backports were not ruled out by version
  alone.
- Arch package listings exposed candidate `openssl` 4.1 and separate
  `openssl-3` 3.5 packages. This was package/file-list evidence, not an
  installed Omarchy header, compile, runtime, or handshake test.
- Ubuntu ARM64 packages in the snapshot were also 3.0.13; no native ARM64
  build, image execution, or interoperability run was performed in that
  research.

These are dated package snapshots, not promises of current distro versions or
package behavior. See the pinned [target-availability record](README.md#source-provenance)
for private-library coexistence, target details, and validation gaps.

## Prototype and project evidence

The pinned [issue #91 exact-offer prototype](README.md#source-provenance)
compared parsed ClientHello fields from a libssl memory BIO with a separate
OpenSSL CLI connection to a loopback recording peer. The peer closed before a
TLS handshake completed. The probe did not run the application, validate
certificates, send HTTP, or prove exact behavior of the same application
connection. It is prototype observation, not production capability evidence.

The older [issue #14 record](../evidence/issue-14-pqc-interoperability.md)
contains an OpenSSL ML-DSA TLS attempt that failed and a separate successful
Rustls peer run; it does not establish a cause for the failure. The [issue #65
record](../evidence/issue-65-pqc-interoperability.md) records that the
historical OpenSSL backend rejected explicit PQ group/signature selections
before target networking. These observations refer to their tested revisions,
versions, and environments, not to an arbitrary OpenSSL installation.

Historical product and release evidence remains separate from this research:
the [TUI acceptance record](../evidence/issue-88-tui-acceptance.md) tested a
pre-pivot product revision, and the [release matrix](../evidence/issue-67-release-matrix.md)
still reports target gates blocked. See the [history](../history.md).

## Provenance

The [source provenance table](README.md#source-provenance) links the immutable
issue #38 integration research and issue #45 availability snapshot. No new
comparative research or distribution check was performed for this summary.
