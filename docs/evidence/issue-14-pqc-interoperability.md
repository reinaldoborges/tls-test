# Issue #14: PQC interoperability evidence

**Initial run:** 2026-12-16 04:55 UTC

**Base:** `integration/issue-9` at `e239023b8c5e08ea070b22889b20bc866cca097a`

**Peer:** `openquantumsafe/oqs-ossl3:interop@sha256:20d2693d0fe51d4c4528cc07a7d8c94aa12c71dd75aa627bbb56de1575b9a3b4`

**Runner:** Docker 29.10.0; `golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f` (`go1.27.5`)

**Peer versions:** OpenSSL 3.4.0; OQS Provider 0.8.0 (`ec1e843`); liboqs 0.12.0. The provider reported active.

## Repeat the controlled checks

On a Linux host with Docker, run:

```sh
./scripts/interop-test.sh
```

The script pins all images by digest, uses only loopback-published local
containers, restricts each TLS 1.3 test to one group, checks the negotiated
group from the Go client's `tls.ConnectionState`, and removes its generated
certificates and containers on exit. Exit status `2` means the ML-DSA
authentication gate remains blocked; exit status `0` means all controlled
checks passed.

## Results

| Check | Result | Observed parameters |
|---|---|---|
| Independent OpenSSL peer, hybrid exchange | **Passed** | TLS 1.3; actual group `X25519MLKEM768`; Go classified `hybrid`; peer certificate `ECDSA (P-256)`; Go certificate verification `succeeded`. |
| Independent OpenSSL peer, pure ML-KEM | **Passed** | TLS 1.3; actual group `MLKEM1024` (OpenSSL group name `mlkem1024`); Go classified `pure-PQC`; peer certificate `ECDSA (P-256)`; Go certificate verification `succeeded`. |
| Pure ML-DSA-65 chain, Go X.509 validation | **Passed separately** | Go generated an ML-DSA-65 root and server leaf; leaf public key and root public key are ML-DSA, leaf signature is ML-DSA-65, SAN `localhost`, server-auth EKU; `x509.Certificate.Verify` returned a two-certificate chain. |
| Same ML-DSA chain, OpenSSL OQS-provider validation | **Passed separately** | OpenSSL output: `leaf.pem: OK`. |
| Initial OpenSSL 3.4/OQS 0.8 TLS server attempt | **Blocked** | `openssl s_server` could not load the Go-generated PKCS#8 ML-DSA private key: `Could not find server certificate private key ... unsupported`. No end-to-end TLS authentication success was demonstrated. |
| Rustls ML-DSA TLS authentication | **Passed** | TLS 1.3; actual group `X25519`; independently implemented Rustls 0.23.49 server using AWS-LC 1.20.0; Go 1.27.5 client trusted the Go-generated ML-DSA-65 root and verified the pure ML-DSA leaf-to-root chain. |

The successful exchange tests use an ECDSA server certificate intentionally,
so they isolate key exchange from certificate authentication. Standalone
chain validation is separate from TLS authentication; the Rustls result below
records the end-to-end trusted handshake.

Selected output from the initial runner, before the Rustls authentication peer
was added:

```text
OpenSSL 3.4.0 22 Oct 2024 (Library: OpenSSL 3.4.0 22 Oct 2024)
OQS Provider v.0.8.0 (ec1e843) based on liboqs v.0.12.0
TLS=TLS 1.3 negotiated_group=X25519MLKEM768 exchange_class=hybrid peer_certificate_key=ECDSA (P-256) verification=succeeded
TLS=TLS 1.3 negotiated_group=MLKEM1024 exchange_class=pure-PQC peer_certificate_key=ECDSA (P-256) verification=succeeded
Go X.509 validation=succeeded leaf_key=ML-DSA leaf_signature=ML-DSA-65 root_key=ML-DSA chain_length=2
leaf.pem: OK
Could not find server certificate private key from /interop/leaf.key
error:1608010C:STORE routines:ossl_store_handle_load_result:unsupported
RELEASE GATE BLOCKED: end-to-end TLS authentication using the ML-DSA certificate did not succeed.
interop_exit_status=2
```

## Native OpenSSL ML-DSA TLS-authentication follow-up

**Run:** 2026-12-16 05:32 UTC

**OpenSSL peer:** multi-arch image
`openquantumsafe/oqs-ossl3:latest@sha256:fbb6e06842a2ba2bce0721ebb5ffe62c909ce8443382fd9a102c8381b2d1b3f7`,
amd64 child
`sha256:b003be4d81f141c26c2e6e2ad93072435ce58e760b38754b1aa008f98c92645d`.
OpenSSL 3.6.0; OQS Provider 0.11.0 / liboqs 0.15.0 were present in the image.
For key generation and the TLS server, `OPENSSL_CONF=/dev/null` disabled the
OQS-provider config so native OpenSSL's default provider handled ML-DSA.

The pinned runner generated a native ML-DSA-65 root and server leaf, confirmed
the leaf chain with `openssl verify`, and started `s_server` with TLS 1.3,
classical group `X25519`, and `-sigalgs mldsa65`. The Go 1.27.5 client was
configured to trust the generated root. The handshake **failed before the
client verified the presented chain**:

```text
independent OpenSSL ML-DSA TLS authentication failed: stage=TLS error=remote error: tls: handshake failure
...
error:0A000076:SSL routines:tls_choose_sigalg:no suitable signature algorithm:ssl/t1_lib.c:4656:
```

OpenSSL `-trace` showed the Go ClientHello advertised `mldsa44`, `mldsa65`, and
`mldsa87` in `signature_algorithms`; its separate
`signature_algorithms_cert` extension did not list those ML-DSA schemes. The
server nevertheless failed while selecting a signature algorithm, before
completing the handshake. This is the precise observed failure; the trace alone
does not establish which extension or implementation limitation is causal.

The task request also reported an earlier direct Go-to-peer failure with
`tls_choose_sigalg:no suitable signature algorithm`. The native OpenSSL
follow-up now reaches the handshake, but likewise does not pass authentication.

## Rustls ML-DSA TLS-authentication follow-up

**Focused probe:** 2026-12-16 05:48 UTC
**Full runner:** 2026-12-16 05:57 UTC
**Peer:** Rustls 0.23.49 with AWS-LC `aws-lc-rs` 1.20.0, built using
`rust:1.86-bookworm@sha256:300ec56abce8cc9448ddea2172747d048ed902a3090e6b57babb2bf19f754081`
(`rustc 1.86.0 (05f9846f8 2025-03-31)`). Rust dependencies are locked in
`scripts/rustls-peer/Cargo.lock`. The peer uses the AWS-LC Rustls provider,
TLS 1.3 only, and the X25519 key-exchange group only.

The Go 1.27.5 test generated a pure ML-DSA-65 root and server leaf. Rustls
loaded the Go-exported PKCS#8 leaf key. The Go application client trusted only
the generated root and completed the handshake, verifying the chain:

```text
READY rustls=0.23.49 aws-lc-rs=1.20.0 TLS=1.3 group=X25519
TLS_MLDSA_authentication=succeeded TLS=TLS 1.3 group=X25519 peer_key=ML-DSA peer_signature=ML-DSA-65 root_key=ML-DSA verified_chain_length=2
TLS handshake and HTTP response succeeded
```

The runner retains the pinned OpenSSL 3.4/OQS peer for the two key-exchange
probes and independent OpenSSL chain validation. Rustls is used for the
separate end-to-end ML-DSA certificate-authentication gate.

Selected output from the full runner:

```text
TLS=TLS 1.3 negotiated_group=X25519MLKEM768 exchange_class=hybrid peer_certificate_key=ECDSA (P-256) verification=succeeded
TLS=TLS 1.3 negotiated_group=MLKEM1024 exchange_class=pure-PQC peer_certificate_key=ECDSA (P-256) verification=succeeded
Go X.509 validation=succeeded leaf_key=ML-DSA leaf_signature=ML-DSA-65 root_key=ML-DSA chain_length=2
leaf.pem: OK
TLS_MLDSA_authentication=succeeded TLS=TLS 1.3 group=X25519 peer_key=ML-DSA peer_signature=ML-DSA-65 root_key=ML-DSA verified_chain_length=2
TLS handshake and HTTP response succeeded
RELEASE GATE PASSED: independent PQC exchange and ML-DSA TLS authentication succeeded.
```

## Release decision

The controlled runner demonstrated both independent-peer key exchanges with
their negotiated groups observed, separate Go/OpenSSL validation of a pure
ML-DSA chain, and a trusted TLS 1.3 handshake with an independently implemented
Rustls peer presenting that pure ML-DSA chain. The earlier OpenSSL 3.6
`tls_choose_sigalg:no suitable signature algorithm` result remains a recorded
failed approach; it is superseded for the release gate by the successful
Rustls handshake. The tested acceptance gate is now satisfied; issue #14
evidence is ready for review/closure, subject to the issue owner's decision.

No third-party live TLS endpoint was contacted. On cold caches the runner
fetches only the pinned container images and locked Cargo dependencies.

## References

- [OpenSSL `s_server`](https://docs.openssl.org/3.5/man1/openssl-s_server/)
- [OpenSSL curve/group configuration](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
- [OQS Provider usage](https://github.com/open-quantum-safe/oqs-provider/blob/main/USAGE.md)
- [OQS Provider algorithms](https://github.com/open-quantum-safe/oqs-provider/blob/main/ALGORITHMS.md)
