# Issue #65: post-quantum interoperability evidence

**Run:** 2026-12-23

**Base:** `integration/spec-46` at `c6a900007e0f53877d9c0526b4f62e38c95af950`

**Host:** Linux x86_64; Go 1.27.5; Docker 29.10.0; local OpenSSL 3.5.10.

## Reproduce the controlled independent-peer checks

Run on Linux with Docker:

```sh
./scripts/interop-test.sh
```

The script pins the OpenSSL/OQS, Go, and Rust peer images by digest. It creates
short-lived local certificates and loopback-only peers, then removes the
containers and generated artifacts. No public TLS endpoint is contacted.

## Results

| Check | Result | Evidence |
|---|---|---|
| Go client to independent OpenSSL/OQS peer, hybrid key exchange | **Passed** | TLS 1.3; negotiated `X25519MLKEM768`; Go reported `hybrid`; the ECDSA peer certificate verified. |
| Go client to independent OpenSSL/OQS peer, pure key exchange | **Passed** | TLS 1.3; negotiated `MLKEM1024`; Go reported `pure-PQC`; the ECDSA peer certificate verified. |
| Separate pure ML-DSA-65 chain validation | **Passed** | Go generated and validated a two-certificate ML-DSA chain; OpenSSL with the OQS provider independently returned `leaf.pem: OK`. |
| Go client trusting independent Rustls/AWS-LC ML-DSA peer | **Passed** | TLS 1.3 over X25519; the Go client trusted the generated root and verified the ML-DSA-65 leaf-to-root chain. |
| Native OpenSSL backend explicit hybrid/pure ML-KEM group and ML-DSA scheme settings | **Rejected locally** | Focused `-tags openssl` tests verified that these settings fail before target networking with an explicit unsupported-selection/no-fallback diagnostic. |

The two key-exchange checks used ECDSA peer certificates, isolating exchange
from certificate authentication. Trusted ML-DSA TLS authentication was a
separate test with an independently implemented Rustls peer; it was not
inferred from key-exchange success or standalone certificate-chain validation.

Selected output:

```text
TLS=TLS 1.3 negotiated_group=X25519MLKEM768 exchange_class=hybrid peer_certificate_key=ECDSA (P-256, 256-bit curve) verification=succeeded
TLS=TLS 1.3 negotiated_group=MLKEM1024 exchange_class=pure-PQC peer_certificate_key=ECDSA (P-256, 256-bit curve) verification=succeeded
Go X.509 validation=succeeded leaf_key=ML-DSA leaf_signature=ML-DSA-65 root_key=ML-DSA chain_length=2
leaf.pem: OK
TLS_MLDSA_authentication=succeeded TLS=TLS 1.3 group=X25519 peer_key=ML-DSA peer_signature=ML-DSA-65 root_key=ML-DSA verified_chain_length=2
RELEASE GATE PASSED: independent PQC exchange and ML-DSA TLS authentication succeeded.
```

The OpenSSL/OQS peer used OpenSSL 3.4.0, OQS Provider 0.8.0, and liboqs 0.12.0.
The Go test image was Go 1.27.5. The ML-DSA TLS peer used Rustls 0.23.49 with
AWS-LC 1.20.0. Exact image digests and repeatable commands are in
[`scripts/interop-test.sh` at the pre-pivot revision](https://github.com/reinaldoborges/tls-test/blob/116c63fe6ed13c8df6d67e0524c9beca5992cb95/scripts/interop-test.sh).

## OpenSSL backend limits

These interop results validate the Go client baseline against independent
peers; they do not establish PQC support in the application's OpenSSL backend.
The current native OpenSSL path accepts only its default TLS offer. Explicit
key-exchange groups and signature schemes—including hybrid or pure ML-KEM
groups and ML-DSA handshake schemes—are rejected before target networking.
It does not replace them with defaults or fall back to Go. OpenSSL default-offer
PQC negotiation or ML-DSA TLS authentication has not been demonstrated by this
run; availability depends on the actual OpenSSL runtime/provider and peer.

This is a focused Linux AMD64 run, not the full Ubuntu/Omarchy/ARM64 release
matrix required by issue #46. The target-specific release gates remain in
force.

Earlier detailed run history, including a failed OpenSSL ML-DSA TLS attempt
and its distinct successful Rustls follow-up, is recorded in
[`issue-14-pqc-interoperability.md`](issue-14-pqc-interoperability.md).
