# Issue #52 image candidate evidence

The candidate is **not validated for release**. On 2026-12-22 the available
host and Docker daemon were Linux x86-64, not ARM64. No native ARM64 image was
built or run. The native build and diagnostic scripts correctly refused this
host; emulation was not used.

An AMD64-only smoke variant of the Dockerfile was built natively by replacing
`linux-aarch64 shared` with `linux-x86_64 shared` in a temporary copy. Its image
ID was `sha256:fab74b45ce967b008ebf7a5683f08be86b9c2b272e75701033035b8311eec30d`.
This is not ARM64 evidence and is not a release artifact.

```sh
mkdir -p .tmp
sed 's/linux-aarch64 shared/linux-x86_64 shared/' Dockerfile.arm64 > .tmp/Dockerfile.smoke
docker build --platform linux/amd64 -f .tmp/Dockerfile.smoke -t tls-test:issue52-amd64-smoke .
```

In that smoke image, the runtime-filesystem tests passed for a trusted controlled
peer using an explicitly supplied root, rejection of an untrusted peer, and
rejection of a missing provider configuration. These tests also exercise the
OpenSSL runtime identity and peer-signature-name self-test. `ldd` showed both
libraries loaded from `/opt/tls-test/openssl/lib`; the OpenSSL diagnostic
reported the built-in default provider active at 3.5.7. The copied Debian CA
package was `20250419~deb12u2`. Separately, `go test ./internal/httpscheck
./cmd/tls-test`, the non-ARM guard test and shell syntax checks passed.

Still required: native ARM64 build and runtime evidence for the actual release
image, a default-store verified controlled connection, both backend workflows,
custom-trust and policy/provider cases, and the remaining #46/#43 release
matrix. OpenSSL HTTPS and application-level custom trust are not yet
implemented in the integration baseline. Do not publish this candidate as
ready-to-run or claim issue #52 complete.
