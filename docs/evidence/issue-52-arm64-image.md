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

After adding actual-executable checks, a second AMD64-only smoke image
(`sha256:d55e1a1c56e07b341e1a5ac7411f04b41f5667e627f63dadb900f4017ef83438`)
passed its build-time tests and the packaged executable's controlled default
trust and isolated custom-root tests. The TLS-1.3-minimum policy succeeded; an
unavailable provider failed without fallback. The app rejected unsupported
OpenSSL HTTPS and custom trust before networking on the earlier integration
baseline. The test found and corrected
an image-layer issue where copying a CA symlink created a separate file, causing
the two backends' default CA paths to diverge. This development smoke image
does not identify a clean source revision and is not ARM64 evidence.

After the integration policy-validation change, a further AMD64 smoke build
failed closed because the image lacked `/etc/ssl/openssl.cnf`. The candidate
now supplies an image-owned minimal configuration; native ARM64 validation is
still required.

A final AMD64-only smoke build with OpenSSL 3.5.10
(`sha256:8eede34933c3409f74b8706685a1ee6b6fc01dfb330e99ae922590e7d0b74304`)
passed runtime-filesystem tests and actual-executable checks for default and
process-wide replacement trust, TLS 1.3 policy, missing-provider refusal,
diagnostics and packaged Go license files. It is not ARM64 evidence and does
not validate OpenSSL application-level custom trust.

The repository now provides `scripts/validate-arm64-image.sh` to exercise the
actual image on a native runner, including controlled trust, a restrictive
policy and an unavailable provider. It has not been run on ARM64. Its default
mode fails for incomplete release requirements; `--implemented-only` permits
partial evidence without claiming release readiness.

Still required: native ARM64 execution and evidence for both backend workflows,
OpenSSL application-level custom trust, and the remaining #46/#43
release matrix. Do not publish this candidate as ready-to-run or claim issue
#52 complete.
