# TLS Test

TLS Test is a keyboard-driven Linux terminal interface for configuring HTTPS
tests and server capability discovery. The current pivot has **no execution
backend**: neither operation can run or make a network request. No replacement
backend has been selected.

```sh
./scripts/test.sh
./scripts/build.sh
./bin/tls-test-linux-amd64
```

The build and test scripts use a pinned Go Docker image; Docker is not needed
to run the resulting binary. See the [usage guide](docs/usage.md) for controls,
configuration, build details, and limitations.

**No release is authorized.** Green source checks do not approve a release or
satisfy or waive the existing target-specific gates, which remain blocked
pending explicit reassessment. See the
[release-candidate matrix](docs/evidence/issue-67-release-matrix.md) and
[historical release context](docs/history.md#release-gates).
The prior backend-specific packages, images, and evidence checker are available
at the [pre-pivot revision](https://github.com/reinaldoborges/tls-test/tree/116c63fe6ed13c8df6d67e0524c9beca5992cb95),
not in the current checkout.
