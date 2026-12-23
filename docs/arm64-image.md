# ARM64 image candidate

**Not release-ready.** Native ARM64 build and execution have not been
demonstrated. The current OpenSSL backend supports only default-offer discovery,
not HTTPS tests or the application's custom-trust controls. Required #46/#52
release and policy validation remains outstanding; do not publish this candidate
as a supported image. See [candidate evidence](evidence/issue-52-arm64-image.md).

## Build and inspect

On a native Linux ARM64 host with a native ARM64 Docker daemon and a clean Git
checkout, run:

```sh
./scripts/build-arm64-image.sh
./scripts/diagnose-arm64-image.sh
docker run --rm -it tls-test:arm64
```

Set `IMAGE` for another local tag. The build script refuses emulation, a remote
non-ARM64 daemon and a dirty checkout. It embeds the source revision as an OCI
label and disables build caching so its tests are run. Save the build log,
`docker image inspect` output, image digest, host and
Docker versions, and diagnostic output as evidence. The build runs controlled
OpenSSL discovery tests in the runtime filesystem; these exercise trust,
runtime identity, peer-signature-name behavior and invalid provider
configuration. They do not replace testing the actual application workflow on
the native release image or the full #46 validation matrix.

`diagnose-arm64-image.sh` reports the image ID, revision, runtime architecture,
linked library paths and OpenSSL version and providers. The app reports its
loaded libssl/libcrypto paths and ELF build IDs in OpenSSL discovery results and
runs its peer-signature self-test before connecting. Failure is local and does
not cause fallback to Go. The diagnostic OpenSSL executable uses the image's
private libraries through the ARM64 loader; it does not prove which libraries
another process loaded. A missing shared dependency can prevent the application
from starting at all; run the diagnostic script and rebuild or replace the
image, rather than modifying the host's libraries or loader configuration.

## Trust and policy

The image uses its own Debian CA bundle, not the host's trust store. The snapshot
is fixed: the store only receives updates when the image is rebuilt and the
user pulls or installs that new image. A custom root can be explicitly mounted
and selected by the Go application's trust controls. OpenSSL discovery does not
yet support those controls. For an explicit process-wide replacement trust
bundle for both backends, mount a PEM bundle and an empty directory, then set
`SSL_CERT_FILE` to that bundle and `SSL_CERT_DIR` to the empty directory. These
inputs must exist and be readable in the container; they do not modify host
trust. For example:

```sh
docker run --rm -it \
  --mount type=bind,src="$PWD/roots.pem",dst=/trust/roots.pem,readonly \
  --mount type=bind,src="$PWD/empty-roots",dst=/trust/empty,readonly \
  -e SSL_CERT_FILE=/trust/roots.pem -e SSL_CERT_DIR=/trust/empty \
  tls-test:arm64
```

The OpenSSL default provider is built into libcrypto; no third-party or external
provider module is included or automatically installed. Alternative providers,
FIPS configurations and arbitrary custom OpenSSL policies have not been
validated for this image. Do not treat this candidate as supporting them.
In particular, OpenSSL configuration can suppress provider-loading errors unless
configured to report them; the existing test explicitly enables configuration
diagnostics. Required policy configurations must be verified before release.

## Inputs and updates

The Dockerfile records the Go builder and Debian runtime image index digests, the
Dockerfile frontend digest, OpenSSL 3.5.7 source SHA-256, and the Debian snapshot
timestamp. `go.sum` records Go module checksums. The Debian snapshot metadata
and packages are verified by apt's Debian archive signatures. OpenSSL's source
and published checksum are available at
<https://www.openssl.org/source/>. The runtime includes the project and OpenSSL
license texts; Debian package copyright files accompany installed packages.
Input pinning supports reconstruction, but is not a claim of bit-for-bit
reproducibility or proof of independently verified source signatures.

For a release, the project must review new OpenSSL patches, base images, Debian
CA packages and module dependencies, update the pins, run the full native
matrix against the exact candidate, record provenance and publish a new image.
Users must pull the updated digest; running containers do not update themselves.
There is currently no project-published image or automated update channel.
