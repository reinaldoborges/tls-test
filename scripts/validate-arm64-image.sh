#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
implemented_only=false
case "${1:-}" in
	"") ;;
	--implemented-only) implemented_only=true ;;
	*) echo "Usage: $0 [--implemented-only]" >&2; exit 2 ;;
esac
[ "$#" -le 1 ] || { echo "Usage: $0 [--implemented-only]" >&2; exit 2; }

if [ "$(uname -s)" != Linux ] || { [ "$(uname -m)" != aarch64 ] && [ "$(uname -m)" != arm64 ]; }; then
	echo "Validation requires a native Linux ARM64 host; emulation is not supported." >&2
	exit 1
fi
daemon=$(docker info --format '{{.OSType}}/{{.Architecture}}')
case "$daemon" in
	linux/aarch64|linux/arm64) ;;
	*) echo "Validation requires a native Linux ARM64 Docker daemon (got $daemon)." >&2; exit 1 ;;
esac
if [ -n "$(git -C "$root" status --porcelain)" ]; then
	echo "Validation requires a clean checkout." >&2
	exit 1
fi
image=${IMAGE:-tls-test:arm64}
id=$(docker image inspect --format '{{.Id}}' "$image")
revision=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$id")
if [ "$revision" != "$(git -C "$root" rev-parse HEAD)" ]; then
	echo "Image revision $revision does not match the checkout." >&2
	exit 1
fi
image_env=$(docker image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$id")
if printf '%s\n' "$image_env" | grep -Eq '^(SSL_CERT_FILE|SSL_CERT_DIR|OPENSSL_CONF|OPENSSL_MODULES)='; then
	echo "Image overrides default trust or OpenSSL configuration; refusing default-trust validation." >&2
	exit 1
fi
IMAGE="$id" "$root/scripts/diagnose-arm64-image.sh"

scratch="$root/.tmp/arm64-image-check-$$"
[ ! -e "$scratch" ] || { echo "Refusing to overwrite $scratch." >&2; exit 1; }
mkdir -p "$root/.tmp"
mkdir "$scratch"
container=
cleanup() {
	if [ -n "$container" ]; then
		docker rm -f "$container" >/dev/null 2>&1 || true
	fi
	rm -rf "$scratch"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

docker run --rm --network none "$id" --image-check-ca > "$scratch/fixture.pem"
docker run --rm --network none --entrypoint cat "$id" /etc/ssl/certs/ca-certificates.crt > "$scratch/bundle.pem"
cat "$scratch/fixture.pem" >> "$scratch/bundle.pem"
container=$(docker create --network none "$id" --image-check)
docker cp "$scratch/bundle.pem" "$container:/etc/ssl/certs/ca-certificates.crt"
if ! docker start -a "$container" > "$scratch/result.txt" 2>&1; then
	cat "$scratch/result.txt" >&2
	exit 1
fi
cat "$scratch/result.txt"
grep -Fq 'runtime=linux/arm64 ' "$scratch/result.txt"
grep -Fq 'libssl: /opt/tls-test/openssl/lib/libssl.so.3' "$scratch/result.txt"
grep -Fq 'libcrypto: /opt/tls-test/openssl/lib/libcrypto.so.3' "$scratch/result.txt"
docker rm "$container" >/dev/null
container=

mkdir "$scratch/empty"
container=$(docker create --network none -e SSL_CERT_FILE=/image-check-roots.pem \
	-e SSL_CERT_DIR=/image-check-empty "$id" --image-check)
docker cp "$scratch/fixture.pem" "$container:/image-check-roots.pem"
docker cp "$scratch/empty" "$container:/image-check-empty"
if ! docker start -a "$container" > "$scratch/custom.txt" 2>&1; then
	cat "$scratch/custom.txt" >&2
	exit 1
fi
cat "$scratch/custom.txt"
echo "Explicit process-wide trust replacement verified."
docker rm "$container" >/dev/null
container=

cat > "$scratch/strict.cnf" <<'EOF'
config_diagnostics = 1
openssl_conf = init
[init]
providers = providers
ssl_conf = ssl
[providers]
default = default_provider
legacy = legacy_provider
[default_provider]
activate = 1
[legacy_provider]
activate = 1
[ssl]
system_default = policy
[policy]
MinProtocol = TLSv1.3
EOF
container=$(docker create --network none -e OPENSSL_CONF=/image-check.cnf "$id" --image-check)
docker cp "$scratch/bundle.pem" "$container:/etc/ssl/certs/ca-certificates.crt"
docker cp "$scratch/strict.cnf" "$container:/image-check.cnf"
if ! docker start -a "$container" > "$scratch/strict.txt" 2>&1; then
	cat "$scratch/strict.txt" >&2
	exit 1
fi
cat "$scratch/strict.txt"
grep -Fq 'version=TLS 1.3 signature=rsa_pss_rsae_sha256' "$scratch/strict.txt"
grep -Fxq 'OpenSSL offered versions=0304' "$scratch/strict.txt"
docker rm "$container" >/dev/null
container=

cat > "$scratch/missing.cnf" <<'EOF'
config_diagnostics = 1
openssl_conf = init
[init]
providers = providers
[providers]
default = default_provider
legacy = legacy_provider
[default_provider]
activate = 1
[legacy_provider]
activate = 1
EOF
container=$(docker create --network none -e OPENSSL_CONF=/image-check.cnf \
	-e OPENSSL_MODULES=/image-check-missing-modules "$id" --image-check)
docker cp "$scratch/bundle.pem" "$container:/etc/ssl/certs/ca-certificates.crt"
docker cp "$scratch/missing.cnf" "$container:/image-check.cnf"
if docker start -a "$container" > "$scratch/missing.txt" 2>&1; then
	echo "Missing provider unexpectedly succeeded." >&2
	exit 1
fi
cat "$scratch/missing.txt"
grep -Fq 'OpenSSL' "$scratch/missing.txt"
grep -Fq 'no fallback' "$scratch/missing.txt"
echo "Missing provider rejected without fallback."

echo "SKIP: OpenSSL application custom-trust controls are not implemented."
echo "SKIP: the remaining native #46/#43 release matrix has not been run by this script."
if [ "$implemented_only" != true ]; then
	echo "Release validation blocked by the skipped required cases." >&2
	exit 1
fi
