#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [ "$(uname -s)" != Linux ] || { [ "$(uname -m)" != aarch64 ] && [ "$(uname -m)" != arm64 ]; }; then
	echo "Build requires a native Linux ARM64 host; emulation is not supported." >&2
	exit 1
fi

daemon=$(docker info --format '{{.OSType}}/{{.Architecture}}')
case "$daemon" in
	linux/aarch64|linux/arm64) ;;
	*) echo "Build requires a native Linux ARM64 Docker daemon (got $daemon)." >&2; exit 1 ;;
esac

if [ -n "$(git -C "$root" status --porcelain)" ]; then
	echo "Build requires a clean checkout so the image revision identifies its source." >&2
	exit 1
fi
revision=$(git -C "$root" rev-parse HEAD)

exec docker build --no-cache --platform linux/arm64 --file "$root/Dockerfile.arm64" \
	--build-arg "VCS_REF=$revision" \
	--tag "${IMAGE:-tls-test:arm64}" "$root"
