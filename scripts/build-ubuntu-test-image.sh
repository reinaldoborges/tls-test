#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
image=${IMAGE:-tls-test:ubuntu24.04}
revision=$(git -C "$root" rev-parse HEAD)

if [ -n "$(git -C "$root" status --porcelain)" ]; then
	echo "Warning: the image uses committed revision $revision; uncommitted changes are excluded." >&2
fi

mkdir -p "$root/.tmp"
work=$(mktemp -d "$root/.tmp/ubuntu-test-image.XXXXXXXX")
cleanup() {
	rm -f "$work/source.bundle"
	rmdir "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
git -C "$root" bundle create "$work/source.bundle" HEAD

docker build --platform linux/amd64 \
	--file "$root/Dockerfile.ubuntu2404" \
	--build-arg "VCS_REF=$revision" --tag "$image" "$work"
docker run --rm "$image" --openssl-diagnostics

printf '\nBuilt local smoke-test image %s from %s.\n' "$image" "$revision"
printf 'Run: docker run --rm -it %s\n' "$image"
echo "Container checks do not replace the native Ubuntu release gate."
