#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
mkdir -p "$root/bin"
exec "$root/scripts/with-go.sh" sh -eu -c '
for arch in amd64 arm64; do
	GOOS=linux GOARCH="$arch" CGO_ENABLED=0 \
		go build -mod=readonly -trimpath -o "bin/tls-test-linux-$arch" ./cmd/tls-test
done
' sh
