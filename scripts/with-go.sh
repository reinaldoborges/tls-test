#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
image='golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f'

exec docker run --rm \
	--volume "$root:/src" \
	--workdir /src \
	--env GOTOOLCHAIN=local \
	--env GOSUMDB=sum.golang.org \
	"$image" sh -eu -c '
	test "$(go env GOVERSION)" = "go1.27.5"
	exec "$@"
' sh "$@"
