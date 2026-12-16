#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
image='golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f'

docker run --rm --user "$(id -u):$(id -g)" \
	--volume "$root:/src" --workdir /src/.tmp/tui-control-pane \
	--env GOTOOLCHAIN=local \
	--env GOCACHE=/src/.tmp/tui-prototype-cache/build \
	--env GOMODCACHE=/src/.tmp/tui-prototype-cache/mod \
	"$image" go build -mod=readonly -o /src/.tmp/tui-control-pane/control-pane-prototype .

exec "$root/.tmp/tui-control-pane/control-pane-prototype"
