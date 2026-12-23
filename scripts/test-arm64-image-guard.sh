#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
case "$(uname -m)" in
	aarch64|arm64)
		echo "SKIP: non-ARM64 rejection requires a non-ARM64 host"
		exit 0
		;;
esac

set +e
output=$("$root/scripts/build-arm64-image.sh" 2>&1)
status=$?
set -e
if [ "$status" -eq 0 ]; then
	echo "expected non-ARM64 build to fail" >&2
	exit 1
fi
case "$output" in
	*"native Linux ARM64"*) ;;
	*) printf 'missing native ARM64 diagnostic: %s\n' "$output" >&2; exit 1 ;;
esac
