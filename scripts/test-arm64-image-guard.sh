#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
case "$(uname -m)" in
	aarch64|arm64)
		echo "SKIP: non-ARM64 rejection requires a non-ARM64 host"
		exit 0
		;;
esac

for script in build-arm64-image.sh diagnose-arm64-image.sh validate-arm64-image.sh; do
	set +e
	output=$("$root/scripts/$script" 2>&1)
	status=$?
	set -e
	if [ "$status" -eq 0 ]; then
		echo "expected non-ARM64 $script to fail" >&2
		exit 1
	fi
	case "$output" in
		*"native Linux ARM64"*) ;;
		*) printf '%s: missing native ARM64 diagnostic: %s\n' "$script" "$output" >&2; exit 1 ;;
	esac
done
