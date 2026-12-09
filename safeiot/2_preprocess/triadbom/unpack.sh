#!/usr/bin/env bash
# Pre-processing: unpack one firmware image (squashfs root filesystem or ESP32 app image) into WORKDIR and print
# the unpack summary as JSON. Exit 1 = the format is not supported, so its claims are UNVERIFIABLE.
#   unpack.sh IMAGE WORKDIR
set -euo pipefail
[ $# -eq 2 ] || { echo "usage: $0 IMAGE WORKDIR" >&2; exit 2; }
image=$(realpath "$1"); mkdir -p "$2"; work=$(realpath "$2")
cd "$(dirname "$0")/../../.."
exec uv run --frozen --quiet python -m triadbom.unpack "$image" "$work"
