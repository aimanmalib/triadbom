#!/usr/bin/env bash
# Download the analysis objects listed in manifest.json (public OpenWrt and Home Assistant Voice PE release
# artefacts) into the cache directory, verifying each SHA-256. Run from a checkout after `uv sync`.
#   fetch.sh [--device ID] [--dest DIR]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../../.."
exec uv run --frozen --quiet python -m triadbom.harness fetch --manifest "$here/manifest.json" "$@"
