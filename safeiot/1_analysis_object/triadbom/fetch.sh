#!/usr/bin/env bash
# Download the analysis objects listed in manifest.json (public OpenWrt and Home Assistant Voice PE release
# artefacts) into the cache directory, verifying each SHA-256. Works inside a TriadBOM checkout and in a copy of the
# stage folders (see ../../pipeline_harness/triadbom/env.sh for how TriadBOM itself is installed).
#   fetch.sh [--device ID] [--dest DIR]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=../../pipeline_harness/triadbom/env.sh
. "$here/../../pipeline_harness/triadbom/env.sh"
triadbom_env "$here" || exit 2
exec "${TB_PY[@]}" -m triadbom.harness fetch --pipeline "$PIPELINE" --manifest "$here/manifest.json" "$@"
