#!/usr/bin/env bash
# Security analysis: check the declared SBOM, CBOM and AI-BOM documents of one image against the evidence
# extracted from it, then write the unified BOM and the reports into OUTDIR.
#   analyse.sh OUTDIR IMAGE [triadbom scan options: --bom FILE ... --elf FILE --model-license NAME=SPDX]
set -euo pipefail
[ $# -ge 2 ] || { echo "usage: $0 OUTDIR IMAGE [--bom FILE ...]" >&2; exit 2; }
mkdir -p "$1"; out=$(realpath "$1"); shift
args=()
for a in "$@"; do
  if [ -e "$a" ]; then args+=("$(realpath "$a")"); else args+=("$a"); fi
done
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=../../pipeline_harness/triadbom/env.sh
. "$here/../../pipeline_harness/triadbom/env.sh"
triadbom_env "$here" || exit 2
tb=("${TB_PY[@]}" -m triadbom)
"${tb[@]}" scan "${args[@]}" -o "$out/scan.json"
"${tb[@]}" unify "$out/scan.json" -o "$out/bom.cdx.json"
for f in md html sarif; do "${tb[@]}" report "$out/scan.json" --format "$f" -o "$out/report.$f"; done
