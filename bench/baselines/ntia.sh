#!/usr/bin/env bash
# NTIA minimum elements of one declared CycloneDX SBOM: Syft converts it to SPDX 2.3 JSON, then
# ntia-conformance-checker reports the missing elements as JSON (exit 1 = not conformant, still a report).
set -euo pipefail
tmp=$(mktemp --suffix=.spdx.json)
trap 'rm -f "$tmp"' EXIT
"${TRIADBOM_TOOLS:?}/syft/syft" convert "$1" -o "spdx-json=$tmp" -q
"${TRIADBOM_TOOLS}/ntia/bin/ntia-checker" -r json -q "$tmp"
