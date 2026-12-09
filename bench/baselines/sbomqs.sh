#!/usr/bin/env bash
# sbomqs quality score of one declared SBOM (official release binary in $TRIADBOM_TOOLS/sbomqs).
set -euo pipefail
exec "${TRIADBOM_TOOLS:?}/sbomqs/sbomqs" score --json "$1"
