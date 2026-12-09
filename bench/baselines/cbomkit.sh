#!/usr/bin/env bash
# cbomkit-theia directory scan (certificates, keys, secrets plugins); the CBOM goes to stdout.
set -euo pipefail
exec "${TRIADBOM_TOOLS:?}/cbomkit/cbomkit-theia" dir "$1" --log-level error
