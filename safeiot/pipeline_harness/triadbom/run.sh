#!/usr/bin/env bash
# TriadBOM pipeline harness.
#   run.sh quick              one OpenWrt router + one Voice PE release -> safeiot/4_analysis_output/triadbom/latest/
#                             (ignored by git, so the working tree stays clean)
#   run.sh quick --record     refresh the committed example/ outputs and results/harness.json instead
#   run.sh full [--fresh]     rerun the experiments behind the paper numbers (hours; see README.md here)
#   run.sh full --dry-run     list the full steps without running them
# Needs Python >= 3.11 and unsquashfs (squashfs-tools); uses uv when present, otherwise a local .venv with pip.
set -euo pipefail

started=$(date +%s)
mode=${1:-quick}
shift || true
case "$mode" in
  quick|full) ;;
  *) echo "usage: $0 quick [--record] | full [--fresh] [--dry-run]" >&2; exit 2 ;;
esac

root=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$root"

if ! command -v unsquashfs >/dev/null 2>&1; then
  echo "unsquashfs not found: install squashfs-tools (Debian/Ubuntu: apt install squashfs-tools)" >&2
  exit 2
fi

if command -v uv >/dev/null 2>&1; then
  if [ "$mode" = full ]; then uv sync --frozen --quiet --group figures; else uv sync --frozen --quiet; fi
  py=(uv run --frozen --quiet --no-sync python)
else
  if ! .venv/bin/python -m pip --version >/dev/null 2>&1; then
    rm -rf .venv  # missing or half-created (no pip)
    if ! python3 -m venv .venv >/dev/null 2>&1; then
      rm -rf .venv
      echo "need uv (https://docs.astral.sh/uv/) or the Python venv module (Debian/Ubuntu: apt install python3-venv)" >&2
      exit 2
    fi
  fi
  .venv/bin/python -m pip install --quiet .
  if [ "$mode" = full ]; then .venv/bin/python -m pip install --quiet "matplotlib>=3.8"; fi
  py=(.venv/bin/python)
fi

if [ "$mode" = quick ]; then
  exec "${py[@]}" -m triadbom.harness quick --started "$started" "$@"
fi
exec "${py[@]}" -m triadbom.harness full "$@"
