#!/usr/bin/env bash
# TriadBOM pipeline harness.
#   run.sh quick              one OpenWrt router + one Voice PE release -> 4_analysis_output/triadbom/latest/
#                             (ignored by git, so the working tree stays clean)
#   run.sh quick --record     refresh the committed example/ outputs and results/harness.json (TriadBOM checkout only)
#   run.sh full [--fresh]     rerun the experiments behind the paper numbers (hours; TriadBOM checkout only)
#   run.sh full --dry-run     list the full steps without running them
# Works inside a TriadBOM checkout and in a copy of the stage folders, such as a clone of the SafeIoT pipeline
# repository; env.sh next to this file says how TriadBOM itself is found or installed.
# Needs Python >= 3.11 and unsquashfs (squashfs-tools); uses uv when present, otherwise a virtual environment with pip.
set -euo pipefail

started=$(date +%s)
mode=${1:-quick}
shift || true
case "$mode" in
  quick|full) ;;
  *) echo "usage: $0 quick [--record] | full [--fresh] [--dry-run]" >&2; exit 2 ;;
esac

if ! command -v unsquashfs >/dev/null 2>&1; then
  echo "unsquashfs not found: install squashfs-tools (Debian/Ubuntu: apt install squashfs-tools)" >&2
  exit 2
fi

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=env.sh
. "$here/env.sh"
group=""
if [ "$mode" = full ]; then group=figures; fi
triadbom_env "$here" "$group" || exit 2

if [ "$mode" = quick ]; then
  exec "${TB_PY[@]}" -m triadbom.harness quick --pipeline "$PIPELINE" --started "$started" "$@"
fi
if [ -z "$TB_REPO" ]; then
  echo "run.sh full reruns the paper experiments and needs a TriadBOM checkout: git clone https://github.com/aimanmalib/triadbom" >&2
  exit 2
fi
cd "$TB_REPO"
exec "${TB_PY[@]}" -m triadbom.harness full "$@"
