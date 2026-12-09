#!/usr/bin/env bash
# Build paper/main.pdf with a pinned Tectonic release (TeX engine that fetches
# the LaTeX packages it needs, including acmart, on first use).
#   bash paper/build.sh          # from the repository root; needs network on first run
# Set TECTONIC=/path/to/tectonic to reuse an installed binary.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/.." && pwd)"
version="0.15.0"
sha256="dfb82876f2986862996e564fa507a9e576e0c1e3bee63c2c1bd677c2543e6407"
url="https://github.com/tectonic-typesetting/tectonic/releases/download/tectonic%40${version}/tectonic-${version}-x86_64-unknown-linux-musl.tar.gz"

python3 "$here/gen_numbers.py" --results "$root/results" --out "$here/numbers.tex"
python3 "$here/gen_related.py" --results "$root/results"

tectonic="${TECTONIC:-}"
if [ -z "$tectonic" ]; then
  cache="${XDG_CACHE_HOME:-$HOME/.cache}/triadbom/tectonic-$version"
  tectonic="$cache/tectonic"
  if [ ! -x "$tectonic" ]; then
    mkdir -p "$cache"
    python3 - "$url" "$sha256" "$cache" <<'PY'
import hashlib, io, sys, tarfile, urllib.request
url, want, dest = sys.argv[1:4]
req = urllib.request.Request(url, headers={"User-Agent": "TriadBOM/0.1 (research)"})
data = urllib.request.urlopen(req, timeout=120).read()
got = hashlib.sha256(data).hexdigest()
if got != want:
    sys.exit(f"tectonic archive sha256 mismatch: {got}")
with tarfile.open(fileobj=io.BytesIO(data)) as tar:
    member = tar.getmember("tectonic")
    tar.extract(member, dest, filter="data")
PY
  fi
fi

cd "$here"
"$tectonic" -X compile --keep-logs main.tex
echo "built $here/main.pdf"
