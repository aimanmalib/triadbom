# Sourced by the TriadBOM stage scripts; sets PIPELINE, TB_REPO and the TB_PY command array.
#
# PIPELINE is the folder holding the stage folders (1_analysis_object/ ... pipeline_harness/). When it sits inside a
# TriadBOM checkout, the scripts use that checkout (uv sync, or a local .venv with pip). Anywhere else, for example in a
# clone of the SafeIoT pipeline repository, they install the pinned TriadBOM release into a virtual environment in the
# cache folder, outside the pipeline repository:
#   TRIADBOM_SPEC   what to install (default: the v0.1.0 tag of the public repository; a local path works too)
#   TRIADBOM_CACHE  cache folder (default ~/.cache/triadbom); the environment goes to <cache>/venv/<hash of the spec>
#   TRIADBOM_LOCAL  set to 0 to use the pinned release even inside a checkout
# Needs Python 3.11 or newer; uses uv when present, otherwise python3 -m venv and pip.

TRIADBOM_DEFAULT_SPEC="triadbom @ git+https://github.com/aimanmalib/triadbom@v0.1.0"

triadbom_env() {
  local stage_dir=$1  # the triadbom/ folder of the calling stage
  PIPELINE=$(cd "$stage_dir/../.." && pwd)
  TB_REPO=""
  local parent
  parent=$(dirname "$PIPELINE")
  if [ "${TRIADBOM_LOCAL:-1}" != 0 ] && [ -z "${TRIADBOM_SPEC:-}" ] && [ -f "$parent/triadbom/__init__.py" ] \
     && grep -q '^name = "triadbom"$' "$parent/pyproject.toml" 2>/dev/null; then
    TB_REPO=$parent
    triadbom_env_checkout "${2:-}"
  else
    triadbom_env_release
  fi
}

triadbom_env_checkout() {
  local group=$1
  if command -v uv >/dev/null 2>&1; then
    (cd "$TB_REPO" && uv sync --frozen --quiet ${group:+--group "$group"}) || return 2
    TB_PY=(uv run --project "$TB_REPO" --frozen --quiet --no-sync python)
    return
  fi
  if ! "$TB_REPO/.venv/bin/python" -m pip --version >/dev/null 2>&1; then
    rm -rf "$TB_REPO/.venv"  # missing or half-created (no pip)
    triadbom_make_venv "$TB_REPO/.venv" || return 2
  fi
  "$TB_REPO/.venv/bin/python" -m pip install --quiet "$TB_REPO" || return 2
  if [ "$group" = figures ]; then "$TB_REPO/.venv/bin/python" -m pip install --quiet "matplotlib>=3.8" || return 2; fi
  TB_PY=("$TB_REPO/.venv/bin/python")
}

triadbom_env_release() {
  local spec=${TRIADBOM_SPEC:-$TRIADBOM_DEFAULT_SPEC}
  local cache=${TRIADBOM_CACHE:-$HOME/.cache/triadbom}
  local key
  key=$(printf '%s' "$spec" | sha256sum | cut -c1-16)
  local venv=$cache/venv/$key
  if [ ! -x "$venv/bin/triadbom" ] || [ "$(cat "$venv/.spec" 2>/dev/null)" != "$spec" ]; then
    rm -rf "$venv"
    mkdir -p "$cache/venv"
    echo "installing TriadBOM ($spec) into $venv" >&2
    if command -v uv >/dev/null 2>&1; then
      uv venv --quiet --python ">=3.11" "$venv" && uv pip install --quiet --python "$venv/bin/python" "$spec" \
        || { rm -rf "$venv"; echo "could not install $spec" >&2; return 2; }
    else
      triadbom_make_venv "$venv" && "$venv/bin/python" -m pip install --quiet "$spec" \
        || { rm -rf "$venv"; echo "could not install $spec" >&2; return 2; }
    fi
    printf '%s' "$spec" > "$venv/.spec"
  fi
  TB_PY=("$venv/bin/python")
}

triadbom_make_venv() {
  if ! python3 -m venv "$1" >/dev/null 2>&1; then
    rm -rf "$1"
    echo "need uv (https://docs.astral.sh/uv/) or the Python venv module (Debian/Ubuntu: apt install python3-venv)" >&2
    return 2
  fi
}
