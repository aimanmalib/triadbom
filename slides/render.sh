#!/usr/bin/env bash
# Render a PPTX to PDF and one 1920-pixel-wide PNG per slide with LibreOffice and Poppler.
#   bash slides/render.sh slides/triadbom.pptx OUT_DIR
# Needs soffice (LibreOffice Impress), pdftoppm and a metric-compatible Arial (fonts-liberation).
# INSTALL=1 installs them with apt-get first (for a disposable Debian/Ubuntu container).
set -euo pipefail
pptx="$1"; out="$2"
if [ "${INSTALL:-0}" = 1 ]; then
  export DEBIAN_FRONTEND=noninteractive
  SUDO=""; [ "$(id -u)" = 0 ] || SUDO=sudo
  $SUDO apt-get update -qq
  $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends libreoffice-impress poppler-utils fonts-liberation fonts-dejavu-core >/dev/null
fi
mkdir -p "$out"
name="$(basename "${pptx%.pptx}")"
soffice --headless --convert-to pdf --outdir "$out" "$pptx" >/dev/null
pdftoppm -png -scale-to-x 1920 -scale-to-y -1 "$out/$name.pdf" "$out/$name"
ls "$out"
