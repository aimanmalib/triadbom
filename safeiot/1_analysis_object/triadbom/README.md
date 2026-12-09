# 1. Analysis object

**What:** the firmware images and the documents their makers publish about them. `manifest.json` lists, for
each device, the image, the declared documents (OpenWrt target SBOM and `profiles.json`; the ESPHome device
YAML, release manifest and wake-word model manifests) and the companion files those documents point to (the
`.tflite` models, the unstripped ELF). Every entry carries its download URL, size and SHA-256.

**Input:** `manifest.json`. **Output:** verified files under `<cache>/harness/<device id>/`.
`fetch.sh [--device ID] [--dest DIR]` downloads with a fixed research User-Agent, honours `robots.txt`, waits
at least one second between requests to the same host and deletes any file whose SHA-256 does not match.
GitHub release assets are fetched through the GitHub REST API (unauthenticated, about ten requests for the
Voice PE release), because github.com's `robots.txt` disallows release-download links for automated clients.
The full corpus used in the paper is locked in
`corpus/openwrt.lock.json` and `corpus/havpe.lock.json` of the TriadBOM repository (https://github.com/aimanmalib/triadbom).

**Triad example (seeded test documents).** The Track 2 workflow checks one device against an SBOM, a CBOM and an
AI-BOM at once. The Voice PE vendor publishes the AI-BOM side (release manifest, device YAML, model manifests)
but no SBOM or CBOM, so `seeded/` holds two **seeded test documents** for that image: the clean benchmark
documents with a few errors injected on purpose (listed in `data/triad.json` and in each document's
`metadata.properties`). They are not vendor claims. The manifest's `seeded_documents` passes them to the scan,
and the report labels them. Regenerate with `python -m triadbom.triad seed --image <the .ota.bin>`.

To add a device, append an object with `id`, `label`, `image`, `documents` (and optionally `companions`, `elf`,
`seeded_documents`) to `manifest.json`; a model manifest may carry `model_license` when only its repository states a licence.
