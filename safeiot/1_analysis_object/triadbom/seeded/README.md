# Seeded test documents

These two CycloneDX 1.6 files are **seeded test documents**, not vendor claims. No SBOM or CBOM is published for
the Home Assistant Voice PE firmware 26.11.0, so each file is the clean benchmark document of that image (the same
ground truth as the mutation benchmark) with errors injected on purpose. Together with the vendor's own AI-BOM
documents they let one scan check an SBOM, a CBOM and an AI-BOM for a single device.

| File | Seeded errors (rule expected to report each) |
|---|---|
| `voice-pe-26.11.0.sbom.cdx.json` | wrong ESP-IDF version (S3b); ESPHome entry without purl, supplier or hashes (S7); ML runtime left out (X2); a component the image cannot vouch for (S2, UNVERIFIABLE) |
| `voice-pe-26.11.0.cbom.cdx.json` | SHA-256 left out although its constants are present (C4); Triple DES declared without evidence (C4) |

The list is `data/triad.json`; every document also names its seeds in `metadata.properties`
(`triadbom:seeded-test-document` = `true`, one `triadbom:seed` entry per error). Regenerate with
`python -m triadbom.triad seed --image home-assistant-voice-esp32s3.ota.bin`.
