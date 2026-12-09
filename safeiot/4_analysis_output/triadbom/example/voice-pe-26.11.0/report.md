# TriadBOM report: home-assistant-voice-esp32s3.ota.bin

- Image format: `esp32-app`
- SHA-256: `c31267696094c86058d3c59e62a9b3851dd7163a42aa16f4942262285daa4e0c`
- Tool: triadbom 0.1.0

## Summary

| Layer | Confirmed | Needs review | Unverifiable | None found |
|---|---|---|---|---|
| SBOM | 0 | 0 | 0 | 0 |
| CBOM | 0 | 1 | 0 | 0 |
| AI-BOM | 5 | 5 | 0 | 0 |
| Cross-BOM | 2 | 0 | 0 | 0 |
| Documentation | 0 | 1 | 0 | 0 |
| Compliance | 0 | 0 | 0 | 0 |
| **Total** | **7** | **7** | **0** | **0** |

> Every finding carries one of four labels and at least one piece of evidence (a path and offset inside the image, or the reason it could not be obtained).

- **Confirmed**: Direct, deterministic evidence; no manual check needed.
- **Needs review**: Heuristic evidence; a person should look before acting.
- **Unverifiable**: The evidence cannot be obtained from this image.
- **None found**: We looked and found no evidence of the thing.

## Findings

### C4: declared CBOM contradicted by evidence (1)

| Label | Finding | Evidence |
|---|---|---|
| Needs review | The image shows 2 algorithms, 0 certificates and 0 private keys, but none of the 0 supplied documents is a CBOM. | `/home-assistant-voice-esp32s3.ota.bin @ 1484488` (constant) |

### A2: missing AI model metadata (10)

| Label | Finding | Evidence |
|---|---|---|
| Confirmed | Model okay_nabu is declared without 4 required model-card fields: training_data, intended_use, performance_metrics, hash. | `/home-assistant-voice-esp32s3.ota.bin @ 406080` (tflite-exact) |
| Confirmed | Model hey_jarvis is declared without 4 required model-card fields: training_data, intended_use, performance_metrics, hash. | `/home-assistant-voice-esp32s3.ota.bin @ 353808` (tflite-exact) |
| Confirmed | Model hey_mycroft is declared without 4 required model-card fields: training_data, intended_use, performance_metrics, hash. | `/home-assistant-voice-esp32s3.ota.bin @ 296560` (tflite-exact) |
| Confirmed | Model stop is declared without 4 required model-card fields: training_data, intended_use, performance_metrics, hash. | `/home-assistant-voice-esp32s3.ota.bin @ 250816` (tflite-exact) |
| Confirmed | Model vad is declared without 4 required model-card fields: training_data, intended_use, performance_metrics, hash. | `/home-assistant-voice-esp32s3.ota.bin @ 216488` (tflite-exact) |
| Needs review | Model okay_nabu states no licence itself; only its repository carries one (Apache-2.0). | `/home-assistant-voice-esp32s3.ota.bin @ 406080` (tflite-exact) |
| Needs review | Model hey_jarvis states no licence itself; only its repository carries one (Apache-2.0). | `/home-assistant-voice-esp32s3.ota.bin @ 353808` (tflite-exact) |
| Needs review | Model hey_mycroft states no licence itself; only its repository carries one (Apache-2.0). | `/home-assistant-voice-esp32s3.ota.bin @ 296560` (tflite-exact) |
| Needs review | Model stop states no licence itself; only its repository carries one (Apache-2.0). | `/home-assistant-voice-esp32s3.ota.bin @ 250816` (tflite-exact) |
| Needs review | Model vad states no licence itself; only its repository carries one (Apache-2.0). | `/home-assistant-voice-esp32s3.ota.bin @ 216488` (tflite-exact) |

### X1: cross-BOM consistency (1)

| Label | Finding | Evidence |
|---|---|---|
| Confirmed | The image links the crypto libraries mbedtls, but no SBOM was supplied to declare them. | `/home-assistant-voice-esp32s3.ota.bin @ 165810` (binary-string) |

### X2: cross-BOM consistency (1)

| Label | Finding | Evidence |
|---|---|---|
| Confirmed | The image carries 5 AI models and the tflite-micro runtime, but none of the 0 supplied SBOMs declares that runtime. | `/home-assistant-voice-esp32s3.ota.bin @ 216488` (tflite-exact) |

### DOC1: documentation claim contradicted by the binary (1)

| Label | Finding | Evidence |
|---|---|---|
| Needs review | The release notes mention esphome 2026.9.0; the binary reports 2026.11.0b4. | `/home-assistant-voice-esp32s3.ota.bin @ 52348` (binary-pattern) |
