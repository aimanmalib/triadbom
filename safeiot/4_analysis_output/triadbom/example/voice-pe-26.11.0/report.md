# TriadBOM report: home-assistant-voice-esp32s3.ota.bin

- Image format: `esp32-app`
- SHA-256: `c31267696094c86058d3c59e62a9b3851dd7163a42aa16f4942262285daa4e0c`
- Tool: triadbom 0.1.0
- SBOM: `voice-pe-26.11.0.sbom.cdx.json` (seeded test document: errors injected on purpose)
- CBOM: `voice-pe-26.11.0.cbom.cdx.json` (seeded test document: errors injected on purpose)
- AI-BOM: `home-assistant-voice.manifest.json`, `home-assistant-voice.yaml`, `okay_nabu.json`, `hey_jarvis.json`, `hey_mycroft.json`, `stop.json`, `vad.json` (as supplied, unmodified)

## Summary

| Layer | Confirmed | Needs review | Unverifiable | None found |
|---|---|---|---|---|
| SBOM | 2 | 0 | 1 | 0 |
| CBOM | 1 | 1 | 0 | 0 |
| AI-BOM | 5 | 5 | 0 | 0 |
| Cross-BOM | 1 | 0 | 0 | 0 |
| Documentation | 0 | 1 | 0 | 0 |
| Compliance | 37 | 0 | 0 | 0 |
| **Total** | **46** | **7** | **1** | **0** |

> Every finding carries one of four labels and at least one piece of evidence (a path and offset inside the image, or the reason it could not be obtained).

- **Confirmed**: Direct, deterministic evidence; no manual check needed.
- **Needs review**: Heuristic evidence; a person should look before acting.
- **Unverifiable**: The evidence cannot be obtained from this image.
- **None found**: We looked and found no evidence of the thing.

## Minimum-element compliance: voice-pe-26.11.0.sbom.cdx.json

| Standard | Elements met | Source text |
|---|---|---|
| ntia-2021 (P1, final) | 1 / 7 | <https://www.ntia.gov/sites/default/files/publications/sbom_minimum_elements_report_0.pdf> |
| cisa-2025 (P2, public comment draft) | 1 / 11 | <https://www.cisa.gov/sites/default/files/2025-08/2025_CISA_SBOM_Minimum_Elements.pdf> |
| bsi-tr-03183-2 (P3, final) | 2 / 14 | <https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03183/BSI-TR-03183-2_v2_1_0.pdf?__blob=publicationFile> |

## Minimum-element compliance: voice-pe-26.11.0.cbom.cdx.json

| Standard | Elements met | Source text |
|---|---|---|
| ntia-2021 (P1, final) | 0 / 2 | <https://www.ntia.gov/sites/default/files/publications/sbom_minimum_elements_report_0.pdf> |
| cisa-2025 (P2, public comment draft) | 0 / 4 | <https://www.cisa.gov/sites/default/files/2025-08/2025_CISA_SBOM_Minimum_Elements.pdf> |
| bsi-tr-03183-2 (P3, final) | 1 / 4 | <https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03183/BSI-TR-03183-2_v2_1_0.pdf?__blob=publicationFile> |

## Findings

### S2: phantom component (declared, not in the image) (1)

| Label | Finding | Evidence |
|---|---|---|
| Unverifiable | lwip is declared in voice-pe-26.11.0.sbom.cdx.json; a single-file image has no package list and TriadBOM has no signature for it, so the claim can be neither confirmed nor refuted. | `/home-assistant-voice-esp32s3.ota.bin` (none) |

### S3b: incorrect component version (1)

| Label | Finding | Evidence |
|---|---|---|
| Confirmed | esp-idf: declared version v5.4.1, but the image header (esp_app_desc_t) records v5.5.6. | `/home-assistant-voice-esp32s3.ota.bin @ 32` (esp_app_desc_t) |

### S7: unverifiable provenance claim (1)

| Label | Finding | Evidence |
|---|---|---|
| Confirmed | esphome has none of hashes, supplier, purl, so the entry cannot be bound to a file in the image. | `voice-pe-26.11.0.sbom.cdx.json` (cyclonedx) |

### C4: declared CBOM contradicted by evidence (2)

| Label | Finding | Evidence |
|---|---|---|
| Confirmed | voice-pe-26.11.0.cbom.cdx.json declares 3DES (3des) but the image shows no evidence of it. | `/home-assistant-voice-esp32s3.ota.bin @ 0` (unpack) |
| Needs review | The image shows sha256 (constant) but voice-pe-26.11.0.cbom.cdx.json does not declare it. | `/home-assistant-voice-esp32s3.ota.bin @ 1511776` (constant) |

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

### X2: cross-BOM consistency (1)

| Label | Finding | Evidence |
|---|---|---|
| Confirmed | The image carries 5 AI models and the tflite-micro runtime, but none of the 2 supplied SBOMs declares that runtime. | `/home-assistant-voice-esp32s3.ota.bin @ 216488` (tflite-exact) |

### DOC1: documentation claim contradicted by the binary (1)

| Label | Finding | Evidence |
|---|---|---|
| Needs review | The release notes mention esphome 2026.9.0; the binary reports 2026.11.0b4. | `/home-assistant-voice-esp32s3.ota.bin @ 52348` (binary-pattern) |

### P1: compliance (NTIA minimum elements) (8)

| Label | Finding | Evidence |
|---|---|---|
| Confirmed | 4 of 4 components in voice-pe-26.11.0.sbom.cdx.json lack Supplier Name (ntia-2021); coverage 0.0%. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | 1 of 4 components in voice-pe-26.11.0.sbom.cdx.json lack Version of the Component (ntia-2021); coverage 75.0%. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | 1 of 4 components in voice-pe-26.11.0.sbom.cdx.json lack Other Unique Identifiers (ntia-2021); coverage 75.0%. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | 4 of 4 components in voice-pe-26.11.0.sbom.cdx.json lack Dependency Relationship (ntia-2021); coverage 0.0%. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | voice-pe-26.11.0.sbom.cdx.json has no Author of SBOM Data, a minimum element of ntia-2021. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | voice-pe-26.11.0.sbom.cdx.json has no Timestamp, a minimum element of ntia-2021. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | voice-pe-26.11.0.cbom.cdx.json has no Author of SBOM Data, a minimum element of ntia-2021. | `voice-pe-26.11.0.cbom.cdx.json` (declared) |
| Confirmed | voice-pe-26.11.0.cbom.cdx.json has no Timestamp, a minimum element of ntia-2021. | `voice-pe-26.11.0.cbom.cdx.json` (declared) |

### P2: compliance (CISA minimum elements) (14)

| Label | Finding | Evidence |
|---|---|---|
| Confirmed | voice-pe-26.11.0.sbom.cdx.json has no SBOM Author, a minimum element of cisa-2025. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | 4 of 4 components in voice-pe-26.11.0.sbom.cdx.json lack Software Producer (cisa-2025); coverage 0.0%. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | 1 of 4 components in voice-pe-26.11.0.sbom.cdx.json lack Component Version (cisa-2025); coverage 75.0%. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | 1 of 4 components in voice-pe-26.11.0.sbom.cdx.json lack Software Identifiers (cisa-2025); coverage 75.0%. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | 4 of 4 components in voice-pe-26.11.0.sbom.cdx.json lack Component Hash (cisa-2025); coverage 0.0%. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | 4 of 4 components in voice-pe-26.11.0.sbom.cdx.json lack License (cisa-2025); coverage 0.0%. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | 4 of 4 components in voice-pe-26.11.0.sbom.cdx.json lack Dependency Relationship (cisa-2025); coverage 0.0%. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | voice-pe-26.11.0.sbom.cdx.json has no Tool Name, a minimum element of cisa-2025. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | voice-pe-26.11.0.sbom.cdx.json has no Timestamp, a minimum element of cisa-2025. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | voice-pe-26.11.0.sbom.cdx.json has no Generation Context, a minimum element of cisa-2025. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | voice-pe-26.11.0.cbom.cdx.json has no SBOM Author, a minimum element of cisa-2025. | `voice-pe-26.11.0.cbom.cdx.json` (declared) |
| Confirmed | voice-pe-26.11.0.cbom.cdx.json has no Tool Name, a minimum element of cisa-2025. | `voice-pe-26.11.0.cbom.cdx.json` (declared) |
| Confirmed | voice-pe-26.11.0.cbom.cdx.json has no Timestamp, a minimum element of cisa-2025. | `voice-pe-26.11.0.cbom.cdx.json` (declared) |
| Confirmed | voice-pe-26.11.0.cbom.cdx.json has no Generation Context, a minimum element of cisa-2025. | `voice-pe-26.11.0.cbom.cdx.json` (declared) |

### P3: compliance (BSI TR-03183-2) (15)

| Label | Finding | Evidence |
|---|---|---|
| Confirmed | voice-pe-26.11.0.sbom.cdx.json has no Creator of the SBOM, a minimum element of bsi-tr-03183-2. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | voice-pe-26.11.0.sbom.cdx.json has no Timestamp, a minimum element of bsi-tr-03183-2. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | 4 of 4 components in voice-pe-26.11.0.sbom.cdx.json lack Component creator (bsi-tr-03183-2); coverage 0.0%. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | 1 of 4 components in voice-pe-26.11.0.sbom.cdx.json lack Component version (bsi-tr-03183-2); coverage 75.0%. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | 4 of 4 components in voice-pe-26.11.0.sbom.cdx.json lack Filename of the component (bsi-tr-03183-2); coverage 0.0%. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | 4 of 4 components in voice-pe-26.11.0.sbom.cdx.json lack Dependencies on other components (bsi-tr-03183-2); coverage 0.0%. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | voice-pe-26.11.0.sbom.cdx.json has no Dependencies on other components (completeness indicated), a minimum element of bsi-tr-03183-2. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | 4 of 4 components in voice-pe-26.11.0.sbom.cdx.json lack Distribution licences (bsi-tr-03183-2); coverage 0.0%. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | 4 of 4 components in voice-pe-26.11.0.sbom.cdx.json lack Hash value of the deployable component (SHA-512) (bsi-tr-03183-2); coverage 0.0%. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | 4 of 4 components in voice-pe-26.11.0.sbom.cdx.json lack Executable property (bsi-tr-03183-2); coverage 0.0%. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | 4 of 4 components in voice-pe-26.11.0.sbom.cdx.json lack Archive property (bsi-tr-03183-2); coverage 0.0%. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | 4 of 4 components in voice-pe-26.11.0.sbom.cdx.json lack Structured property (bsi-tr-03183-2); coverage 0.0%. | `voice-pe-26.11.0.sbom.cdx.json` (declared) |
| Confirmed | voice-pe-26.11.0.cbom.cdx.json has no Creator of the SBOM, a minimum element of bsi-tr-03183-2. | `voice-pe-26.11.0.cbom.cdx.json` (declared) |
| Confirmed | voice-pe-26.11.0.cbom.cdx.json has no Timestamp, a minimum element of bsi-tr-03183-2. | `voice-pe-26.11.0.cbom.cdx.json` (declared) |
| Confirmed | voice-pe-26.11.0.cbom.cdx.json has no Dependencies on other components (completeness indicated), a minimum element of bsi-tr-03183-2. | `voice-pe-26.11.0.cbom.cdx.json` (declared) |
