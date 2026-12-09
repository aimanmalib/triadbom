# 4. Analysis output

**What:** one example run of the harness, committed so the outputs can be read without running anything.
`example/openwrt-25.12.6-archer-c7-v5/` is a TP-Link Archer C7 v5 router image checked against the official
OpenWrt target SBOM and `profiles.json`; `example/voice-pe-26.11.0/` is the Home Assistant Voice PE smart
speaker firmware checked against its ESPHome YAML, release manifest and wake-word model manifests.

| File | Content |
|---|---|
| `scan.json` | canonical result: image, documents, evidence, every finding with label and evidence |
| `bom.cdx.json` | unified CycloneDX 1.6 BOM: components, crypto assets and ML models, each with its evidence |
| `report.md`, `report.html` | the findings for people; the HTML file is self-contained |
| `report.sarif` | SARIF 2.1.0 for code-scanning dashboards and CI |

`bash safeiot/pipeline_harness/triadbom/run.sh quick` writes a fresh run to `latest/` (ignored by git);
`run.sh quick --record` regenerates `example/` and `results/harness.json`.
