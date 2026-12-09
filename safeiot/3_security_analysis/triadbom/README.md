# 3. Security analysis

**What:** evidence extraction and claim verification. Software evidence comes from the package database,
ELF headers and version strings; crypto evidence from library symbols, algorithm constants, certificates and
keys; AI evidence from embedded TensorFlow Lite flatbuffers and runtime kernel symbols. Each declared claim
in the SBOM, CBOM and AI-BOM is then checked against that evidence and against the other two BOMs.

**Input:** an image plus its declared documents. **Output:** `scan.json` (every finding with its rule, label
and evidence), the unified CycloneDX 1.6 BOM and the reports, written to OUTDIR.

```sh
bash safeiot/3_security_analysis/triadbom/analyse.sh OUTDIR IMAGE --bom SBOM.cdx.json --bom profiles.json
```

Each finding is labelled CONFIRMED (direct, deterministic evidence), NEEDS-REVIEW (heuristic evidence a person
should check), UNVERIFIABLE (the evidence cannot be obtained, for example an unsupported or encrypted image)
or NONE-FOUND. Rules, thresholds and the crypto policy live in `data/*.json`; a new rule is a function in
`triadbom/rules/` plus its entry in `data/rules.json` and its message in `triadbom/i18n/*.json`.
