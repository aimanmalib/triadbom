# TriadBOM in the SafeIoT pipeline

This folder has the same shape as the SafeIoT supply-chain pipeline: one sub-folder per stage, each holding a
`triadbom/` directory that can be copied into a fork of the pipeline repository as it is.

| Stage | Folder | What TriadBOM does there |
|---|---|---|
| 1 | `1_analysis_object/triadbom/` | lists the public firmware images and declared BOMs (with SHA-256) and fetches them |
| 2 | `2_preprocess/triadbom/` | unpacks an image: squashfs root filesystem or ESP32 app image; unknown formats are reported, not guessed |
| 3 | `3_security_analysis/triadbom/` | extracts software, crypto and AI-model evidence and checks the SBOM, CBOM and AI-BOM claims against it |
| 4 | `4_analysis_output/triadbom/` | labelled findings (JSON, Markdown, HTML, SARIF) and one evidence-backed CycloneDX 1.6 BOM |
| harness | `pipeline_harness/triadbom/` | `run.sh quick` runs stages 1 to 4 on two devices; `run.sh full` reruns the paper experiments |

Quick start from a fresh clone (Linux, Python 3.11 or newer, `squashfs-tools`, and `uv` or `pip`):

```sh
bash safeiot/pipeline_harness/triadbom/run.sh quick
```

The run downloads the public release artefacts listed (with sizes) in the manifest into `~/.cache/triadbom/harness/` (override with
`TRIADBOM_CACHE`) and writes the outputs and their timing to `4_analysis_output/triadbom/latest/`, which git
ignores. `run.sh quick --record` refreshes the committed `4_analysis_output/triadbom/example/` and
`results/harness.json` instead. Firmware images never enter the repository.
