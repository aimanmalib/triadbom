# TriadBOM in the SafeIoT pipeline

This folder has the same shape as the SafeIoT supply-chain pipeline: one sub-folder per stage, each holding a
`triadbom/` directory. The five `triadbom/` directories can be copied into a clone of the pipeline repository as
they are: inside a TriadBOM checkout the scripts use that checkout, and anywhere else they install the pinned
release (tag `v0.1.0`) into a virtual environment under the cache folder (`pipeline_harness/triadbom/env.sh`).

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

In a clone of the pipeline repository the same command runs from the clone's root:

```sh
bash pipeline_harness/triadbom/run.sh quick
```

Set `TRIADBOM_SPEC` to install something other than the `v0.1.0` tag, for example a local checkout path.
