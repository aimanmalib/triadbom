# Pipeline harness

```sh
bash safeiot/pipeline_harness/triadbom/run.sh quick            # stages 1-4 on two devices, a few minutes at most
bash safeiot/pipeline_harness/triadbom/run.sh full --dry-run   # list the steps behind the paper numbers
bash safeiot/pipeline_harness/triadbom/run.sh full [--fresh]   # rerun them (hours; downloads the whole corpus)
```

**quick** installs the package (`uv sync`, or a local `.venv` with `pip` when `uv` is absent), fetches the
artefacts in `1_analysis_object/triadbom/manifest.json`, runs `triadbom scan`, `unify` and `report` for each
device, writes the outputs to `4_analysis_output/triadbom/example/` and records the time of every step, the
commit and the Python version in `results/harness.json`. It exits non-zero when any step fails.

**full** runs, in order: the Voice PE corpus, the OpenWrt audit (RQ1), the P1-P3 compliance and S5 NVD
checks, the mutation benchmark (RQ2), the baselines (RQ3), the cost summary (RQ4) and the figures. Per-image
records already in `evidence/openwrt/` are reused unless `--fresh` is given. The baselines run only when their
official releases are installed under `<cache>/tools` (versions and sources in `data/baselines.json`); a
missing tool is listed as not installed in `results/rq3_baselines.json` rather than silently skipped.
