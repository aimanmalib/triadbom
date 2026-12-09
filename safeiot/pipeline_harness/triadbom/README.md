# Pipeline harness

```sh
bash safeiot/pipeline_harness/triadbom/run.sh quick            # stages 1-4 on two devices, a few minutes at most
bash safeiot/pipeline_harness/triadbom/run.sh quick --record   # same, refreshing the committed example and results/harness.json
bash safeiot/pipeline_harness/triadbom/run.sh full --dry-run   # list the steps behind the paper numbers
bash safeiot/pipeline_harness/triadbom/run.sh full [--fresh]   # rerun them (hours; downloads the whole corpus)
```

**quick** finds or installs the package (see `env.sh`: inside a TriadBOM checkout `uv sync`, or a local `.venv`
with `pip` when `uv` is absent; in a copy of these folders, such as a clone of the SafeIoT pipeline repository, the
pinned `v0.1.0` release from GitHub, or `TRIADBOM_SPEC`, in a virtual environment under the cache folder), fetches the
artefacts in `1_analysis_object/triadbom/manifest.json`, runs `triadbom scan`, `unify` and `report` for each
device, writes the outputs to `4_analysis_output/triadbom/latest/` (ignored by git, so the tree stays clean) and
records the time of every step, the commit and the Python version in `latest/harness.json`. It exits non-zero
when any step fails. `quick --record` (checkout only) writes the same run to the committed `4_analysis_output/triadbom/example/`
and `results/harness.json`; maintainers use it when the tool's output changes.

**full** needs a TriadBOM checkout and runs, in order: the Voice PE corpus, the OpenWrt audit (RQ1), the P1-P3 compliance and S5 NVD
checks, the mutation benchmark (RQ2), the baselines (RQ3), the cost summary (RQ4) and the figures. Per-image
records already in `evidence/openwrt/` are reused unless `--fresh` is given. The baselines run only when their
official releases are installed under `<cache>/tools` (versions and sources in `data/baselines.json`); a
missing tool is listed as not installed in `results/rq3_baselines.json` rather than silently skipped.
