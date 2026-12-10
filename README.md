<p align="center"><img src="docs/images/logo.svg" width="112" height="112" alt="TriadBOM logo"></p>

<h1 align="center">TriadBOM</h1>

<p align="center"><a href="https://github.com/aimanmalib/triadbom/actions/workflows/ci.yml"><img src="https://github.com/aimanmalib/triadbom/actions/workflows/ci.yml/badge.svg" alt="CI"></a> <img src="https://img.shields.io/badge/license-MIT-1f4e79" alt="License: MIT"> <img src="https://img.shields.io/badge/python-3.11%2B-1f4e79" alt="Python 3.11+"> <img src="https://img.shields.io/badge/CycloneDX-1.6-1f4e79" alt="CycloneDX 1.6"></p>

<p align="center"><b>Check whether a firmware's SBOM, CBOM and AI-BOM tell the truth.</b> · <i>Semak sama ada SBOM, CBOM dan AI-BOM sesuatu firmware bercakap benar.</i><br>
<a href="https://youtu.be/l64v-J3BdzU">▶︎ demo video (4:33)</a> · <a href="safeiot/4_analysis_output/triadbom/example/openwrt-25.12.6-archer-c7-v5/report.md">Demo report</a> · <a href="paper/main.pdf">Paper (PDF)</a> · <a href="#run-in-3-commands-for-judges">Run in 3 commands</a> · <a href="#bahasa-melayu">Bahasa Melayu</a><br>
Built in Malaysia by <a href="https://aimanmalib.com">Aiman Malib</a> · Sasa Teguh</p>

<!-- hero:start -->
On 152 OpenWrt 25.12.6 images, 133 (87.5%) contain packages their official SBOM omits, almost all because one SBOM covers many devices. With frozen rules, TriadBOM detects all 938 seeded errors on 19 images never used in development.
<!-- hero:end -->

<p align="center"><img src="docs/images/report-desktop.png" width="640" alt="TriadBOM HTML report for an OpenWrt Archer C7 v5 image: summary of confirmed and needs-review findings by layer"> <img src="docs/images/report-mobile.png" width="180" alt="The Voice PE report on a phone: CBOM and AI-BOM findings with evidence offsets"></p>

TriadBOM is our entry for the **SafeIoT Hackathon 2026, Track 2: IoT SBOM, CBOM, and AI-BOM Verification**.
It unpacks a firmware image and extracts what is really inside: packages and ELF libraries, cryptographic
libraries, certificates and keys, embedded AI models. It then checks every claim in the vendor's declared
SBOM, CBOM and AI-BOM against that evidence and against each other.

Tools that generate a BOM or score its completeness do not tell you whether the document is true of the
image it describes. TriadBOM does, and it keeps proven facts apart from heuristics: every finding carries
file-level evidence and one of three labels.

## Key numbers

All figures are generated from [`results/`](results/) by `docs/gen_readme.py`, the same numbers the paper uses.

<!-- numbers:start -->
| Measure | Result |
| --- | --- |
| Real firmware audited | 167 OpenWrt images in 12 subtargets (152 on 25.12.6, 15 on 24.10.4), 3 Home Assistant Voice PE releases |
| OpenWrt images with packages missing from the SBOM (S1) | 87.5% (133 of 152) |
| Declared versions without the packaging release (S3a) | 16,826 |
| Library dependencies the SBOM does not record (S4) | 41,927 |
| Voice PE wake-word models bound to their declared files | 5 of 5 |
| Other IoT device classes (cameras, smart plugs, LoRa node, edge-AI cameras, voice satellite) | 9 public images in 7 classes: 7 unpacked, 2 `UNVERIFIABLE` with a reason; 22 embedded AI models; 0 of 7 releases publish an SBOM, CBOM or AI-BOM |
| Image-side findings re-derived by a second tool (Syft, openssl) | 21,575 of 21,575 agree |
| Held-out run, rules frozen at tag `rules-frozen-1` | 938 of 938 seeded errors detected on 19 unseen images (OpenWrt 23.05.6, Voice PE 26.5.0); recall 1.000 (95% CI 0.996 to 1.000), precision 1.000 |
| Real findings on unseen images re-derived with grep, sed, jq, openssl | 30 of 30 agree (seeded sample; first pass 22, its disagreements were faults of our check commands) |
| Development benchmark | 1,051 cases, 18 operators, 20 base images |
| Development macro precision / recall / F1 | 1.00 / 1.00 / 1.00 |
| False-positive rate on unmutated controls | 0.00 |
| Macro recall, union of 5 existing tools and 2 scripted baselines | 0.69 (best single tool 0.33) |
| Analysis time per image, median / p95 | 1.37 s / 2.51 s |
| `run.sh quick` from a fresh clone | 19.3 s, exit code 0 |
<!-- numbers:end -->

## Run in 3 commands (for judges)

Linux with Python 3.11 or newer, [uv](https://docs.astral.sh/uv/) and `unsquashfs` (package `squashfs-tools`):

```sh
git clone https://github.com/aimanmalib/triadbom.git && cd triadbom
uv sync
bash safeiot/pipeline_harness/triadbom/run.sh quick
```

The quick run downloads two public firmware releases (an OpenWrt router and the Home Assistant Voice PE
speaker), checks them by SHA-256, scans them and writes every output format to `safeiot/4_analysis_output/triadbom/latest/`, a folder git ignores,
so the working tree stays clean and the tests still pass afterwards. The committed copy of the same run is in
[`safeiot/4_analysis_output/triadbom/example/`](safeiot/4_analysis_output/triadbom/example/). Downloads go to
`~/.cache/triadbom/` (override with `TRIADBOM_CACHE`); firmware never enters the repository.

## Usage

```sh
uv run triadbom scan <firmware-image> --bom <declared-bom.json> -o scan.json
uv run triadbom report scan.json --format html -o report.html   # also json, md, sarif
uv run triadbom unify scan.json -o unified.cdx.json             # one evidence-backed CycloneDX 1.6 BOM
uv run triadbom --lang ms --help                                # messages and reports in Malay
```

`--bom` may be given several times (SBOM, CBOM, AI-BOM, OpenWrt `profiles.json`, ESPHome manifests).
`scan --nvd` adds known-vulnerability lookups (S5) through the NVD API.
`scan --package-index <index.json|Packages>` (repeatable) adds the publisher-index check S11; the pinned
OpenWrt indexes are listed in [`corpus/openwrt-index.lock.json`](corpus/openwrt-index.lock.json).

## Example report

The [Archer C7 v5 report](safeiot/4_analysis_output/triadbom/example/openwrt-25.12.6-archer-c7-v5/report.md) and the
[Voice PE report](safeiot/4_analysis_output/triadbom/example/voice-pe-26.11.0/report.md) are real outputs of the quick run. Each folder holds the
same result as canonical JSON (`scan.json`), Markdown, a single-file HTML report without scripts or external
assets, `SARIF` 2.1.0 for code-scanning tools, and the unified CycloneDX 1.6 BOM (`bom.cdx.json`). Every
component in that BOM is something the image itself shows, with the path where it was found and the byte
offset when the evidence has one; declared items missing from the image are findings, not components. The
`SARIF` output and the unified BOM are validated against the official schemas before they are written.

## Triad example: one device, three BOMs

The quick run also checks one device against an SBOM, a CBOM and an AI-BOM at once: the Home Assistant Voice PE
firmware 26.11.0. Its AI-BOM is what the vendor publishes (release manifest, device YAML, wake-word model
manifests). No SBOM or CBOM is published for it, so those two are **seeded test documents**: the clean benchmark
documents of the image with errors injected on purpose
([`safeiot/1_analysis_object/triadbom/seeded/`](safeiot/1_analysis_object/triadbom/seeded/)). They are not vendor
claims, and the [report](safeiot/4_analysis_output/triadbom/example/voice-pe-26.11.0/report.md) tags them.

<!-- triad:start -->
| BOM | Declared documents | Origin |
| --- | --- | --- |
| SBOM | `voice-pe-26.11.0.sbom.cdx.json` | seeded test document |
| CBOM | `voice-pe-26.11.0.cbom.cdx.json` | seeded test document |
| AI-BOM | `home-assistant-voice.manifest.json`, `home-assistant-voice.yaml`, `okay_nabu.json`, `hey_jarvis.json`, `hey_mycroft.json`, `stop.json`, `vad.json` | vendor-published |

One scan of `home-assistant-voice-esp32s3.ota.bin` reports 54 findings in the rule families A, C, DOC, P, S, X, with all three labels (CONFIRMED, NEEDS-REVIEW, UNVERIFIABLE). 6 of 6 seeds are reported by the rule expected for them:

| Seed | Document | Expected rule | Reported as |
| --- | --- | --- | --- |
| `wrong-idf-version` (esp-idf) | SBOM | S3b | CONFIRMED |
| `unbound-esphome` (esphome) | SBOM | S7 | CONFIRMED |
| `runtime-omitted` (tflite-micro) | SBOM | X2 | CONFIRMED |
| `unprovable-lwip` (lwip) | SBOM | S2 | UNVERIFIABLE |
| `sha256-omitted` (sha256) | CBOM | C4 | NEEDS-REVIEW |
| `phantom-3des` (3des) | CBOM | C4 | CONFIRMED |
<!-- triad:end -->

## Where it fits in the SafeIoT pipeline

[`safeiot/`](safeiot/) has the shape of the SafeIoT supply-chain pipeline, ready to copy into a fork:

| Stage | Folder | What TriadBOM does there |
| --- | --- | --- |
| 1 | `1_analysis_object/triadbom/` | lists public firmware images and declared BOMs with SHA-256 and fetches them |
| 2 | `2_preprocess/triadbom/` | unpacks a squashfs or UBI root filesystem or an ESP32 app image; unknown formats are reported, not guessed |
| 3 | `3_security_analysis/triadbom/` | extracts software, crypto and AI-model evidence and checks the declared claims |
| 4 | `4_analysis_output/triadbom/` | labelled findings (JSON, Markdown, HTML, `SARIF`) and the evidence-backed BOM |
| harness | `pipeline_harness/triadbom/` | `run.sh quick` runs stages 1 to 4; `run.sh full` reruns the paper experiments |

## Confirmed, needs review, unverifiable

Every finding carries at least one piece of evidence and one label (plus `NONE-FOUND` when TriadBOM looked
for something, such as an AI model, and found no evidence of it):

| Label | Meaning | Example |
| --- | --- | --- |
| `CONFIRMED` | direct, deterministic evidence; no manual check needed | an installed package missing from the SBOM, an expired certificate, a model hash that matches its manifest |
| `NEEDS-REVIEW` | heuristic evidence that a person should check | a crypto symbol or constant table that shows an algorithm is present, not that it is used |
| `UNVERIFIABLE` | the evidence cannot be obtained from the image | an encrypted or unknown container format |

Rules: S1-S11 (SBOM; S8-S11 check the package database against the files and the publisher's index),
C1-C5 (CBOM), A1-A3 and DOC1 (AI-BOM), X1-X3 (across BOMs) and P1-P3 (minimum elements of NTIA 2021, CISA 2025
draft, BSI TR-03183-2). IDs, taxonomy classes and thresholds are in
[`data/rules.json`](data/rules.json) and [`data/policy.json`](data/policy.json).

## Adding a device, format or rule

[CONTRIBUTING.md](CONTRIBUTING.md) walks through each case. In short: an unpacker in `triadbom/unpack/`
with its constants in `data/unpack.json`; a declared-BOM parser in `triadbom/declared/`; a rule in
`triadbom/rules/` registered in `data/rules.json`, with positive, negative and label tests, and a mutation
operator in `bench/mutate.py` so the benchmark measures it. New OpenWrt devices are one entry in
[`corpus/openwrt.json`](corpus/openwrt.json).

## Benchmark and reproducing the paper

```sh
bash safeiot/pipeline_harness/triadbom/run.sh full --dry-run   # list every step behind the paper numbers
bash safeiot/pipeline_harness/triadbom/run.sh full             # rerun them (hours; downloads the corpus)
```

`uv run python bench/run_bench.py` runs only the labelled mutation benchmark and writes
`results/rq2_bench.json` (precision, recall and F1 per rule and per operator, and the rate on unmutated
controls). For each base image a clean triad BOM is built from the image's own evidence; operators M1-M14
change one declared claim and E1-E4 add one artefact (expired or weak certificate, private key, undeclared
`.tflite` model) to a copy of the image. Bases, operators, seed and scoring are in
[`data/bench.json`](data/bench.json). The baselines run from their official releases (versions in
[`data/baselines.json`](data/baselines.json)); a missing tool is reported as not installed, never skipped
silently. Figures and `paper/numbers.tex` are regenerated from `results/`.

## Other Track 2 entries

Other public repositories address the same track. The table summarises what each README reports (a further
repository holds only the organisers' README). `uv run python paper/gen_related.py` regenerates it and the
matching table in the paper, taking the TriadBOM row from `results/`.
TriBOM-Verify is a separate project, not affiliated with this work.

<!-- related:start -->
| Entry | BOMs checked | Public images | Labelled cases | Signed reference | Held-out set | Manual labels |
| --- | --- | ---: | ---: | :---: | :---: | :---: |
| [TriBOM-Verify](https://github.com/Nocha12/tribom-verify) | S C A | 12 | 24 | -- | -- | -- |
| [BOMwitness](https://github.com/awinton64/bomwitness) | S C A (hash) | 14 | 900 | yes | yes | -- |
| [bomcheck-iot](https://github.com/swiftbotlabs/bomcheck-iot) | S C A | 36 | 936 | yes | yes | yes |
| [FirmBOM-Verify](https://github.com/ByKite/firmbom-verify) | S C A | 6 | 28 | -- | -- | -- |
| [Firmware BOM Evidence Verifier](https://github.com/Aqaboos/safeiot-firmware-bom-verifier) | S C A (hash) | -- | 25 | -- | -- | -- |
| [fwbomcheck](https://github.com/vigohan95/fwbomcheck) | S A | 2 | 12 | -- | -- | -- |
| [CryptoClaim](https://github.com/engr-dr-ammad/SafeIoT-Track-2) | S C A +live | -- | -- | -- | -- | -- |
| [UniBOM-Verify](https://github.com/Thanushreesridhara/unibom-verify) | S C A | 3 | 94 | -- | yes | -- |
| [BomTrace](https://github.com/ssophiz/bomtrace-iot-bom-verifier) | S C A (hash) | 6 | 30 | -- | -- | -- |
| [IoTBOMGuard](https://github.com/khanglvm/iot-bom-guard) | S C A | -- | 48 | -- | -- | -- |
| [IoTBOM Sentinel Firmware Edition](https://github.com/Deffult/IoTBOM-Sentinel-Firmware) | S C A (meta) | -- | 14 | -- | -- | -- |
| **TriadBOM (this work)** | S C A | 170 | 1,051 | -- | yes | -- |

Entries: public repositories found on 2026-12-09 by GitHub search ('safeiot', 'SafeIoT in:readme', entry names) and among pull requests to the organisers' pipeline repositories, whose README describes a Track 2 tool; each README was read on 2026-12-09. Quotes and README hashes are in [`data/related_entries.json`](data/related_entries.json). BOMs: BOM kinds the README says the tool checks: S = SBOM, C = CBOM, A = AI-BOM; 'A (hash)' = model presence or hash only; 'A (meta)' = BOM fields only; '+live' = also probes a running device. Signed reference: compares the claim with a publisher reference whose signature is checked and that covers the image itself (for OpenWrt, the usign-signed checksum file), so an edited package database in the image does not pass; a signed feed index alone does not count. Held-out set: reports a held-out set scored with rules frozen beforehand. Manual labels: reports ground truth labelled by hand on real images. `--` = not stated in the README.
<!-- related:end -->

## Limitations

- TriadBOM sees what the image contains. Encrypted or vendor-packed images are reported as `UNVERIFIABLE`
  with the reason; we do not bypass encryption. The non-router images (cameras, plugs, a LoRa node, edge-AI
  cameras) in [`results/rq5_domains.json`](results/rq5_domains.json) include such cases: an ESP8266 plug image
  and a Himax vision-sensor image that carries an ML runtime but no model.
- Stripped binaries lose symbols, so algorithm evidence falls back to constant tables and is labelled
  `NEEDS-REVIEW`. A symbol or constant shows that code is present, not that it is used.
- The S1 to S7 rules take the package database inside the image (`apk` or `opkg`) as evidence of what is
  installed, so a vendor who edits that database to agree with a wrong SBOM passes them. S8 to S11 check the
  database itself: code files no package owns, listed files that are absent, file digests that differ from the
  recorded ones (apk only; opkg records none, so that check is `UNVERIFIABLE`), and installed versions later
  than anything in the publisher's feed index for the release. Two colluding-database operators measure this
  in [`results/rq2_collusion.json`](results/rq2_collusion.json). A vendor who also rewrites the recorded digests,
  or claims a version the feed already lists, still passes. Each feed index S11 reads is pinned by SHA-256 and
  checked against the publisher's signed `packages.adb`, verified with the key the image ships in
  `/etc/apk/keys` (`corpus/fetch_index.py --check-signatures`); the signed index records package hashes, not
  file digests, so it does not close the digest gap.
- Statically linked code leaves no `NEEDED` entry, so missing-dependency checks cannot see it.
- Package-name normalisation covers OpenWrt (origin field, ABI suffixes) and ESPHome; other distributions
  need their own mapping.
- Cloud components and models downloaded at run time are outside a firmware image by definition.
- The benchmark is built from the same extractors TriadBOM uses and its operators target classes the rules
  implement. It shows each check works on real data and stays quiet on clean documents; it does not bound
  recall on contradictions no operator models. The real-firmware audit is the stronger signal.
- The OpenWrt findings describe a granularity gap: one SBOM per target is published for many devices and it
  records upstream versions without the packaging release or a dependency graph. That is a design choice of
  the build system, not a fault.

## Ethics

We analysed only public artefacts downloaded from official mirrors and verified by their published hashes.
We did not interact with any device, run any firmware code, exploit any finding or log in to any vendor
portal. No private key was found in the real images; the keys and certificates in the benchmark are
generated at test time and never committed.

## Tests

```sh
uv run python -m unittest discover -s tests -t . -v
```

Tests use small synthetic fixtures generated at test time and never touch the network. CI runs them on
Python 3.11 and 3.12.

## Repository layout

| Path | Contents |
| --- | --- |
| `triadbom/` | the tool: unpackers, evidence extractors, declared-BOM parsers, rules, reports |
| `triadbom/i18n/` | user-facing messages (English default, Malay) |
| `data/`, `corpus/` | policy, rule thresholds and corpus selection as editable JSON |
| `bench/`, `experiments/`, `results/` | mutation benchmark, baselines, experiment scripts and their outputs |
| `safeiot/` | contribution in the shape of the SafeIoT pipeline folders |
| `paper/`, `slides/`, `video/` | submission material: paper source and PDF, slides on the official template, video build |
| `docs/` | design decisions, technical notes, README images and generators |

## Bahasa Melayu

TriadBOM membongkar imej firmware IoT, mengekstrak bukti sebenar di dalamnya (pakej dan pustaka ELF,
pustaka kriptografi, sijil dan kunci, model AI terbenam) lalu menyemak setiap tuntutan dalam SBOM, CBOM dan
AI-BOM yang diisytiharkan pengeluar terhadap bukti itu dan antara satu sama lain. Setiap dapatan membawa
bukti peringkat fail dan satu label: disahkan (`CONFIRMED`), perlu semakan manusia (`NEEDS-REVIEW`) atau
tidak dapat disahkan (`UNVERIFIABLE`). Jalankan `uv run triadbom --lang ms ...` untuk mesej dan laporan
dalam Bahasa Melayu. Cara memasang dan menjalankan sama seperti bahagian
[Run in 3 commands](#run-in-3-commands-for-judges) di atas.

## Citation

If you use TriadBOM, please cite it with the metadata in [`CITATION.cff`](CITATION.cff) (GitHub shows a
"Cite this repository" button).

## Third-party material

`data/schemas/` holds unmodified copies of the official JSON schemas used for validation: CycloneDX 1.6
(`bom-1.6`, `spdx`, `jsf-0.82`; Apache-2.0, from the CycloneDX specification repository) and `SARIF` 2.1.0
(`OASIS`, from the `OASIS` `SARIF` specification repository). The slides use the official SafeIoT Hackathon
template. Firmware images and vendor BOMs are downloaded at run time from their publishers and are not
redistributed.

## License

MIT, see [LICENSE](LICENSE).
