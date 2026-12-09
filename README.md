# TriadBOM

Verifying SBOM, CBOM, and AI-BOM claims against IoT firmware evidence.

TriadBOM is our entry for the **SafeIoT Hackathon 2026, Track 2: IoT SBOM, CBOM, and AI-BOM Verification**.
It unpacks a firmware image, extracts what is really inside (packages and ELF libraries, cryptographic
libraries, certificates and keys, embedded AI models), and checks every claim in the vendor's declared
SBOM, CBOM and AI-BOM against that evidence and against each other.

> Status: early development. The unpackers (OpenWrt squashfs/UBI, ESP32 app images) and all three layers of
> `triadbom scan` work: SBOM (rules S1-S7 against CycloneDX SBOMs and OpenWrt `profiles.json`), CBOM (C1-C5:
> deprecated primitives, weak keys, certificate status, declared CBOM against evidence, embedded private keys),
> AI-BOM (A1-A3, DOC1), the cross-BOM checks X1-X3 and minimum-element compliance (P1-P3: NTIA 2021, CISA 2025
> draft, BSI TR-03183-2). `triadbom unify` and `triadbom report` turn a scan into a unified CycloneDX 1.6 BOM and
> JSON, Markdown, SARIF 2.1.0 or HTML reports. The benchmark and experiments land in the next commits. Results
> and figures will be generated from `results/*.json` only.

## Output

Every finding carries at least one piece of evidence and one of three labels (plus `NONE-FOUND` when
TriadBOM looked for something, such as an AI model, and found no evidence of it):

| Label | Meaning |
|---|---|
| `CONFIRMED` | direct, deterministic evidence (for example a package database entry or a hash match) |
| `NEEDS-REVIEW` | heuristic evidence that a person should check (for example a symbol name or a string) |
| `UNVERIFIABLE` | the evidence cannot be obtained from the image (for example an unknown or encrypted format) |

Formats: canonical JSON, Markdown, SARIF 2.1.0 (for code-scanning tools), a single-file HTML report without
scripts or external assets, and one evidence-backed CycloneDX 1.6 BOM that merges software components,
cryptographic assets and machine-learning models. Every component in that BOM is something the image itself
shows, with the path where it was found and the byte offset when the evidence has one (an exported symbol has
none); declared items missing from the image are findings, not components. The SARIF output and the unified BOM are checked against the official schemas before they are
written.

## Install

Requires Python 3.11 or newer, [uv](https://docs.astral.sh/uv/), and `unsquashfs` (package
`squashfs-tools`) on Linux.

```sh
git clone https://github.com/aimanmalib/triadbom.git
cd triadbom
uv sync
uv run triadbom --help
```

## Usage

```sh
uv run triadbom scan <firmware-image> --bom <declared-bom.json> -o scan.json
uv run triadbom report scan.json --format html -o report.html
uv run triadbom unify scan.json -o unified.cdx.json
uv run triadbom bench -o bench.json         # same benchmark, result to one file
uv run triadbom --lang ms --help   # messages and reports in Malay
```

## Benchmark

`uv run python bench/run_bench.py` runs the labelled mutation benchmark and writes `results/rq2_bench.json`
(precision, recall and F1 per rule, per operator, and the rate on unmutated controls) and `results/rq2_cases.json`
(one row per case). For each base image a clean triad BOM is built from the image's own evidence; operators M1-M14
then change one declared claim and E1-E4 add one artefact (expired or weak certificate, private key, undeclared
`.tflite` model) to a copy of the image. Bases, operators, seed and scoring rules are in `data/bench.json`;
`uv run python bench/mutate.py --list` prints the operators, and `bench/mutate.py ROOTFS --out DIR` writes the
cases of one unpacked root filesystem for use with other tools.

## Other Track 2 entries

Other public repositories address the same track. The table summarises what each README reports (a further
repository holds only the organisers' README). `uv run python paper/gen_related.py` regenerates it and the matching
table in the paper, taking the TriadBOM row from `results/`.
TriBOM-Verify is an unrelated project despite the similar name.

<!-- related:start -->
| Entry | BOMs checked | Public images | Labelled cases |
| --- | --- | ---: | ---: |
| [TriBOM-Verify](https://github.com/Nocha12/tribom-verify) | S C A | 12 | 24 |
| [BOMwitness](https://github.com/awinton64/bomwitness) | S C A (hash) | 14 | 900 |
| [FirmBOM-Verify](https://github.com/ByKite/firmbom-verify) | S C A | 7 | 28 |
| [Firmware BOM Evidence Verifier](https://github.com/Aqaboos/safeiot-firmware-bom-verifier) | S C A | -- | 25 |
| [fwbomcheck](https://github.com/vigohan95/fwbomcheck) | S A | 2 | 12 |
| [CryptoClaim](https://github.com/engr-dr-ammad/SafeIoT-Track-2) | S C A +live | -- | -- |
| **TriadBOM (this work)** | S C A | 170 | 1,051 |

Read from each README on 2026-12-09; quotes and README hashes are in [`data/related_entries.json`](data/related_entries.json). BOMs: BOM kinds the README says the tool checks: S = SBOM, C = CBOM, A = AI-BOM; 'A (hash)' = model presence or hash only; '+live' = also probes a running device. `--` = not stated in the README.
<!-- related:end -->

## Tests

```sh
uv run python -m unittest discover -s tests -t . -v
```

Tests use small synthetic fixtures generated at test time and never touch the network.

## Repository layout

| Path | Contents |
|---|---|
| `triadbom/` | the tool: unpackers, evidence extractors, declared-BOM parsers, rules, reports |
| `triadbom/i18n/` | user-facing messages (English default, Malay) |
| `data/`, `corpus/` | policy, rule thresholds and corpus selection as editable JSON |
| `bench/`, `experiments/`, `results/` | mutation benchmark, baselines, experiment scripts and their outputs |
| `safeiot/` | contribution in the shape of the SafeIoT pipeline folders |
| `paper/`, `slides/`, `video/` | submission material |
| `docs/` | design decisions and technical notes |

Firmware images are downloaded at run time and verified by SHA-256; they are never stored in this repository.

## Third-party material

`data/schemas/` holds unmodified copies of the official JSON schemas used for validation: CycloneDX 1.6
(`bom-1.6`, `spdx`, `jsf-0.82`; Apache-2.0, from the CycloneDX specification repository) and SARIF 2.1.0
(OASIS, from the OASIS SARIF specification repository).

## License

MIT, see [LICENSE](LICENSE).
