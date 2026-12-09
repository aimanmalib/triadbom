# TriadBOM

Verifying SBOM, CBOM, and AI-BOM claims against IoT firmware evidence.

TriadBOM is our entry for the **SafeIoT Hackathon 2026, Track 2: IoT SBOM, CBOM, and AI-BOM Verification**.
It unpacks a firmware image, extracts what is really inside (packages and ELF libraries, cryptographic
libraries, certificates and keys, embedded AI models), and checks every claim in the vendor's declared
SBOM, CBOM and AI-BOM against that evidence and against each other.

> Status: early development. The unpackers (OpenWrt squashfs/UBI, ESP32 app images) and three layers of
> `triadbom scan` work: SBOM (rules S1-S4, S6, S7 against CycloneDX SBOMs and OpenWrt `profiles.json`),
> CBOM (C1-C5: deprecated primitives, weak keys, certificate status, declared CBOM against evidence,
> embedded private keys) and AI-BOM (A1-A3, DOC1), with the cross-BOM checks X1-X3. Compliance checks,
> the unified BOM and the reports land in the next commits. Results and figures will be generated from
> `results/*.json` only.

## Planned output

Every finding carries at least one piece of evidence and one of three labels:

| Label | Meaning |
|---|---|
| `CONFIRMED` | direct, deterministic evidence (for example a package database entry or a hash match) |
| `NEEDS-REVIEW` | heuristic evidence that a person should check (for example a symbol name or a string) |
| `UNVERIFIABLE` | the evidence cannot be obtained from the image (for example an unknown or encrypted format) |

Formats: canonical JSON, Markdown, SARIF 2.1.0, a single-file HTML report, and one evidence-backed
CycloneDX 1.6 BOM that merges components, cryptographic assets and machine-learning models.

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
uv run triadbom bench -o results/bench.json
uv run triadbom --lang ms --help   # messages and reports in Malay
```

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

## License

MIT, see [LICENSE](LICENSE).
