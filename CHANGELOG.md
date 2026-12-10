# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- IoT domain corpus (`corpus/domains.json`, `corpus/domains.lock.json`, `corpus/fetch_domains.py`): public images
  of other device classes (IP camera, smart plugs, LoRa node, vision sensor, edge-AI cameras, voice satellite),
  pinned by SHA-256; `results/rq5_domains.json` is re-derived offline from `evidence/domains/`. Paper App. E.
- MicroPython ROMFS reader (`triadbom/unpack/romfs.py`) and recognition of ESP8266 images, which are now
  `UNVERIFIABLE` with the reason `esp8266_no_build_descriptor`.
- Held-out evaluation (`bench/run_heldout.py`, `data/heldout.json`, `corpus/heldout.lock.json`): the rules were
  frozen at tag `rules-frozen-1`, then one run with a new seed on OpenWrt 23.05.6 devices and a Voice PE release
  that development never used; `results/rq2_heldout.json` gives Wilson 95% intervals and lists every miss and
  false positive, and `results/manual_sample.json` records a seeded sample of real findings re-derived with
  grep, sed, jq, readelf or openssl (command and output per finding; the first pass is kept). Paper Sec. 5,
  Table "RQ2 on development and unseen bases". `GITHUB_TOKEN`, when set, is sent to the GitHub API only.
- Package-database checks S8-S11 (`triadbom/rules/sbom_db.py`): code files no installed package owns, listed
  files absent from the image, file digests that differ from the apk database (opkg: `UNVERIFIABLE`, it records
  none), and installed versions later than the publisher's feed index (`scan --package-index`; OpenWrt indexes
  pinned in `corpus/openwrt-index.lock.json` by `corpus/fetch_index.py`).
- Colluding-database operators CD1/CD2 (`data/collusion.json`, `bench/run_collusion.py`): the SBOM and the
  image's package database are edited together; `results/rq2_collusion.json` reports detection before and after
  S8-S11 and the new rules on the unmodified bases. Paper Appendix D.
- Post-quantum readiness view: algorithm and certificate key classes in `data/algorithms.json`,
  `experiments/rq1_pqc.py` re-evaluates the corpus from stored evidence into `results/rq1_pqc.json`, and the paper
  reports it in Sec. 5 and Appendix C.

## [0.1.0] - 2026-12-09

First release, submitted to the SafeIoT Hackathon 2026, Track 2.

### Added

- Unpackers for OpenWrt squashfs and UBI images and ESP32 application images; unknown formats are reported
  as unverifiable with an entropy profile.
- Evidence extraction: package databases, ELF dependencies, version strings, cryptographic libraries,
  symbols and constants, certificates and keys, embedded TFLite models.
- Crypto libraries compiled into another program (LibTomCrypt and LibTomMath inside dropbear), found by
  data-table markers that survive stripping; X1 reports them for review (`experiments/rq1_static_crypto.py`).
- Rules S1-S7 (SBOM), C1-C5 (CBOM), A1-A3 and DOC1 (AI-BOM), cross-BOM checks X1-X3 and minimum-element
  compliance P1-P3 (NTIA 2021, CISA 2025 draft, BSI TR-03183-2).
- Reports as canonical JSON, Markdown, SARIF 2.1.0 and single-file HTML (English and Malay), plus one
  evidence-backed CycloneDX 1.6 BOM.
- Labelled mutation benchmark (`bench/`), baseline adapters, experiment scripts and frozen results.
- `safeiot/` contribution folders and a pipeline harness (`run.sh quick|full`). The folders also run when copied
  into a clone of the SafeIoT pipeline repository: they then install this tagged release.
