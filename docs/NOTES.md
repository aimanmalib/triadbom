# Technical notes

Working notes that support the paper and the decisions in [DECISIONS.md](DECISIONS.md). Sources are public.

## Slide template
- `slides/template.pptx` is the official SafeIoT slide template, exported as PPTX from
  <https://docs.google.com/presentation/d/1Spw4jJY4EMfca-S9v5YgR1F6E7alMJ3g0vhYLiVTcyE> on 2026-12-09.
  It provides five event layouts (Cover, Section Divider, Dark Content, Light Content, Two Column);
  `tests/test_slides_template.py` checks that they are present.

## Authorship metadata
- `LICENSE`, `CITATION.cff` and `pyproject.toml` name "The TriadBOM authors" until the author line of the
  paper is final; they are updated together with the paper.

## Data locations
- Downloaded firmware and tool binaries are kept in a local cache directory outside the repository
  (default `~/.cache/triadbom/`) and are removed after evidence extraction.

## Corpus selection (OpenWrt 25.12.6)
- `python corpus/fetch_openwrt.py --write-lock` reads the twelve official `profiles.json` files and writes
  `corpus/openwrt.lock.json`: every selected image with its URL, size and the SHA-256 published by OpenWrt.
  All twelve sub-targets listed in `corpus/openwrt.json` were available on 2026-12-09; none was replaced.
- The 24.10.4 comparison set pins the same ath79/generic profile ids as the 25.12.6 set.

## Unpacker check on real images (2026-12-09)
- One image from each of the twelve sub-targets, all fifteen bcm53xx devices (TRX, CHK, LXL and UBI
  containers) and one 24.10.4 ath79 image were downloaded, verified against `profiles.json`, unpacked
  and deleted. Every one produced a readable root filesystem. These runs were a smoke test; corpus
  results are produced by the experiment scripts.
- `unsquashfs` cannot create device nodes without root privileges and exits with status 2 on the
  standard OpenWrt `/dev/console` entry; the rest of the tree is extracted, so the exit status is
  recorded in the unpack details rather than treated as a failure.

## SBOM layer check on a real image (2026-12-09)
- Image: OpenWrt 25.12.6 ath79/generic `tplink_archer-c7-v5` sysupgrade (SHA-256 `0ec9643b...be9d`), declared
  documents: the target SBOM `openwrt-25.12.6-ath79-generic.bom.cdx.json` (CycloneDX 1.4, 145 components,
  no dependencies, no hashes or suppliers) and the device entry in `profiles.json`.
- The image's apk database lists 157 packages. By exact name, 29 are not in the SBOM and 104 versions differ.
  With the normalisation in DECISIONS D8, 17 of the 29 are the same libraries declared without their ABI
  suffix (5 by unique origin, 12 by ABI strip, reported NEEDS-REVIEW); the remaining 12 (kernel modules and
  two firmware blobs) are all device packages from `profiles.json`, so they are a granularity gap of a
  target-wide SBOM. Of the version differences, 116 differ only by the packaging release or build hash
  (S3a) and 5 kernel-module packages carry a backports version the SBOM does not show (S3b).
- The same check on the 24.10.4 image of the same device (opkg database) gives the same pattern.
- These were smoke runs of `triadbom scan`; corpus numbers come from the experiment scripts.

## Corpus runs (2026-12-09)
- First pass (SBOM layer only, record format D9): every image in `corpus/openwrt.lock.json` (the 25.12.6 set and
  the 24.10.4 ath79 comparison set) scanned one at a time against the target SBOM and the device entry in
  `profiles.json`; no image failed to unpack. Aggregate: `results/rq1_sbom_partial.json`.
- Full pass (D17): `python experiments/rq1_audit.py` re-scanned the same images with every layer (SBOM, CBOM,
  AI), one fresh process per image, re-checking findings with Syft and openssl while the image was unpacked.
  Records are in `evidence/openwrt/`, the aggregate in `results/rq1.json`, the cost study in
  `results/rq4_cost.json` (`python experiments/rq4_cost.py`), the figures in `figures/`.
- Almost every undeclared package is a granularity gap (a device package the target-wide SBOM does not list);
  S2 (declared but not installed) occurs only as granularity gaps, for example `swconfig` and `uboot-envtools`
  on 24.10.4 ath79 devices that do not ship them.
- The second-tool check agreed on every checked finding (counts in `results/rq1.json`). Syft reads the same
  package database, so this confirms the image-side evidence (package present, installed version), not the
  declared side; expired certificates (C3) were re-checked with openssl on the same file. A first single-image
  trial matched only exact names and disagreed on ABI-suffixed packages (for example `libjson-c`,
  installed under a numbered name); the check now accepts a name plus a version number suffix with the same version.
- One image (mvebu/cortexa9 `fortinet_fg-52e`) failed its SHA-256 check on the first download and verified on
  the retry; no image is missing.
- Timings come from a shared host whose load varies; download time depends on the mirror and is reported apart.

## Voice PE AI-BOM run (2026-12-09)
- `python corpus/fetch_havpe.py` scanned the 26.6.0, 26.9.0 and 26.11.0 OTA images against their release
  manifest, device YAML and the five declared models (decisions: DECISIONS D10). Reports are in
  `evidence/havpe/`, the summary in `results/havpe_evidence.json`.
- Every release embeds five TFLite models and all five match a declared model file byte for byte, so there is
  no A1 or X3 finding. The 26.11.0 ELF is bound to its image by `app_elf_sha256`; it registers a kernel for
  every operator the models use (no A3 kernel finding).
- The 26.11.0 binary reports ESPHome `2026.11.0b4`, a pre-release, while its release notes mention an update
  to ESPHome 2026.9.0 (DOC1, needs review). The 26.9.0 binary reports ESPHome 2026.6.0, which its notes
  name as the new minimum.
- The model manifests carry no licence, training data, intended use, metrics or hash (A2); the model
  repositories carry an Apache-2.0 licence (A2 needs review). No SBOM declares the TFLite Micro runtime (X2).

## CBOM layer check (2026-12-09)
- Archer C7 v5 (ath79/generic), the unpacked root filesystems of 25.12.6 and 24.10.4 with the target SBOM
  (decisions: DECISIONS D11). Crypto library: mbedtls (`libmbedcrypto`, `libmbedtls`), declared in the SBOM,
  so no X1 finding. Dropbear compiles 11 (25.12.6) and 10 (24.10.4) SSH algorithm names; none is deprecated
  except `ssh-rsa`, which is ambiguous (C1 needs review). DES and 3DES symbols in `libmbedcrypto` and MD5 code in
  six binaries are C1 needs review. No private key; no CBOM supplied (C4).
- The CA bundle (`/etc/ssl/certs/ca-certificates.crt`) holds 121 trust anchors in 25.12.6 and 150 in 24.10.4;
  two of the 24.10.4 anchors had expired at scan time (C3, role `trust-anchor`). The CBOM layer took under
  two seconds per image on the shared host (the cost study, RQ4, measures it under controlled conditions).
- Voice PE (all three releases): mbedtls is linked (`esp-tls-mbedtls`), AES and SHA-256 constant tables are
  present, no PEM certificate or key is embedded. With no SBOM, X1 is confirmed; C4 needs review because the
  only evidence is heuristic. Reports: `evidence/havpe/`.

## Minimum-element sources (2026-12-09)
- NTIA, The Minimum Elements For a Software Bill of Materials (2021): seven data fields, table on p. 9.
  <https://www.ntia.gov/sites/default/files/publications/sbom_minimum_elements_report_0.pdf>
- CISA, 2025 Minimum Elements for a Software Bill of Materials, public comment draft (August 2025): eleven data
  fields. <https://www.cisa.gov/sites/default/files/2025-08/2025_CISA_SBOM_Minimum_Elements.pdf>. The draft
  itself notes that agencies may confirm SBOM completeness "using binary analysis tools to detect components
  not listed in the SBOM" (Discussion, Validation), which is the check the SBOM layer performs.
- BSI TR-03183-2 v2.1.0 (2025-08-20): required fields in 5.2.1 and 5.2.2, CycloneDX 1.6 or higher (section 4),
  CycloneDX mapping in Appendix 8.2.
  <https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03183/BSI-TR-03183-2_v2_1_0.pdf?__blob=publicationFile>

## Regulatory motivation sources (read 2026-12-09, cited in the paper introduction)
- EU Cyber Resilience Act, Regulation (EU) 2024/2847, OJ L, 2024/2847, 20.11.2024, Annex I Part II point (1):
  manufacturers shall "identify and document vulnerabilities and components contained in products with digital
  elements, including by drawing up a software bill of materials in a commonly used and machine-readable format
  covering at the very least the top-level dependencies of the products".
  <https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng>
- NIST IR 8425 (September 2022), section 2.2.2, Documentation: the developer documents "All hardware and
  software components, from all sources (e.g., open source, propriety third-party, internally developed) used to
  create the IoT product". <https://doi.org/10.6028/NIST.IR.8425>
- NIST IR 8259A (May 2020): the device core baseline (device identification, device configuration, data
  protection, logical access to interfaces, software update, cybersecurity state awareness) that IR 8425 profiles.
  It does not mention an SBOM; the paper cites it only as the baseline. <https://doi.org/10.6028/NIST.IR.8259A>

## Compliance and CVE lookups on the OpenWrt target SBOMs (2026-12-09)
- `python experiments/compliance_openwrt.py` checks the thirteen target SBOMs of the corpus
  (`results/compliance_openwrt.json`). They are CycloneDX 1.4 with a timestamp and no author, tools, suppliers,
  hashes or dependency graph, so no document meets any of the three lists.
- `python experiments/s5_openwrt.py` looks up every distinct declared CPE in NVD (`results/s5_openwrt.json`).
  The kernel CPEs match thousands of CVEs; many of them concern code a router build does not enable, and
  OpenWrt backports fixes, which is why S5 never confirms.

## Unified BOM and reports on real scans (2026-12-09)

- TP-Link Archer C7 v5, OpenWrt 25.12.6 (target SBOM + `profiles.json`): the scan takes about 5 s; the unified
  BOM has 297 components (158 libraries, 137 cryptographic assets of which 121 are CA certificates, 2
  version-string applications) and passes the CycloneDX 1.6 schema. The SARIF log (606 results) passes the
  SARIF 2.1.0 schema. The HTML report is about 105 KB.
- Home Assistant Voice PE 26.11.0: 12 components (5 machine-learning models, 3 frameworks, 2 cryptographic
  assets, the application and its crypto library); valid.
- HTML checked in WebKit (iPhone 13 profile, 320 px and 1440 px wide), with every rule expanded and the page
  scrolled: the document is never wider than the viewport.
