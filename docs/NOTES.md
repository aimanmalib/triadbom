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
