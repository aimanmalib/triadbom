# Contributing to TriadBOM

Thank you for helping. TriadBOM checks declared SBOM, CBOM and AI-BOM claims against evidence read from a
firmware image, so every change has to keep two promises: each finding carries at least one piece of
evidence, and each finding carries exactly one label (`CONFIRMED`, `NEEDS-REVIEW`, `UNVERIFIABLE`, or
`NONE-FOUND` when nothing was found to check).

## Set up

```sh
git clone https://github.com/aimanmalib/triadbom.git
cd triadbom
uv sync --group dev
uv run python -m unittest discover -s tests -t .
```

Linux with `unsquashfs` and `mksquashfs` (package `squashfs-tools`) is needed for the OpenWrt tests;
`openssl` is optional (its baseline tests skip without it). Tests never use the network.

## Ground rules

- No firmware images, private keys, real certificates or vendor BOMs in the repository. Tests build small
  synthetic fixtures at run time (a mini squashfs with `mksquashfs`, a tiny TFLite flatbuffer, keys and
  certificates generated with `cryptography`).
- Firmware content is read, never executed: no `exec`, `eval` or subprocess on files from an image.
- Values that someone may want to change (thresholds, algorithm lists, policy element lists, corpus
  selection) live in `data/*.json` or `corpus/*.json`, not in code.
- User-facing text lives in `triadbom/i18n/en.json` and `triadbom/i18n/ms.json`; both files must have the
  same keys (a test checks this).
- Source files stay under 800 lines; split a module before it grows past that.

## Add a device or firmware format

1. Write an unpacker in `triadbom/unpack/<format>.py` that returns an `UnpackResult` (see
   `triadbom/unpack/__init__.py`). Put magic numbers and limits in `data/unpack.json`.
2. Hook it into `unpack()` in the same file. Formats that cannot be opened must end as a single
   `UNVERIFIABLE` finding, not as a guess (TriadBOM does no generic carving).
3. Add a test that builds a synthetic image of that format in a temporary folder.
4. To add devices to the OpenWrt corpus, edit `corpus/openwrt.json`; downloads are pinned by SHA-256 in
   `corpus/openwrt.lock.json`.

## Add a declared-BOM format

Parsers live in `triadbom/declared/` and turn a document into the claim model of `triadbom/model.py`.
`claims.load()` picks the parser; unsupported documents raise `UnsupportedDocument` so the CLI can say so.

## Add a rule

1. Add the rule ID, its Track 2 taxonomy class and its label logic to `data/rules.json`.
2. Implement it in the matching module of `triadbom/rules/` (`sbom.py`, `cbom.py`, `aibom.py`, `cross.py`,
   `compliance.py`). Return `Finding` objects with evidence attached.
3. Add a positive test, a negative test and a label test.
4. If the rule detects a new kind of mismatch, add a mutation operator to `bench/mutate.py` and
   `data/bench.json` so the benchmark measures it.

## Pull requests

Keep them small, describe how you tested, and make sure the test suite passes. By contributing you agree
that your contribution is licensed under the MIT License of this repository.
