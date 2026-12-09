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
