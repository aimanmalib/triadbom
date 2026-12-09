"""Single-file HTML report: no scripts, no external assets; the stylesheet (``report.css``) is inlined."""

from __future__ import annotations

from html import escape
from pathlib import Path
from typing import Any

from triadbom import __version__, config
from triadbom.i18n import Messages
from triadbom.report_common import by_rule, document_rows, layer_matrix, location, message, short_hash, verdict_counts

CSS_FILE = Path(__file__).resolve().parent / "report.css"


def _e(value: Any) -> str:
    return escape("-" if value is None else str(value))


def _slug(verdict: str) -> str:
    return verdict.lower()


def _chip(msg: Messages, verdict: str, count: int | None = None) -> str:
    label = _e(msg(f"verdict.{verdict}"))
    tail = f" <b>{count}</b>" if count is not None else ""
    return f'<span class="chip v-{_slug(verdict)}">{label}{tail}</span>'


def _documents(scan: dict[str, Any], msg: Messages) -> str:
    items = []
    for row in document_rows(scan):
        kind = "seeded" if row["seeded"] else "supplied"
        tag = f' <span class="tag {kind}">{_e(msg("report." + kind))}</span>'
        items.append(f'<li><b>{_e(msg("bom." + row["bom"]))}</b> {_e(", ".join(row["files"]))}{tag}</li>')
    return f'<ul class="docs">{"".join(items)}</ul>' if items else "-"


def _masthead(scan: dict[str, Any], msg: Messages) -> str:
    image = scan.get("image") or {}
    rows = [(msg("report.format"), f"<code>{_e(image.get('format'))}</code>"),
            ("SHA-256", f'<code class="hash">{_e(image.get("sha256"))}</code>'),
            (msg("report.documents"), _documents(scan, msg)),
            (msg("report.tool"), f"triadbom {_e(scan.get('tool', {}).get('version', __version__))}")]
    meta = "".join(f"<div><dt>{_e(k)}</dt><dd>{v}</dd></div>" for k, v in rows)
    note = ""
    if image.get("verifiable") is False:
        note = f'<p class="warn">{_e(msg("report.unverifiable_image", reason=image.get("reason") or "-"))}</p>'
    return (f'<header class="mast"><p class="kicker">{_e(msg("report.kicker"))}</p>'
            f'<h1>{_e(image.get("image", "-"))}</h1><dl class="meta">{meta}</dl>{note}</header>')


def _tally(scan: dict[str, Any], msg: Messages) -> str:
    cells = []
    for verdict, count in verdict_counts(scan["findings"]).items():
        cells.append(f'<div class="tile v-{_slug(verdict)}"><span class="num">{count}</span>'
                     f'<span class="lbl">{_e(msg(f"verdict.{verdict}"))}</span>'
                     f'<span class="help">{_e(msg(f"verdict.{verdict}.help"))}</span></div>')
    return f'<section aria-labelledby="h-sum"><h2 id="h-sum">{_e(msg("report.summary"))}</h2>' \
           f'<div class="tally">{"".join(cells)}</div>{_layers(scan, msg)}</section>'


def _layers(scan: dict[str, Any], msg: Messages) -> str:
    rows = []
    for lay, counts in layer_matrix(scan["findings"]).items():
        total = sum(counts.values())
        bar = "".join(f'<i class="v-{_slug(v)}" style="width:{100 * n / total:.2f}%"></i>'
                      for v, n in counts.items() if n) if total else '<i class="empty"></i>'
        nums = " ".join(f'<span class="v-{_slug(v)}" title="{_e(msg(f"verdict.{v}"))}">{n}</span>'
                        for v, n in counts.items())
        rows.append(f'<li><span class="lname">{_e(msg(f"layer.{lay}"))}</span><span class="bar" role="img" '
                    f'aria-label="{_e(msg("report.layer_bar", layer=msg(f"layer.{lay}"), total=total))}">{bar}</span>'
                    f'<span class="lnums">{nums}</span></li>')
    return f'<h3>{_e(msg("report.by_layer"))}</h3><ul class="layers">{"".join(rows)}</ul>'


def _compliance(scan: dict[str, Any], msg: Messages) -> str:
    docs = scan.get("compliance") or []
    if not docs:
        return ""
    parts = [f'<section aria-labelledby="h-comp"><h2 id="h-comp">{_e(msg("report.compliance"))}</h2>']
    for doc in docs:
        parts.append(f'<h3><code>{_e(doc["file"])}</code></h3><ul class="std">')
        for std, row in doc["standards"].items():
            pct = 100 * row["elements_met"] / row["elements_checked"] if row["elements_checked"] else 0
            parts.append(
                f'<li><div class="stdhead"><span>{_e(std)}</span><span class="muted">{_e(row["rule"])} · '
                f'{_e(row["status"])}</span></div><span class="meter"><i style="width:{pct:.1f}%"></i></span>'
                f'<div class="stdfoot"><span>{_e(msg("report.elements_met_n", met=row["elements_met"], total=row["elements_checked"]))}'
                f'</span><a href="{_e(row["source_url"])}" rel="noopener">{_e(msg("report.source"))}</a></div></li>')
        parts.append("</ul>")
    parts.append("</section>")
    return "".join(parts)


def _evidence(ev: dict[str, Any]) -> str:
    return (f'<li><code class="loc">{_e(location(ev))}</code> <span class="muted">{_e(ev.get("method"))}'
            f'{" · " + _e(short_hash(ev.get("sha256"))) if ev.get("sha256") else ""}</span></li>')


def _finding(f: dict[str, Any], msg: Messages) -> str:
    claim = f.get("claim")
    claim_html = ""
    if claim:
        claim_html = (f'<p class="claim"><span class="k">{_e(msg("report.claim"))}</span> '
                      f'<code>{_e(claim.get("source_file"))}</code> <code class="muted">{_e(claim.get("source_pointer"))}</code></p>')
    evs = "".join(_evidence(ev) for ev in f["evidence"])
    return (f'<li class="finding">{_chip(msg, f["verdict"])}<p class="msg">{_e(message(msg, f))}</p>{claim_html}'
            f'<p class="k">{_e(msg("report.evidence"))}</p><ul class="evs">{evs}</ul></li>')


def _findings(scan: dict[str, Any], msg: Messages) -> str:
    limit = config.load("report")["rows_per_rule"]["html"]
    groups = by_rule(scan["findings"])
    if not groups:
        return f'<section><h2>{_e(msg("report.findings"))}</h2><p>{_e(msg("report.no_findings"))}</p></section>'
    nav = "".join(f'<a href="#r-{_e(r)}">{_e(r)} <b>{len(items)}</b></a>' for r, items in groups)
    blocks = []
    for rule_id, items in groups:
        counts = verdict_counts(items)
        chips = "".join(_chip(msg, v, n) for v, n in counts.items() if n)
        body = "".join(_finding(f, msg) for f in items[:limit])
        more = f'<p class="more">{_e(msg("report.more_rows", count=len(items) - limit))}</p>' if len(items) > limit else ""
        blocks.append(f'<details id="r-{_e(rule_id)}" class="rule"><summary><span class="rid">{_e(rule_id)}</span>'
                      f'<span class="tax">{_e(items[0]["taxonomy"])}</span><span class="chips">{chips}</span></summary>'
                      f'<ol class="flist">{body}</ol>{more}</details>')
    return (f'<section aria-labelledby="h-find"><h2 id="h-find">{_e(msg("report.findings"))}</h2>'
            f'<nav class="rulenav" aria-label="{_e(msg("report.rules"))}">{nav}</nav>{"".join(blocks)}</section>')


def _legend(msg: Messages) -> str:
    items = "".join(f'<li>{_chip(msg, v)} {_e(msg(f"verdict.{v}.help"))}</li>'
                    for v in config.load("report")["verdict_order"])
    return (f'<footer><h2>{_e(msg("report.labels"))}</h2><p>{_e(msg("report.legend"))}</p><ul class="legend">{items}</ul>'
            f'<p class="muted">{_e(msg("report.footer", version=__version__))}</p></footer>')


def render(scan: dict[str, Any], msg: Messages) -> str:
    image = (scan.get("image") or {}).get("image", "-")
    css = CSS_FILE.read_text(encoding="utf-8")
    return (f'<!doctype html><html lang="{_e(msg.lang)}"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<meta name="color-scheme" content="light dark">'
            f'<title>{_e(msg("report.title"))}: {_e(image)}</title><style>{css}</style></head><body><main>'
            f'{_masthead(scan, msg)}{_tally(scan, msg)}{_compliance(scan, msg)}{_findings(scan, msg)}{_legend(msg)}'
            f'</main></body></html>\n')
