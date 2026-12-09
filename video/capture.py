"""Capture the screen segments of the pitch video as numbered JPEG frames (Playwright, Chromium).

  uv run python video/capture.py --run RUN.json --voice video/work/suara --out DIR

* report segments: the committed HTML report is opened in a 1280x720 viewport at 1.5x (1920x1080 frames); the
  page is scrolled and rule sections are opened by real clicks, each step timed to a phrase of the narration
  (video/edit.json `steps`), with a visible pointer.
* terminal segment: a recorded `run.sh quick` (RUN.json: {"cmd", "rc", "seconds", "lines": [[t, text], ...]},
  written by video/record_run.py) replayed with its real line timings, sped up to fit the narration; the
  speed-up is printed on screen.
Frames are written as DIR/<segment>/f00001.jpg ... at edit.json `fps`, exactly `frames` per segment.
"""
from __future__ import annotations

import argparse
import html
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import timeline  # noqa: E402

POINTER_CSS = """
#tb-pointer{position:fixed;left:0;top:0;width:22px;height:22px;margin:-3px 0 0 -3px;z-index:99999;pointer-events:none;
 background:no-repeat url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='22' height='22'><path d='M3 2 L3 18 L7.5 14 L10.5 20.5 L13 19.4 L10.2 13 L16 13 Z' fill='white' stroke='black' stroke-width='1.4'/></svg>")}
#tb-pointer.down::after{content:"";position:absolute;left:-10px;top:-10px;width:26px;height:26px;border-radius:50%;
 border:3px solid #f28b30;}
"""


def ease(x: float) -> float:
    x = min(1.0, max(0.0, x))
    return x * x * (3 - 2 * x)


def report_plan(steps: list[dict], voice: dict, audio_at: float, edit: dict) -> list[dict]:
    """Narration phrases -> step times on the segment clock (seconds from the segment start)."""
    plan = []
    for st in steps:
        t = audio_at + timeline.phrase_time(voice, st["at"])
        plan.append({**st, "t": t})
    return sorted(plan, key=lambda s: s["t"])


def capture_report(page, seg: dict, spec: dict, voice: dict, edit: dict, out: Path) -> None:
    fps = edit["fps"]
    page.goto((ROOT / spec["report"]).resolve().as_uri())
    page.add_style_tag(content=POINTER_CSS)
    page.evaluate("""() => { const p = document.createElement('div'); p.id = 'tb-pointer';
        p.style.transform = 'translate(980px, 560px)'; document.body.appendChild(p); }""")
    vw, vh = edit["viewport"]
    plan = report_plan(spec["steps"], voice, seg["audio_at"] - seg["start"], edit)
    scroll_s, cursor_s, top = edit["scroll_s"], edit["cursor_s"], edit["top_offset_px"]
    pointer = [vw * 0.76, vh * 0.78]
    state = {"y0": 0.0, "y1": 0.0, "t0": 0.0, "p0": list(pointer), "p1": list(pointer), "pt0": 0.0}
    done = set()
    out.mkdir(parents=True, exist_ok=True)
    for f in range(seg["frames"]):
        t = f / fps
        for i, st in enumerate(plan):
            begin = st["t"] - scroll_s - (cursor_s if "open" in st else 0.0)
            if i in done or t < begin:
                continue
            done.add(i)
            sel = st.get("open") or st["scroll"]
            box = page.evaluate("""(sel) => { const e = document.querySelector(sel);
                const s = e.tagName === 'DETAILS' ? e.querySelector('summary') : e;
                const r = s.getBoundingClientRect(); return [r.left + scrollX, r.top + scrollY, r.width, r.height]; }""",
                                sel)
            max_y = page.evaluate("document.documentElement.scrollHeight") - vh
            state.update(y0=page.evaluate("scrollY"), y1=max(0.0, min(max_y, box[1] - top)), t0=t)
            if "open" in st:
                target_y = box[1] - state["y1"] + box[3] / 2
                st["pointer"] = [box[0] + min(box[2] * 0.5, 260), target_y]
        y = state["y0"] + (state["y1"] - state["y0"]) * ease((t - state["t0"]) / scroll_s)
        page.evaluate("(y) => window.scrollTo(0, y)", y)
        for st in plan:
            if "open" not in st or "pointer" not in st:
                continue
            a = st["t"] - cursor_s
            if a <= t < st["t"] + 0.5:
                k = ease((t - a) / cursor_s)
                pointer = [pointer[0] + (st["pointer"][0] - pointer[0]) * k, pointer[1] + (st["pointer"][1] - pointer[1]) * k]
            if not st.get("clicked") and t >= st["t"]:
                st["clicked"] = True
                page.mouse.click(*st["pointer"])
        down = any(st.get("clicked") and t - st["t"] < 0.35 for st in plan if "open" in st)
        page.evaluate("""([x, y, d]) => { const p = document.getElementById('tb-pointer');
            p.style.transform = `translate(${x}px, ${y}px)`; p.className = d ? 'down' : ''; }""", [pointer[0], pointer[1], down])
        page.screenshot(path=str(out / f"f{f + 1:05d}.jpg"), type="jpeg", quality=edit["jpeg_quality"])


TERMINAL_HTML = """<!doctype html><meta charset="utf-8"><style>
html,body{margin:0;height:100%;background:#0f1b22;}
.win{position:absolute;inset:34px 40px 44px 40px;background:#0b1419;border:1px solid #2c4652;border-radius:12px;overflow:hidden}
.bar{height:38px;background:#16262e;display:flex;align-items:center;gap:9px;padding:0 16px;color:#9fb6c1;
 font:600 15px/1 "DejaVu Sans",sans-serif}
.dot{width:12px;height:12px;border-radius:50%;background:#2f4652}
.bar .t{margin-left:12px}
pre{margin:0;padding:22px 26px;color:#d9e6ea;font:21px/1.55 "DejaVu Sans Mono",monospace;white-space:pre-wrap;word-break:break-all}
.p{color:#5fc4e8}.ok{color:#7fd88f}.dim{color:#7d949e}
.badge{position:absolute;right:62px;top:56px;background:#f28b30;color:#10181c;font:700 17px/1 "DejaVu Sans",sans-serif;
 padding:9px 14px;border-radius:7px}
.note{position:absolute;left:66px;bottom:58px;color:#9fb6c1;font:16px/1.3 "DejaVu Sans",sans-serif}
</style><div class="win"><div class="bar"><span class="dot"></span><span class="dot"></span><span class="dot"></span>
<span class="t">bash</span></div><pre id="o"></pre></div><div class="badge" id="b"></div><div class="note" id="n"></div>"""


def terminal_text(spec: dict, run: dict, t: float, seg_dur: float) -> tuple[str, str]:
    """(html of the terminal body, badge text) at segment time t."""
    type_s, hold_s = spec["type_s"], spec["hold_s"]
    play = seg_dur - type_s - hold_s
    speed = run["seconds"] / play
    cmd = spec["command"]
    typed = cmd[: int(len(cmd) * min(1.0, t / type_s))]
    body = f'<span class="p">{html.escape(spec["prompt"])}</span> {html.escape(typed)}'
    if t < type_s:
        return body + "█", ""
    rt = min(run["seconds"], (t - type_s) * speed)
    shown = [html.escape(line) for at, line in run["lines"] if at <= rt and line.strip()]
    body += "\n" + "\n".join(shown)
    if rt < run["seconds"]:
        body += ("\n" if shown else "") + f'<span class="dim">running ... {rt:4.1f} s</span>'
        return body, f"{speed:.1f}x speed"
    body += (f'\n<span class="p">{html.escape(spec["prompt"])}</span> {html.escape(spec["after"])}'
             f'\n<span class="ok">{run["rc"]}</span>')
    return body, f"{speed:.1f}x speed"


def capture_terminal(page, seg: dict, spec: dict, run: dict, edit: dict, out: Path) -> float:
    page.set_content(TERMINAL_HTML)
    play = seg["dur"] - spec["type_s"] - spec["hold_s"]
    speed = run["seconds"] / play
    page.evaluate("(n) => document.getElementById('n').textContent = n", spec["note"].format(speed=f"{speed:.1f}"))
    out.mkdir(parents=True, exist_ok=True)
    for f in range(seg["frames"]):
        body, badge = terminal_text(spec, run, f / edit["fps"], seg["dur"])
        page.evaluate("([b, s]) => { document.getElementById('o').innerHTML = b; const e = document.getElementById('b');"
                      " e.textContent = s; e.style.display = s ? 'block' : 'none'; }", [body, badge])
        page.screenshot(path=str(out / f"f{f + 1:05d}.jpg"), type="jpeg", quality=edit["jpeg_quality"])
    return speed


def load_voices(voice_dir: Path, content: dict) -> dict:
    return {seg["id"]: json.loads((voice_dir / f"{seg['id']}.json").read_text(encoding="utf-8"))
            for seg in content["segments"]}


def main(argv: list[str] | None = None) -> int:
    from playwright.sync_api import sync_playwright

    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run", type=Path, required=True)
    ap.add_argument("--voice", type=Path, default=HERE / "work" / "suara")
    ap.add_argument("--durations", type=Path, required=True, help="JSON {segment: audio seconds} from compose.py --probe")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--only", action="append")
    args = ap.parse_args(argv)
    edit = json.loads((HERE / "edit.json").read_text(encoding="utf-8"))
    content = json.loads((ROOT / "slides" / "content.json").read_text(encoding="utf-8"))
    voices = load_voices(args.voice, content)
    durations = json.loads(args.durations.read_text(encoding="utf-8"))
    segs = timeline.segments(content, durations, edit)
    run = json.loads(args.run.read_text(encoding="utf-8"))
    vw, vh = edit["viewport"]
    info = {}
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": vw, "height": vh}, device_scale_factor=edit["scale"])
        for seg in segs:
            spec = edit["screens"].get(seg["id"]) or edit.get("inserts", {}).get(seg["id"])
            if args.only and seg["id"] not in args.only:
                continue
            if seg["kind"] == "screen" and spec is None:
                raise KeyError(f"screen segment {seg['id']} has no entry in video/edit.json")
            if spec is None:
                continue
            out = args.out / seg["id"]
            if spec["kind"] == "terminal":
                info[seg["id"]] = {"speed": round(capture_terminal(page, seg, spec, run, edit, out), 2)}
            else:
                capture_report(page, seg, spec, voices[seg["id"]], edit, out)
                info[seg["id"]] = {"report": spec["report"]}
            info[seg["id"]]["frames"] = seg["frames"]
            print(f"{seg['id']}: {seg['frames']} frames", file=sys.stderr)
        browser.close()
    (args.out / "capture.json").write_text(json.dumps(info, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
