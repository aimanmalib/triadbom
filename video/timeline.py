"""Timing for the pitch video: segment start times, word times from the voice alignment, and burned captions.

Pure functions (no ffmpeg, no browser) so they are unit tested. Inputs:
  content  slides/content.json      segment order, slide or screen
  edit     video/edit.json          lead/tail padding, fps, caption style
  voice    video/work/suara/<id>.json  {"teks": spoken text, "al": {"characters", "character_start_times_seconds",
                                        "character_end_times_seconds"}} written by the voice tool, one per line
"""
from __future__ import annotations

import re


def segments(content: dict, durations: dict[str, float], edit: dict) -> list[dict]:
    """[{id, kind, slide, start, dur, audio_at}]; each segment = lead + narration + tail, snapped to whole frames."""
    fps, lead, tail = edit["fps"], edit["lead_s"], edit["tail_s"]
    out, t, slide = [], 0, 0
    for seg in content["segments"]:
        sid = seg["id"]
        if sid not in durations:
            raise KeyError(f"no narration audio for segment {sid}")
        frames = round((lead + durations[sid] + tail) * fps)
        if "layout" in seg:
            slide += 1
            kind, number = "slide", slide
        else:
            kind, number = "screen", None
        out.append({"id": sid, "kind": kind, "slide": number, "start": t / fps, "dur": frames / fps,
                    "frames": frames, "audio_at": t / fps + lead})
        t += frames
    return out


def total_seconds(segs: list[dict]) -> float:
    return segs[-1]["start"] + segs[-1]["dur"] if segs else 0.0


def phrase_time(voice: dict, phrase: str) -> float:
    """Start time (s, from the start of the line's audio) of the first occurrence of `phrase` in the spoken text."""
    text = "".join(voice["al"]["characters"]).lower()
    i = text.find(phrase.lower())
    if i < 0:
        raise ValueError(f"phrase {phrase!r} not in narration {text[:60]!r}...")
    return float(voice["al"]["character_start_times_seconds"][i])


def word_times(written: str, voice: dict, spoken_forms: dict[str, str]) -> list[dict]:
    """Time every written word of a caption line: [{w, a, b}] in seconds from the start of the line's audio.

    `spoken_forms` maps a written name to how it was read aloud (video/voice_script.py PRONOUNCE); a word that
    cannot be located keeps the end time of the previous word so captions never go backwards."""
    al = voice["al"]
    text = "".join(al["characters"]).lower()
    starts, ends = al["character_start_times_seconds"], al["character_end_times_seconds"]
    out, cursor, last = [], 0, 0.0
    for m in re.finditer(r"\S+", written):
        w = m.group()
        core = w.strip(".,:;?!")
        key = spoken_forms.get(core, core).lower()
        i = text.find(key, cursor) if key else -1
        if i < 0:
            out.append({"w": w, "a": last, "b": last})
            continue
        cursor = i + len(key)
        a, b = float(starts[i]), float(ends[cursor - 1])
        out.append({"w": w, "a": a, "b": b})
        last = b
    return out


def chunks(words: list[dict], max_chars: int) -> list[dict]:
    """Group timed words into caption cards of at most `max_chars`, breaking after sentence punctuation first."""
    cards, cur = [], []

    def flush():
        if cur:
            cards.append({"text": " ".join(x["w"] for x in cur), "a": cur[0]["a"], "b": cur[-1]["b"]})
            cur.clear()

    for w in words:
        if cur and len(" ".join(x["w"] for x in cur + [w])) > max_chars:
            flush()
        cur.append(w)
        if w["w"].endswith((".", "?", "!", ":")) and len(" ".join(x["w"] for x in cur)) > max_chars // 3:
            flush()
    flush()
    return cards


def _ts(s: float) -> str:
    cs = max(0, int(round(s * 100)))
    return f"{cs // 360000}:{cs // 6000 % 60:02d}:{cs // 100 % 60:02d}.{cs % 100:02d}"


def ass(cards: list[dict], edit: dict) -> str:
    """Advanced SubStation captions (white on a translucent dark box, bottom centre, one line per card)."""
    c, (w, h) = edit["captions"], edit["size"]
    head = [
        "[Script Info]", "ScriptType: v4.00+", f"PlayResX: {w}", f"PlayResY: {h}", "WrapStyle: 2", "",
        "[V4+ Styles]",
        "Format: Name, Fontname, Fontsize, PrimaryColour, SecondaryColour, OutlineColour, BackColour, Bold, Italic, "
        "Underline, StrikeOut, ScaleX, ScaleY, Spacing, Angle, BorderStyle, Outline, Shadow, Alignment, MarginL, "
        "MarginR, MarginV, Encoding",
        f"Style: Cap,{c['font']},{c['font_px']},&H00FFFFFF,&H00FFFFFF,&H{c['box_alpha_hex']}141414,"
        f"&H{c['box_alpha_hex']}141414,0,0,0,0,100,100,0,0,3,12,0,2,{c.get('margin_left_px', 80)},"
        f"{c.get('margin_right_px', 80)},{c['margin_bottom_px']},1",
        "", "[Events]", "Format: Layer, Start, End, Style, Name, MarginL, MarginR, MarginV, Effect, Text",
    ]
    lines = [f"Dialogue: 0,{_ts(k['a'])},{_ts(max(k['b'], k['a'] + 0.4))},Cap,,0,0,0,,{k['text']}" for k in cards]
    return "\n".join(head + lines) + "\n"


def _srt_ts(s: float) -> str:
    ms = round(s * 1000)
    return f"{ms // 3600000:02d}:{ms // 60000 % 60:02d}:{ms // 1000 % 60:02d},{ms % 1000:03d}"


def srt(cards: list[dict]) -> str:
    """SubRip captions with the same cards and timings as the burned ASS captions (for players and uploads)."""
    blocks = [f"{i}\n{_srt_ts(k['a'])} --> {_srt_ts(max(k['b'], k['a'] + 0.4))}\n{k['text']}\n"
              for i, k in enumerate(cards, 1)]
    return "\n".join(blocks)


def captions(segs: list[dict], lines: dict[str, str], voices: dict[str, dict], spoken: dict[str, dict[str, str]],
             edit: dict) -> list[dict]:
    """Caption cards for the whole video, on the video clock; each card ends before the next one starts."""
    cards = []
    for s in segs:
        words = word_times(lines[s["id"]], voices[s["id"]], spoken[s["id"]])
        for k in chunks(words, edit["captions"]["max_chars"]):
            cards.append({"text": k["text"], "a": s["audio_at"] + k["a"], "b": s["audio_at"] + k["b"] + 0.25})
    for k, nxt in zip(cards, cards[1:]):
        k["b"] = min(k["b"], nxt["a"])
    return cards
