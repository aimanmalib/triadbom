"""Stage and render the pitch video: slides + captured screens + narration + burned English captions.

  uv run python video/compose.py probe  --voice video/work/suara --out WORK        # WORK/durations.json (ffprobe)
  uv run python video/compose.py stage  --voice video/work/suara --slides PNGDIR --frames FRAMES --out WORK
  (cd WORK && bash render.sh OUTDIR)                                             # one ffmpeg pass -> OUTDIR/raw.mp4

`stage` copies everything the render needs into WORK (slide PNGs, frame folders, narration MP3s, captions.ass,
a caption font) and writes render.sh, so the encode can run on any machine with ffmpeg and libass.
Loudness normalisation happens afterwards on raw.mp4.
"""
from __future__ import annotations

import argparse
import json
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import timeline  # noqa: E402
import voice_script  # noqa: E402

FONT_CANDIDATES = ["/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"]


def probe(voice_dir: Path, content: dict) -> dict[str, float]:
    out = {}
    for seg in content["segments"]:
        mp3 = voice_dir / f"{seg['id']}.mp3"
        r = subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(mp3)],
                           capture_output=True, text=True, check=True)
        out[seg["id"]] = round(float(r.stdout.strip()), 3)
    return out


def cut_frame(seg: dict, insert: dict, voice: dict, fps: int) -> int:
    """Frame index (0-based, segment clock) where a slide segment cuts to its inserted capture."""
    t = seg["audio_at"] - seg["start"] + timeline.phrase_time(voice, insert["at"])
    return max(1, min(seg["frames"] - 1, round(t * fps)))


def parts(segs: list[dict], edit: dict, voices: dict) -> list[dict]:
    """Video inputs in order: {kind: slide|frames, src, frames, start_number}."""
    fps, out = edit["fps"], []
    for s in segs:
        ins = edit.get("inserts", {}).get(s["id"])
        if s["kind"] == "screen":
            out.append({"kind": "frames", "src": s["id"], "frames": s["frames"], "start_number": 1})
        elif ins:
            k = cut_frame(s, ins, voices[s["id"]], fps)
            out.append({"kind": "slide", "src": f"s{s['slide']}.png", "frames": k})
            out.append({"kind": "frames", "src": s["id"], "frames": s["frames"] - k, "start_number": k + 1})
        else:
            out.append({"kind": "slide", "src": f"s{s['slide']}.png", "frames": s["frames"]})
    return out


def part_filter(p: dict, edit: dict) -> str:
    """Scale one input to the output size. Slides get the slow push-in from edit.json `slide_motion` (zoom 1 -> zoom_end
    over the part, on a supersampled copy so the crop moves in sub-pixel steps); a still slide would read as a frozen frame."""
    fps, (w, h) = edit["fps"], edit["size"]
    motion = edit.get("slide_motion")
    if p["kind"] != "slide" or not motion:
        return f"scale={w}:{h},setsar=1,fps={fps}"
    ss, dz, n = int(motion["supersample"]), float(motion["zoom_end"]) - 1, max(1, p["frames"] - 1)
    return (f"scale={w * ss}:{h * ss},setsar=1,zoompan=z='1+{dz:g}*min(on,{n})/{n}':x='iw/2-iw/zoom/2':y='ih/2-ih/zoom/2'"
            f":d=1:s={w}x{h}:fps={fps}")


def ffmpeg_args(vparts: list[dict], segs: list[dict], edit: dict) -> list[str]:
    fps, (w, h) = edit["fps"], edit["size"]
    args, filt = ["ffmpeg", "-hide_banner", "-nostats", "-loglevel", "warning", "-y"], []
    for i, p in enumerate(vparts):
        if p["kind"] == "slide":
            args += ["-loop", "1", "-framerate", str(fps), "-i", f"slides/{p['src']}"]
        else:
            args += ["-framerate", str(fps), "-start_number", str(p["start_number"]), "-i", f"frames/{p['src']}/f%05d.jpg"]
        filt.append(f"[{i}:v]{part_filter(p, edit)},trim=end_frame={p['frames']},setpts=PTS-STARTPTS[v{i}]")
    n = len(vparts)
    for j, s in enumerate(segs):
        args += ["-i", f"voice/{s['id']}.mp3"]
        ms = round(s["audio_at"] * 1000)
        filt.append(f"[{n + j}:a]aresample=48000,aformat=channel_layouts=stereo,adelay={ms}|{ms}[a{j}]")
    total = timeline.total_seconds(segs)
    filt.append("".join(f"[v{i}]" for i in range(n)) + f"concat=n={n}:v=1:a=0[vc]")
    filt.append("[vc]subtitles=captions.ass:fontsdir=fonts,format=yuv420p[v]")
    filt.append("".join(f"[a{j}]" for j in range(len(segs))) +
                f"amix=inputs={len(segs)}:normalize=0:duration=longest,apad,atrim=end={total:.3f}[a]")
    return args + ["-filter_complex", ";".join(filt), "-map", "[v]", "-map", "[a]", "-c:v", "libx264", "-preset", "medium",
                   "-crf", "18", "-r", str(fps), "-c:a", "aac", "-b:a", "192k", "-t", f"{total:.3f}",
                   "-movflags", "+faststart", "$OUT/raw.mp4"]


def stage(args, edit: dict, content: dict) -> int:
    work: Path = args.out
    durations = json.loads((work / "durations.json").read_text(encoding="utf-8"))
    segs = timeline.segments(content, durations, edit)
    voices = {s["id"]: json.loads((args.voice / f"{s['id']}.json").read_text(encoding="utf-8")) for s in segs}
    skrip = json.loads((HERE / "narration.json").read_text(encoding="utf-8"))
    lines = {b["id"]: b["sari"] for b in skrip["baris"]}
    spoken = {s["id"]: voice_script.spoken_forms(s["id"]) for s in segs}
    cards = timeline.captions(segs, lines, voices, spoken, edit)
    (work / "captions.ass").write_text(timeline.ass(cards, edit), encoding="utf-8")
    (work / "captions.srt").write_text(timeline.srt(cards), encoding="utf-8")
    (HERE / "narration.srt").write_text(timeline.srt(cards), encoding="utf-8")  # tracked copy next to the script
    for sub in ("slides", "voice", "fonts"):
        (work / sub).mkdir(parents=True, exist_ok=True)
    for s in segs:
        shutil.copy2(args.voice / f"{s['id']}.mp3", work / "voice" / f"{s['id']}.mp3")
        if s["slide"]:
            shutil.copy2(args.slides / f"s{s['slide']}.png", work / "slides" / f"s{s['slide']}.png")
    font = next((Path(f) for f in FONT_CANDIDATES if Path(f).is_file()), None)
    if font is None:
        raise FileNotFoundError("no caption font found")
    shutil.copy2(font, work / "fonts" / font.name)
    frames = work / "frames"
    if args.frames.resolve() != frames.resolve():
        shutil.copytree(args.frames, frames, dirs_exist_ok=True)
    vparts = parts(segs, edit, voices)
    for p in vparts:
        if p["kind"] == "frames":
            need = p["start_number"] + p["frames"] - 1
            if not (frames / p["src"] / f"f{need:05d}.jpg").is_file():
                raise FileNotFoundError(f"frames/{p['src']} has fewer than {need} frames")
    cmd = " ".join(shlex.quote(a) if a != "$OUT/raw.mp4" else '"$OUT/raw.mp4"' for a in ffmpeg_args(vparts, segs, edit))
    (work / "render.sh").write_text("#!/usr/bin/env bash\nset -eu\nOUT=${1:-.}\nmkdir -p \"$OUT\"\n" + cmd + "\n",
                                    encoding="utf-8")
    plan = {"seconds": round(timeline.total_seconds(segs), 3), "segments": segs, "parts": vparts, "captions": len(cards)}
    (work / "plan.json").write_text(json.dumps(plan, indent=1) + "\n", encoding="utf-8")
    print(f"staged {len(vparts)} video parts, {len(cards)} captions, {plan['seconds']} s", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("step", choices=["probe", "stage"])
    ap.add_argument("--voice", type=Path, default=HERE / "work" / "suara")
    ap.add_argument("--slides", type=Path)
    ap.add_argument("--frames", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    edit = json.loads((HERE / "edit.json").read_text(encoding="utf-8"))
    content = json.loads((ROOT / "slides" / "content.json").read_text(encoding="utf-8"))
    args.out.mkdir(parents=True, exist_ok=True)
    if args.step == "probe":
        d = probe(args.voice, content)
        (args.out / "durations.json").write_text(json.dumps(d, indent=1) + "\n", encoding="utf-8")
        segs = timeline.segments(content, d, edit)
        print(f"{len(d)} lines, video {timeline.total_seconds(segs):.1f} s", file=sys.stderr)
        return 0
    return stage(args, edit, content)


if __name__ == "__main__":
    sys.exit(main())
