"""Pitch video build: narration script, timing, captions and the render plan (no ffmpeg, no browser, no network)."""
from __future__ import annotations

import importlib.util
import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VIDEO = ROOT / "video"


def _load(name: str):
    if str(VIDEO) not in sys.path:
        sys.path.insert(0, str(VIDEO))
    spec = importlib.util.spec_from_file_location(f"video_{name}", VIDEO / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


timeline = _load("timeline")
voice_script = _load("voice_script")
compose = _load("compose")
capture = _load("capture")


def fake_voice(text: str, per_char: float = 0.05) -> dict:
    chars = list(text)
    return {"teks": text, "al": {"characters": chars,
                                 "character_start_times_seconds": [i * per_char for i in range(len(chars))],
                                 "character_end_times_seconds": [(i + 1) * per_char for i in range(len(chars))]}}


EDIT = {"fps": 30, "lead_s": 0.3, "tail_s": 0.5, "size": [1920, 1080],
        "captions": {"max_chars": 30, "font": "DejaVu Sans", "font_px": 40, "margin_bottom_px": 120,
                     "box_alpha_hex": "40"}}
CONTENT = {"segments": [{"id": "a", "layout": "L"}, {"id": "b", "screen": "S"}, {"id": "c", "layout": "L"}]}


class TimelineTest(unittest.TestCase):
    def test_segments_are_contiguous_whole_frames(self):
        segs = timeline.segments(CONTENT, {"a": 2.0, "b": 1.0, "c": 3.0}, EDIT)
        self.assertEqual([s["kind"] for s in segs], ["slide", "screen", "slide"])
        self.assertEqual([s["slide"] for s in segs], [1, None, 2])
        for s, nxt in zip(segs, segs[1:]):
            self.assertAlmostEqual(s["start"] + s["dur"], nxt["start"])
        self.assertEqual(segs[0]["frames"], round(2.8 * 30))
        self.assertAlmostEqual(segs[1]["audio_at"], segs[1]["start"] + 0.3)
        self.assertAlmostEqual(timeline.total_seconds(segs), sum(s["frames"] for s in segs) / 30)

    def test_missing_audio_is_an_error(self):
        with self.assertRaises(KeyError):
            timeline.segments(CONTENT, {"a": 1.0}, EDIT)

    def test_phrase_time(self):
        v = fake_voice("Here it is running for real.")
        self.assertAlmostEqual(timeline.phrase_time(v, "running"), 11 * 0.05)
        with self.assertRaises(ValueError):
            timeline.phrase_time(v, "not there")

    def test_word_times_follow_spoken_forms(self):
        v = fake_voice("This is Triad-BOM on Open W R T.")
        words = timeline.word_times("This is TriadBOM on OpenWrt.", v, {"TriadBOM": "Triad-BOM", "OpenWrt": "Open W R T"})
        self.assertEqual([w["w"] for w in words], ["This", "is", "TriadBOM", "on", "OpenWrt."])
        self.assertAlmostEqual(words[2]["a"], 8 * 0.05)
        self.assertTrue(all(a["a"] <= b["a"] for a, b in zip(words, words[1:])))

    def test_unlocated_word_never_goes_backwards(self):
        words = timeline.word_times("alpha zeta beta", fake_voice("alpha beta"), {})
        self.assertEqual(words[1]["a"], words[0]["b"])
        self.assertGreaterEqual(words[2]["a"], words[1]["a"])

    def test_chunks_respect_length_and_keep_every_word(self):
        text = "One two three four five six. Seven eight nine ten eleven twelve thirteen fourteen."
        words = timeline.word_times(text, fake_voice(text), {})
        cards = timeline.chunks(words, 30)
        self.assertTrue(all(len(c["text"]) <= 30 for c in cards))
        self.assertEqual(" ".join(c["text"] for c in cards), text)

    def test_captions_do_not_overlap_and_ass_is_well_formed(self):
        segs = timeline.segments(CONTENT, {"a": 2.0, "b": 2.0, "c": 2.0}, EDIT)
        lines = {"a": "First line here.", "b": "Second line here.", "c": "Third line here."}
        voices = {k: fake_voice(t, 0.1) for k, t in lines.items()}
        cards = timeline.captions(segs, lines, voices, {k: {} for k in lines}, EDIT)
        for k, nxt in zip(cards, cards[1:]):
            self.assertLessEqual(k["b"], nxt["a"])
        self.assertGreaterEqual(cards[1]["a"], segs[1]["audio_at"])
        text = timeline.ass(cards, EDIT)
        self.assertIn("PlayResX: 1920", text)
        self.assertEqual(text.count("Dialogue:"), len(cards))
        self.assertIsNone(re.search(r"[{}\\]", "".join(c["text"] for c in cards)))

    def test_srt_numbers_cards_and_uses_comma_milliseconds(self):
        cards = [{"text": "One two.", "a": 0.5, "b": 1.25}, {"text": "Three.", "a": 61.0, "b": 61.1}]
        text = timeline.srt(cards)
        self.assertEqual(text.split("\n\n")[0], "1\n00:00:00,500 --> 00:00:01,250\nOne two.")
        self.assertIn("2\n00:01:01,000 --> 00:01:01,400\nThree.", text)


class RepoVideoTest(unittest.TestCase):
    """The committed narration and edit list agree with slides/content.json."""

    @classmethod
    def setUpClass(cls):
        cls.content = json.loads((ROOT / "slides" / "content.json").read_text(encoding="utf-8"))
        cls.edit = json.loads((VIDEO / "edit.json").read_text(encoding="utf-8"))
        cls.skrip = json.loads((VIDEO / "narration.json").read_text(encoding="utf-8"))

    def test_skrip_matches_content(self):
        bs = voice_script._slides()
        values = bs.token_values(self.content, ROOT / "results", ROOT)
        self.assertEqual(voice_script.build(self.content, values, bs.fill), self.skrip)

    def test_committed_srt_speaks_the_current_narration(self):
        blocks = (VIDEO / "narration.srt").read_text(encoding="utf-8").strip().split("\n\n")
        said = " ".join(b.split("\n", 2)[2] for b in blocks)
        self.assertEqual(said.split(), " ".join(b["sari"] for b in self.skrip["baris"]).split())

    def test_every_screen_segment_has_an_edit_entry(self):
        screens = [s["id"] for s in self.content["segments"] if "screen" in s]
        self.assertEqual(sorted(screens), sorted(self.edit["screens"]))
        layouts = {s["id"] for s in self.content["segments"] if "layout" in s}
        self.assertTrue(set(self.edit.get("inserts", {})) <= layouts)

    def test_edit_phrases_occur_in_the_narration(self):
        spoken = {b["id"]: (b.get("baca") or b["sari"]).lower() for b in self.skrip["baris"]}
        specs = {**self.edit["screens"], **self.edit.get("inserts", {})}
        for sid, spec in specs.items():
            phrases = [st["at"] for st in spec.get("steps", [])] + ([spec["at"]] if "at" in spec else [])
            for ph in phrases:
                self.assertIn(ph.lower(), spoken[sid], f"{sid}: {ph!r}")

    def test_report_targets_exist(self):
        specs = {**self.edit["screens"], **self.edit.get("inserts", {})}
        for sid, spec in specs.items():
            if spec["kind"] != "report":
                continue
            page = (ROOT / spec["report"]).read_text(encoding="utf-8")
            for st in spec["steps"]:
                ident = (st.get("open") or st["scroll"]).split()[0].lstrip("#")
                self.assertIn(f'id="{ident}"', page, f"{sid}: {ident}")

    def test_voice_settings_are_local_only(self):
        # The voice settings stay on the author's machine (ignored by git); check them only when present.
        path = VIDEO / "garis.json"
        if not path.exists():
            return  # a clean clone has none, by design
        garis = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(garis["video"]["suara"]["bahasa"], "en")
        self.assertTrue(garis["video"]["suara"]["id"])


class RenderPlanTest(unittest.TestCase):
    def test_insert_cuts_inside_the_segment(self):
        edit = dict(EDIT, inserts={"a": {"at": "checks"}})
        segs = timeline.segments(CONTENT, {"a": 3.0, "b": 1.0, "c": 1.0}, edit)
        voices = {"a": fake_voice("It reads and checks it."), "b": fake_voice("x"), "c": fake_voice("y")}
        vparts = compose.parts(segs, edit, voices)
        self.assertEqual([p["kind"] for p in vparts], ["slide", "frames", "frames", "slide"])
        self.assertEqual(vparts[0]["frames"] + vparts[1]["frames"], segs[0]["frames"])
        self.assertEqual(vparts[1]["start_number"], vparts[0]["frames"] + 1)
        self.assertEqual(sum(p["frames"] for p in vparts), sum(s["frames"] for s in segs))

    def test_ffmpeg_args_map_every_part_and_line(self):
        segs = timeline.segments(CONTENT, {"a": 1.0, "b": 1.0, "c": 1.0}, EDIT)
        voices = {k: fake_voice("x") for k in "abc"}
        args = compose.ffmpeg_args(compose.parts(segs, EDIT, voices), segs, EDIT)
        graph = args[args.index("-filter_complex") + 1]
        self.assertIn("concat=n=3:v=1:a=0", graph)
        self.assertIn("amix=inputs=3", graph)
        self.assertIn("subtitles=captions.ass", graph)
        self.assertEqual(args.count("-i"), 6)


    def test_slides_move_and_captures_do_not(self):
        edit = dict(EDIT, slide_motion={"zoom_end": 1.03, "supersample": 2})
        slide = compose.part_filter({"kind": "slide", "src": "s1.png", "frames": 301}, edit)
        self.assertIn("zoompan=z='1+0.03*min(on,300)/300'", slide)
        self.assertIn("scale=3840:2160", slide)
        self.assertIn(":s=1920x1080:fps=30", slide)
        frames = compose.part_filter({"kind": "frames", "src": "x", "frames": 10, "start_number": 1}, edit)
        self.assertNotIn("zoompan", frames)
        self.assertNotIn("zoompan", compose.part_filter({"kind": "slide", "src": "s1.png", "frames": 5}, EDIT))

    def test_committed_edit_list_moves_slides(self):
        edit = json.loads((VIDEO / "edit.json").read_text(encoding="utf-8"))
        self.assertGreater(edit["slide_motion"]["zoom_end"], 1.0)
        self.assertLessEqual(edit["slide_motion"]["zoom_end"], 1.06)


class TerminalReplayTest(unittest.TestCase):
    SPEC = {"prompt": "repo $", "command": "bash run.sh quick", "after": "echo $?", "type_s": 1.0, "hold_s": 2.0}
    RUN = {"rc": 0, "seconds": 20.0, "lines": [[10.0, "first"], [19.5, "done rc 0"]]}

    def test_replay_shows_lines_at_their_scaled_time(self):
        body, badge = capture.terminal_text(self.SPEC, self.RUN, 0.5, 13.0)
        self.assertEqual(badge, "")
        self.assertNotIn("first", body)
        body, badge = capture.terminal_text(self.SPEC, self.RUN, 1.0 + 6.0, 13.0)  # 2x speed: 12 s of the run
        self.assertEqual(badge, "2.0x speed")
        self.assertIn("first", body)
        self.assertNotIn("done", body)
        body, _ = capture.terminal_text(self.SPEC, self.RUN, 12.5, 13.0)
        self.assertIn("done rc 0", body)
        self.assertIn("echo $?", body)


if __name__ == "__main__":
    unittest.main()
