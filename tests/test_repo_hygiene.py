"""The public tree carries no internal planning references and no local voice settings.

Runs on the files on disk (no git needed), so it also holds in a clean export of the repository.
"""
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE_DIRS = ("triadbom", "bench", "corpus", "data", "docs", "experiments", "safeiot", "slides", "tests", "video")
SUFFIXES = {".py", ".json", ".md", ".sh", ".tex", ".toml", ".yml", ".yaml"}
SKIP_PARTS = {"schemas", "work", "out", "__pycache__", "4_analysis_output"}
# Built from parts so this file does not match itself.
INTERNAL = re.compile(r"\b" + "P" + r"RD\b|\(" + "K" + r"\d{1,2}\b|eleven" + "_v3")
VOICE_LOCAL = ("video/garis.json", "video/JANA.json", "video/skrip.json")


def source_files():
    for d in SOURCE_DIRS:
        for p in (ROOT / d).rglob("*"):
            if p.is_file() and p.suffix in SUFFIXES and not SKIP_PARTS & set(p.relative_to(ROOT).parts):
                yield p


class HygieneTest(unittest.TestCase):
    def test_no_internal_planning_references(self):
        hits = []
        for p in source_files():
            if p.name in {Path(v).name for v in VOICE_LOCAL} and p.parent.name == "video":
                continue  # local-only files, ignored by git
            for n, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                if INTERNAL.search(line):
                    hits.append(f"{p.relative_to(ROOT)}:{n}")
        self.assertEqual(hits, [])

    def test_voice_settings_are_ignored_by_git(self):
        ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        for path in VOICE_LOCAL:
            self.assertIn(path, ignored)

    def test_voice_settings_are_not_tracked(self):
        # Only meaningful inside a git checkout; a clean export has no index to inspect.
        if not (ROOT / ".git").exists() or not shutil.which("git"):
            return
        env = {"PATH": "/usr/bin:/bin"}  # no inherited GIT_DIR / GIT_INDEX_FILE from a hook
        out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "--", *VOICE_LOCAL],
                             capture_output=True, text=True, env=env, check=True).stdout.split()
        self.assertEqual(out, [])

    def test_narration_files_have_english_names(self):
        names = {p.name for p in (ROOT / "video").glob("narration.*")}
        self.assertTrue({"narration.md", "narration.json"} <= names)


if __name__ == "__main__":
    unittest.main()
