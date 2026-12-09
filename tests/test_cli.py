import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from triadbom import __version__, cli, i18n


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(list(argv))
        except SystemExit as exc:  # argparse --help / --version / usage errors
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class CliSkeleton(unittest.TestCase):
    def test_version(self):
        code, out, _ = run("--version")
        self.assertEqual(code, 0)
        self.assertIn(__version__, out)

    def test_all_subcommands_registered(self):
        self.assertEqual(set(cli.HANDLERS), {"scan", "bench", "unify", "report"})
        for name in cli.HANDLERS:
            with self.subTest(name=name):
                code, out, _ = run(name, "--help")
                self.assertEqual(code, 0)
                self.assertIn(name, out)

    def test_help_is_localised(self):
        for lang in ("en", "ms"):
            with self.subTest(lang=lang):
                code, out, _ = run("--lang", lang, "--help")
                self.assertEqual(code, 0)
                self.assertIn(i18n.Messages(lang)("cli.lang_help"), " ".join(out.split()))

    def test_missing_input_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "absent.bin"
            code, _, err = run("scan", str(missing))
        self.assertEqual(code, cli.EXIT_INPUT)
        self.assertIn(str(missing), err)

    def test_unimplemented_subcommand_exits_distinctly(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "scan.json"
            src.write_text("{}", encoding="utf-8")
            code, _, err = run("--lang", "ms", "report", str(src), "--format", "sarif")
        self.assertEqual(code, cli.EXIT_NOT_READY)
        self.assertIn(i18n.Messages("ms")("cli.not_ready", command="report"), err)

    def test_requires_subcommand(self):
        code, _, _ = run()
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
