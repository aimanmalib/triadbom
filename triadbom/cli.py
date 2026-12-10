"""Command-line entry point: ``triadbom scan|bench|unify|report``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Callable, Sequence

from triadbom import __version__
from triadbom.i18n import DEFAULT_LANG, Messages, available

EXIT_OK = 0
EXIT_INPUT = 2  # bad arguments or missing input (argparse uses 2 as well)
EXIT_NOT_READY = 3  # sub-command registered but not implemented in this build

REPORT_FORMATS = ("json", "md", "sarif", "html")


def _pre_parse_lang(argv: Sequence[str]) -> str:
    """Read --lang before building the real parser so that help text is localised."""
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--lang", default=DEFAULT_LANG, choices=available())
    known, _ = pre.parse_known_args(argv)
    return known.lang


def build_parser(msg: Messages) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="triadbom", description=msg("cli.description"))
    parser.add_argument("--lang", default=DEFAULT_LANG, choices=available(), help=msg("cli.lang_help"))
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}", help=msg("cli.version_help"))
    sub = parser.add_subparsers(dest="command", required=True, metavar="{scan,bench,unify,report}")

    scan = sub.add_parser("scan", help=msg("cli.scan_help"), description=msg("cli.scan_help"))
    scan.add_argument("image", type=Path, help=msg("cli.scan_image_help"))
    scan.add_argument("--bom", type=Path, action="append", default=[], help=msg("cli.scan_bom_help"))
    scan.add_argument("--elf", type=Path, help=msg("cli.scan_elf_help"))
    scan.add_argument("--nvd", action="store_true", help=msg("cli.scan_nvd_help"))
    scan.add_argument("--package-index", type=Path, action="append", default=[], metavar="INDEX",
                      help=msg("cli.scan_index_help"))
    scan.add_argument("--model-license", action="append", default=[], metavar="MANIFEST=SPDX",
                      help=msg("cli.scan_model_license_help"))
    scan.add_argument("-o", "--output", type=Path, help=msg("cli.output_help"))

    bench = sub.add_parser("bench", help=msg("cli.bench_help"), description=msg("cli.bench_help"))
    bench.add_argument("--config", type=Path, help=msg("cli.bench_config_help"))
    bench.add_argument("-o", "--output", type=Path, help=msg("cli.output_help"))

    unify = sub.add_parser("unify", help=msg("cli.unify_help"), description=msg("cli.unify_help"))
    unify.add_argument("input", type=Path, help=msg("cli.unify_input_help"))
    unify.add_argument("-o", "--output", type=Path, help=msg("cli.output_help"))

    report = sub.add_parser("report", help=msg("cli.report_help"), description=msg("cli.report_help"))
    report.add_argument("input", type=Path, help=msg("cli.report_input_help"))
    report.add_argument("--format", choices=REPORT_FORMATS, default="md", help=msg("cli.report_format_help"))
    report.add_argument("-o", "--output", type=Path, help=msg("cli.output_help"))
    return parser


def _input_paths(args: argparse.Namespace) -> list[Path]:
    paths = [getattr(args, name) for name in ("image", "input") if getattr(args, name, None) is not None]
    paths.extend(getattr(args, "bom", []) or [])
    if getattr(args, "elf", None) is not None:
        paths.append(args.elf)
    if getattr(args, "config", None) is not None:
        paths.append(args.config)
    return paths


def _scan(args: argparse.Namespace, msg: Messages) -> int:
    from triadbom.scan import run

    return run(args, msg)


def _bench(args: argparse.Namespace, msg: Messages) -> int:
    from triadbom.bench.runner import cli

    return cli(args, msg)


def _unify(args: argparse.Namespace, msg: Messages) -> int:
    from triadbom.unified import run

    return run(args, msg)


def _report(args: argparse.Namespace, msg: Messages) -> int:
    from triadbom.report import run

    return run(args, msg)


# Sub-command handlers; each later module replaces its entry when it lands.
HANDLERS: dict[str, Callable[[argparse.Namespace, Messages], int]] = {
    "scan": _scan,
    "bench": _bench,
    "unify": _unify,
    "report": _report,
}


def main(argv: Sequence[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    msg = Messages(_pre_parse_lang(argv))
    args = build_parser(msg).parse_args(argv)
    for path in _input_paths(args):
        if not path.exists():
            print(msg("cli.missing_file", path=path), file=sys.stderr)
            return EXIT_INPUT
    return HANDLERS[args.command](args, msg)


if __name__ == "__main__":
    raise SystemExit(main())
