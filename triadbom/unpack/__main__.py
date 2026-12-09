"""Pre-processing stage on its own: ``python -m triadbom.unpack IMAGE WORKDIR``.

Unpacks one firmware image into WORKDIR (squashfs root filesystem, ESP32 app segments, or an entropy
profile for an unknown blob) and prints the unpack summary as JSON. ``triadbom scan`` runs the same step
internally, so this entry point exists for pipelines that keep the stages apart.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from triadbom.unpack import unpack


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m triadbom.unpack", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image", type=Path, help="firmware image")
    ap.add_argument("workdir", type=Path, help="directory for the unpacked content (created if missing)")
    args = ap.parse_args(argv)
    if not args.image.is_file():
        print(f"File not found: {args.image}", file=sys.stderr)
        return 2
    result = unpack(args.image, args.workdir).to_dict()
    result["image"] = args.image.name
    print(json.dumps(result, indent=2, default=str))
    return 0 if result["verifiable"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
