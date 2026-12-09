"""Record a command's output with per-line timestamps (for the terminal segment of the pitch video).

  python3 video/record_run.py OUT.json -- bash safeiot/pipeline_harness/triadbom/run.sh quick

Runs the command under a pseudo-terminal so output is line buffered, and writes
{"cmd", "rc", "seconds", "lines": [[seconds_since_start, text], ...]}.
"""
from __future__ import annotations

import json
import os
import pty
import subprocess
import sys
import time


def record(cmd: list[str]) -> dict:
    t0 = time.monotonic()
    rows: list[list] = []
    master, slave = pty.openpty()
    proc = subprocess.Popen(cmd, stdout=slave, stderr=slave, stdin=subprocess.DEVNULL, close_fds=True)
    os.close(slave)
    buf = b""
    while True:
        try:
            data = os.read(master, 4096)
        except OSError:
            break
        if not data:
            break
        buf += data
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            rows.append([round(time.monotonic() - t0, 2), line.decode(errors="replace").rstrip("\r")])
    if buf:
        rows.append([round(time.monotonic() - t0, 2), buf.decode(errors="replace").rstrip("\r")])
    rc = proc.wait()
    os.close(master)
    return {"cmd": cmd, "rc": rc, "seconds": round(time.monotonic() - t0, 2), "lines": rows}


def main(argv: list[str]) -> int:
    if len(argv) < 3 or argv[1] != "--":
        print(__doc__, file=sys.stderr)
        return 2
    rec = record(argv[2:])
    with open(argv[0], "w", encoding="utf-8") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    print(f"rc {rec['rc']} in {rec['seconds']} s, {len(rec['lines'])} lines", file=sys.stderr)
    return rec["rc"]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
