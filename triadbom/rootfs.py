"""Safe access to an unpacked root filesystem.

OpenWrt images contain absolute symlinks (``/etc/os-release -> /usr/lib/os-release``). Following them
on the analysis host would read host files, so every path is resolved inside the root here.
"""

from __future__ import annotations

import os
from pathlib import Path, PurePosixPath
from typing import Iterator

MAX_HOPS = 16


def resolve(root: Path, path: str) -> Path | None:
    """Resolve the image path ``path`` inside ``root``; None for loops or missing targets."""
    parts = list(PurePosixPath("/" + path.lstrip("/")).parts[1:])
    done: list[str] = []
    hops = 0
    while parts:
        part = parts.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            if done:
                done.pop()
            continue
        candidate = root.joinpath(*done, part)
        if candidate.is_symlink():
            hops += 1
            if hops > MAX_HOPS:
                return None
            target = os.readlink(candidate)
            if target.startswith("/"):
                done = []
            parts = list(PurePosixPath(target).parts) + parts
            if target.startswith("/"):
                parts = parts[1:]
            continue
        done.append(part)
    final = root.joinpath(*done)
    return final if final.exists() else None


def image_path(root: Path, path: Path) -> str:
    """The "/"-rooted path of ``path`` as seen inside the image."""
    return "/" + path.relative_to(root).as_posix()


def walk_files(root: Path) -> Iterator[Path]:
    """Regular files under ``root`` in a stable order; symlinks are not followed."""
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            path = Path(dirpath, name)
            if path.is_file() and not path.is_symlink():
                yield path
