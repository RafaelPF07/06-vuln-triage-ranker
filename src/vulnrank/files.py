"""Reading files of the scanned project, which is untrusted. PLUMBING.

A project can contain symlinks and include lines that point anywhere on this machine, files in
odd encodings and broken TOML. Nothing outside the project is read, and a bad file becomes one
clear message instead of a traceback.
"""

from __future__ import annotations

import codecs
import tomllib
from pathlib import Path
from typing import Any


class InputError(ValueError):
    """A project file cannot be used. The message names the file."""


def is_inside(path: Path, root: Path) -> bool:
    """True if path, with symlinks and ".." resolved, is below root."""
    return path.resolve().is_relative_to(root.resolve())


def read_text(path: Path) -> str:
    """Text of a requirements file. `pip freeze > file` in Windows PowerShell writes UTF-16."""
    data = path.read_bytes()
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", errors="replace")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def load_toml(path: Path) -> dict[str, Any]:
    try:
        return tomllib.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, RecursionError) as exc:
        raise InputError(f"{Path(path).name} cannot be read: {exc}") from exc
