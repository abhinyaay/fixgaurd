"""
Shared helpers for the FixGuard Python layer.

- Walking a project tree while skipping vendored / generated directories
- Glob-style ignore patterns from the user's configuration
- Unified diff generation that is always well-formed (every line ends with
  a newline, "No newline at end of file" markers where needed)
"""

from __future__ import annotations

import difflib
import fnmatch
import hashlib
import os
import re
import shutil
import subprocess
from typing import Iterable, Iterator

# Directories that are never worth scanning: dependencies, build output,
# virtualenvs, VCS metadata and FixGuard's own state.
DEFAULT_EXCLUDED_DIRS = frozenset({
    "node_modules", ".git", ".hg", ".svn", "dist", "build", "out", "coverage",
    ".next", ".nuxt", ".fixguard", ".prooffix", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", ".tox", ".venv", "venv", "env", ".idea",
    ".vscode", "vendor", "target",
})

# Lock files produce nothing but noise.
DEFAULT_EXCLUDED_FILES = frozenset({
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
    "Pipfile.lock", "Cargo.lock", "composer.lock",
})

SUPPRESSION_MARKER = "fixguard-ignore"


def is_ignored(path: str, base: str, ignore: Iterable[str] | None) -> bool:
    """Return True if ``path`` matches one of the user's ignore globs."""
    if not ignore:
        return False
    rel = os.path.relpath(path, base).replace(os.sep, "/")
    for pattern in ignore:
        pattern = pattern.strip()
        if not pattern:
            continue
        if fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(os.path.basename(rel), pattern):
            return True
        # "dir/**" style patterns match everything below dir
        if pattern.endswith("/**") and (rel == pattern[:-3] or rel.startswith(pattern[:-2])):
            return True
    return False


def iter_files(
    target: str,
    extensions: tuple[str, ...],
    ignore: Iterable[str] | None = None,
) -> Iterator[str]:
    """Yield files under ``target`` with one of ``extensions``.

    ``target`` may be a single file, yielded when its extension matches
    (or when no extensions are given).
    """
    ignore = list(ignore or [])
    if os.path.isfile(target):
        if not extensions or target.endswith(extensions):
            yield target
        return

    for root, dirs, filenames in os.walk(target):
        # Prune in place so os.walk never descends into excluded dirs.
        dirs[:] = sorted(
            d for d in dirs
            if d not in DEFAULT_EXCLUDED_DIRS
            and not is_ignored(os.path.join(root, d), target, ignore)
        )
        for filename in sorted(filenames):
            if filename in DEFAULT_EXCLUDED_FILES or filename.endswith((".min.js", ".map")):
                continue
            if extensions and not filename.endswith(extensions):
                continue
            path = os.path.join(root, filename)
            if is_ignored(path, target, ignore):
                continue
            yield path


def read_lines(path: str) -> list[str] | None:
    """Read a text file keeping line endings; None if unreadable."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace", newline="") as handle:
            return handle.readlines()
    except OSError:
        return None


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def make_unified_diff(original: list[str], updated: list[str], file: str) -> str:
    """Build a unified diff where every emitted line ends with a newline.

    ``difflib.unified_diff`` emits a final line that lacks a trailing
    newline as-is, which glues it onto the next diff line when joined.
    We normalise that and add git's marker instead.
    """
    display = os.path.relpath(file) if os.path.isabs(file) else file
    if display.startswith(".."):
        display = os.path.basename(file)
    display = display.replace(os.sep, "/")
    out: list[str] = []
    for line in difflib.unified_diff(original, updated, fromfile=f"a/{display}", tofile=f"b/{display}"):
        if line.endswith("\n"):
            out.append(line)
        else:
            out.append(line + "\n")
            if line[:1] in ("-", "+", " ") and not line.startswith(("---", "+++")):
                out.append("\\ No newline at end of file\n")
    return "".join(out)


def tool_available(name: str) -> bool:
    return shutil.which(name) is not None


def local_node_bin(start: str, name: str) -> str | None:
    """Find ``node_modules/.bin/<name>`` walking up from ``start``."""
    current = os.path.abspath(start if os.path.isdir(start) else (os.path.dirname(start) or "."))
    while True:
        candidate = os.path.join(current, "node_modules", ".bin", name)
        if os.path.exists(candidate):
            return candidate
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent


def env_var_name(identifier: str) -> str:
    """Turn ``apiKey`` / ``api_key`` / ``API_KEY`` into ``API_KEY``."""
    name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", identifier)
    name = re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_")
    return name.upper() or "SECRET"


def git_ignored(path: str) -> bool:
    """True when ``path`` is inside a git work tree and git ignores it."""
    if not tool_available("git"):
        return False
    directory = os.path.dirname(os.path.abspath(path))
    try:
        result = subprocess.run(
            ["git", "check-ignore", "-q", os.path.abspath(path)],
            cwd=directory, capture_output=True, timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0
