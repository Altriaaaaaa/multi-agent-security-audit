"""Source file discovery and language detection utilities."""

from __future__ import annotations

from pathlib import Path
from typing import Iterator

EXTENSION_MAP: dict[str, tuple[str, ...]] = {
    "c": (".c", ".h", ".cpp", ".cc", ".cxx", ".hpp"),
    "python": (".py",),
    "java": (".java",),
}

DEFAULT_IGNORE_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".cache",
        "node_modules",
        "dist",
        "build",
        ".claude",
        "vector_db",
        "codeql",
    }
)


def detect_language(file_path: str | Path) -> str | None:
    """Return canonical language identifier for *file_path*, or None if unsupported."""
    suffix = Path(file_path).suffix.lower()
    for lang, exts in EXTENSION_MAP.items():
        if suffix in exts:
            return lang
    return None


def find_source_files(
    target_path: str | Path,
    languages: list[str] | None = None,
    *,
    ignore_dirs: frozenset[str] = DEFAULT_IGNORE_DIRS,
) -> Iterator[Path]:
    """Yield source files from a single file or recursively from a directory."""
    root = Path(target_path)
    allowed_langs = set(languages) if languages else set(EXTENSION_MAP.keys())

    if root.is_file():
        lang = detect_language(root)
        if lang and lang in allowed_langs:
            yield root
        return

    if not root.is_dir():
        return

    allowed_exts: set[str] = set()
    for lang in allowed_langs:
        allowed_exts.update(EXTENSION_MAP.get(lang, ()))

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in ignore_dirs for part in path.relative_to(root).parts[:-1]):
            continue
        if path.suffix.lower() in allowed_exts:
            yield path
