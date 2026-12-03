"""Remove build, test and cache artefacts from a folder (cross-platform replacement for rm -rf).

Usage: python tools/clean.py <folder>
"""

import shutil
import sys
from pathlib import Path

DIRECTORIES = ("target", "build_src", ".pybuilder", "__pycache__", ".pytest_cache", "htmlcov")
FILES = (".coverage", "coverage.xml")


def clean(folder):
    """Delete the generated folders and files below ``folder`` and report what was removed."""
    removed = 0
    for path in sorted(Path(folder).rglob("*"), key=lambda p: len(p.parts), reverse=True):
        if path.is_dir() and path.name in DIRECTORIES:
            shutil.rmtree(path, ignore_errors=True)
            removed += 1
        elif path.is_file() and path.name in FILES:
            path.unlink()
            removed += 1
    print(f"Cleaned {removed} generated item(s) under {Path(folder).resolve()}")


if __name__ == "__main__":
    clean(sys.argv[1] if len(sys.argv) > 1 else ".")
