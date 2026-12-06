"""Source integrity manifest: SHA-256 of every source file.

`python manage.py integrity-update` rewrites the manifest after intended changes.
`python manage.py integrity-check` (also run at start-up) reports any file that
was modified, added or removed since then.
"""
import hashlib
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
MANIFEST_FILE = BASE_DIR / "integrity_manifest.json"

_ROOT_PATTERNS = ("*.py", "schema.sql", "requirements.txt")
_TREE_DIRS = ("templates", "static", "tests")
_SKIP_SUFFIXES = {".pyc"}


def _tracked_files() -> list[Path]:
    files: set[Path] = set()
    for pattern in _ROOT_PATTERNS:
        files.update(BASE_DIR.glob(pattern))
    for folder in _TREE_DIRS:
        root = BASE_DIR / folder
        if root.is_dir():
            files.update(p for p in root.rglob("*") if p.is_file())
    return sorted(
        p for p in files
        if p.suffix not in _SKIP_SUFFIXES and "__pycache__" not in p.parts and not p.name.startswith(".")
    )


def _hash_file(path: Path) -> str:
    # Line endings are normalised so the same sources match on Windows and macOS/Linux.
    data = path.read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def build_manifest() -> dict:
    return {
        "algorithm": "sha256",
        "files": {p.relative_to(BASE_DIR).as_posix(): _hash_file(p) for p in _tracked_files()},
    }


def write_manifest() -> int:
    manifest = build_manifest()
    MANIFEST_FILE.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return len(manifest["files"])


def verify() -> tuple[bool, dict]:
    """Returns (ok, {"modified": [...], "missing": [...], "unexpected": [...]})."""
    report = {"modified": [], "missing": [], "unexpected": []}
    if not MANIFEST_FILE.exists():
        report["missing"].append(MANIFEST_FILE.name)
        return False, report
    expected = json.loads(MANIFEST_FILE.read_text(encoding="utf-8")).get("files", {})
    current = build_manifest()["files"]
    for name, digest in expected.items():
        if name not in current:
            report["missing"].append(name)
        elif current[name] != digest:
            report["modified"].append(name)
    report["unexpected"] = sorted(set(current) - set(expected))
    return not any(report.values()), report
