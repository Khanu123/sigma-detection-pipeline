"""Load the OTRF recordings used as test data."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def load_zip(path: Path) -> list[dict]:
    events: list[dict] = []
    with zipfile.ZipFile(path) as zf:
        for name in zf.namelist():
            if name.endswith(".json") and "__MACOSX" not in name:
                with zf.open(name) as fh:
                    events.extend(json.loads(line) for line in fh if line.strip())
    return events


def datasets() -> dict[str, list[dict]]:
    """Map dataset name (zip stem, e.g. 'case01_lsass_comsvcs') to its events."""
    return {p.stem: load_zip(p) for p in sorted(DATA_DIR.glob("*.zip"))}


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
