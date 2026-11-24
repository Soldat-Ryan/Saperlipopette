from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

import synth  # noqa: E402

from saperlipopette import db  # noqa: E402


@pytest.fixture
def fixtures(tmp_path: Path) -> dict[str, Path]:
    """Synthetic exports (all formats) freshly written in a temp folder."""
    return synth.write_all(tmp_path)


@pytest.fixture
def conn(tmp_path: Path):
    c = db.connect(tmp_path / "ws" / "test.db", create=True)
    yield c
    c.close()
