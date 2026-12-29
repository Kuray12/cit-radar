"""Every text of the interface needs a translation in every language that can be chosen."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.skipif(not (ROOT / "frontend/src").exists(), reason="the interface is not part of the backend image")
def test_dictionaries_are_complete():
    spec = importlib.util.spec_from_file_location("i18n", ROOT / "scripts" / "i18n.py")
    i18n = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(i18n)
    wanted, files = i18n.keys(), sorted(i18n.OUT.glob("??.js"))
    assert [f.stem for f in files] == ["es", "fr", "id", "ja", "zh"]
    assert {f.stem: i18n.problems(wanted, i18n.read(f)) for f in files} == {f.stem: [] for f in files}
