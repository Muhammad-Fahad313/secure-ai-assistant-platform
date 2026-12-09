import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))


@pytest.fixture(autouse=True)
def isolated_logs(tmp_path, monkeypatch):
    import gateway
    import tools
    monkeypatch.setattr(tools, "OUTBOX", tmp_path / "outbox.jsonl")
    monkeypatch.setattr(gateway, "AUDIT", tmp_path / "audit.jsonl")