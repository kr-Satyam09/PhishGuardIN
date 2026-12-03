import os
import tempfile
from pathlib import Path
import pytest

_TEST_DB = str(Path(tempfile.gettempdir()) / "phishguard_pytest.db")
for _var in ("DATABASE_PATH", "DB_PATH", "SQLITE_PATH"):
    os.environ.setdefault(_var, _TEST_DB)

from scam_explainer.config import settings


@pytest.fixture(autouse=True)
def isolate_test_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Keep unit tests fast, offline, and isolated from the live scam_explainer.db."""
    monkeypatch.setattr(settings, "gemini_api_key", "")
    monkeypatch.setattr(settings, "enable_rdap_lookup", False)

    test_db = str(tmp_path / "test_scam_explainer.db")
    for field_name in getattr(type(settings), "model_fields", {}):
        if "db" in field_name.lower() or "database" in field_name.lower():
            monkeypatch.setattr(settings, field_name, test_db)