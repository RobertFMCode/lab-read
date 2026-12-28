import pytest

from lab_read import audit


@pytest.fixture(autouse=True)
def audit_log(tmp_path, monkeypatch):
    """Every test writes its audit lines to its own file, never /var/log."""
    path = tmp_path / "audit.json"
    monkeypatch.setattr(audit, "PATH", str(path))
    return path
