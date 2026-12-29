# tests/test_db_manager_get_findings_hardened.py
"""get_findings must work in sqlite/memory mode via a real SQLite-backed read path.

Previously this file asserted the opposite (get_findings must raise in sqlite
mode, _sqlite_get_findings must not exist) — that pinned the exact bug where
findings written while Postgres was unreachable could never be read back by
/api/scan/{id}/findings or /chains. See db_manager.py's _sqlite_get_findings
and the shared _SQLITE_FINDINGS_SCHEMA for the fix.
"""
import asyncio
import tempfile
from pathlib import Path


def run(coro):
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def _fresh_mgr(mode: str):
    import oneinfinity.core.db_manager as dm
    dm._manager = None
    mgr = dm.DBManager()
    mgr.mode = mode
    mgr._sqlite_path = Path(tempfile.mktemp(suffix=".db"))
    return mgr


def test_get_findings_works_in_sqlite_mode():
    """get_findings must return real data in sqlite mode, not raise."""
    mgr = _fresh_mgr("sqlite")
    stored = run(mgr.check_and_save_finding({
        "finding_id": "f1", "scan_id": "s1", "target": "127.0.0.1",
        "title": "Test", "severity": "high", "vuln_type": "sqli",
        "url": "http://x/1",
    }))
    assert stored is True
    findings = run(mgr.get_findings(scan_id="s1"))
    assert len(findings) == 1
    assert findings[0]["finding_id"] == "f1"


def test_get_findings_works_in_memory_mode():
    """memory mode falls back to the same SQLite-backed read path (no dedicated
    in-memory store exists elsewhere in DBManager), so it must not raise either."""
    mgr = _fresh_mgr("memory")
    findings = run(mgr.get_findings(scan_id="nonexistent"))
    assert findings == []


def test_sqlite_get_findings_method_exists():
    """_sqlite_get_findings must exist on DBManager — it's the SQLite
    counterpart to _pg_get_findings, used by get_findings() in fallback mode."""
    mgr = _fresh_mgr("sqlite")
    assert hasattr(mgr, "_sqlite_get_findings"), \
        "_sqlite_get_findings must exist on DBManager for sqlite-mode reads"


def test_get_findings_filters_by_scan_id_and_severity():
    mgr = _fresh_mgr("sqlite")
    run(mgr.check_and_save_finding({
        "finding_id": "f2", "scan_id": "s2", "target": "t",
        "severity": "low", "vuln_type": "xss", "url": "http://x/2",
    }))
    assert run(mgr.get_findings(scan_id="s2", severity="high")) == []
    matched = run(mgr.get_findings(scan_id="s2", severity="low"))
    assert len(matched) == 1 and matched[0]["finding_id"] == "f2"
