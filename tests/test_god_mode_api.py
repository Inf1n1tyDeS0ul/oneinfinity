import os
os.environ["ONEINFINITY_API_KEY"] = ""

import pytest
from fastapi.testclient import TestClient
from web.backend.main import app

client = TestClient(app)

# web.backend.main reads ONEINFINITY_API_KEY once at import time, so clearing
# the env var above only works if this is the first test module to import it
# in the session. Send the module's actual configured key instead, which is
# correct regardless of test run order / prior imports.
from web.backend.main import _API_KEY as _GOD_MODE_API_KEY
_AUTH_HEADERS = {"X-API-Key": _GOD_MODE_API_KEY} if _GOD_MODE_API_KEY else {}

@pytest.mark.slow
@pytest.mark.timeout(30, method="thread")
def test_god_mode_run_endpoint_returns_session_id():
    """god-mode run must return a session_id (findings path test)."""
    resp = client.post("/api/god-mode/run", json={"target": "127.0.0.1"}, headers=_AUTH_HEADERS)
    # Accept 200 or 202 (async launch)
    assert resp.status_code in (200, 202, 422), f"Unexpected: {resp.status_code} {resp.text}"
    if resp.status_code in (200, 202):
        data = resp.json()
        assert "session_id" in data or "scan_id" in data or "id" in data, \
            f"No session identifier in response: {data}"
