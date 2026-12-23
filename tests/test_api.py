import threading
import time

import pytest
from fastapi.testclient import TestClient

from repodoctor_core import api, proc
from repodoctor_core.models import ScanError, Tools
from repodoctor_core.scanner import Worker
from repodoctor_core.store import Store

ME = {"x-repodoctor": "1"}
REPORT = {"score": {"total": 77}}


@pytest.fixture
def server(tmp_path):
    """The real server and worker, with a made-up scan that waits until the test lets it go."""
    gate = threading.Event()

    def fake(target, folder, tools, checks, cancel, progress):
        while not gate.wait(0.02):
            cancel.check()
        if target.repo == "bad":
            raise ScanError("x", "It did not work.")
        if target.repo == "crash":
            raise KeyError("private text")
        return dict(REPORT)

    store = Store(tmp_path / "db")
    worker = Worker(store, tmp_path / "work", Tools(), [], fake)
    with TestClient(api.create(store, worker), base_url="http://127.0.0.1:8770", headers=ME) as client:
        client.gate, client.store = gate, store
        yield client
    store.close()


def wait(client, scan, *states):
    for _ in range(200):
        row = client.get(f"/api/scans/{scan}").json()
        if row["state"] in states:
            return row
        time.sleep(0.02)
    raise AssertionError(row)


def start(client, name="o/r"):
    return client.post("/api/scans", json={"address": name}).json()["id"]


def test_a_scan_from_start_to_end(server):
    one, two = start(server), start(server, "o/bad")
    assert start(server, "O/R") == one  # the same address is not scanned twice at a time
    assert wait(server, one, "running")["progress"]["stage"] == "resolving"
    assert server.delete(f"/api/scans/{one}").status_code == 409
    server.gate.set()
    assert wait(server, one, "completed")["report"]["score"]["total"] == 77
    assert wait(server, two, "failed")["error"] == "It did not work."
    assert "private" not in wait(server, start(server, "o/crash"), "failed")["error"]
    assert [r["score"] for r in server.get("/api/scans").json()][-1] == 77
    assert server.delete(f"/api/scans/{one}").status_code == 204
    assert server.get(f"/api/scans/{one}").status_code == 404


def test_cancel(server):
    one, two = start(server), start(server, "o/other")
    wait(server, one, "running")
    server.post(f"/api/scans/{two}/cancel")
    assert wait(server, two, "cancelled")
    server.post(f"/api/scans/{one}/cancel")
    assert wait(server, one, "cancelled")["report"] is None


def test_strangers_are_refused(server):
    body = {"address": "o/r"}
    assert server.post("/api/scans", json=body, headers={"x-repodoctor": ""}).status_code == 403
    assert server.get("/api/scans", headers={"host": "evil.example"}).status_code == 400
    assert server.get("/api/scans", headers={"sec-fetch-site": "cross-site"}).status_code == 403
    assert "default-src 'none'" in server.get("/api/status").headers["content-security-policy"]


def test_bad_input_is_not_repeated(server):
    answer = server.post("/api/scans", json={"address": {"a": "private"}})
    assert answer.status_code == 422 and "private" not in answer.text
    token = "gh" + "p_" + "a1B2" * 10
    assert server.post("/api/scans", json={"address": f"https://github.com/o/r/tree/{token}"}).status_code == 422
    assert server.get("/api/scans").json() == []


def test_too_many_wait(server):
    ids = [server.post("/api/scans", json={"address": f"o/r{i}"}).status_code for i in range(13)]
    assert ids[-1] == 429


def test_a_crash_is_cleaned_up(tmp_path):
    store = Store(tmp_path / "db")
    from repodoctor_core.models import Target
    scan = store.add(Target("o", "r"), 5)
    store.next()
    left = tmp_path / "work" / "1"
    left.mkdir(parents=True)
    worker = Worker(store, tmp_path / "work", Tools(), [])
    worker.start()
    assert store.get(scan)["state"] == "failed" and not left.exists()
    worker.stop()
    store.close()
    assert proc.Cancel().why() is None
