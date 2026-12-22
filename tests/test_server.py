from __future__ import annotations

import base64
import json
import threading
import urllib.error
import urllib.request
from contextlib import contextmanager

from thysia_diakonos.engine import FixtureEngine
from thysia_diakonos.server import serve
from thysia_diakonos.service import ScanService
from thysia_diakonos.store import RunStore

TOKEN = "t" * 32
MISSING_RUN = "run_" + "0" * 16


@contextmanager
def running_api(tmp_path, tokens=None):
    store = RunStore(tmp_path / "runs.db")
    service = ScanService(store, FixtureEngine())
    service.start()
    server = serve(service, tokens or {TOKEN: "default"}, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", service
    finally:
        server.shutdown()
        server.server_close()
        service.stop()
        store.close()
        thread.join(timeout=5)


def call(url: str, *, method: str = "GET", body: dict | None = None, token: str | None = TOKEN):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, method=method)
    if token is not None:
        request.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read() or b"{}")


def scan_body(artifact: bytes = b"hello"):
    return {
        "schema_version": "scan-request.v1",
        "artifact_b64": base64.b64encode(artifact).decode(),
        "media_type": "skill-md",
        "policy": "observe",
        "limits": {"vcpu_count": 1, "memory_mib": 512, "wall_seconds": 30, "output_bytes": 65536, "model_requests": 2},
    }


def test_health_is_public_and_info_requires_auth(tmp_path) -> None:
    with running_api(tmp_path) as (base, _):
        status, payload = call(f"{base}/health", token=None)
        assert status == 200 and payload["status"] == "ok"
        status, _ = call(f"{base}/", token=None)
        assert status == 401
        status, payload = call(f"{base}/")
        assert status == 200 and payload["service"] == "Thysia Diakonos"


def test_end_to_end_scan(tmp_path) -> None:
    with running_api(tmp_path) as (base, service):
        status, payload = call(f"{base}/api/v1/runs", method="POST", body=scan_body())
        assert status == 202
        run_id = payload["run_id"]
        service.wait_until_idle()

        status, record = call(f"{base}/api/v1/runs/{run_id}")
        assert status == 200 and record["status"] == "completed"
        assert record["projection"]["verdict"] == "NO_CHECKED_VIOLATIONS_OBSERVED"

        status, envelope = call(f"{base}/api/v1/runs/{run_id}/envelope")
        assert status == 200 and envelope["run_id"] == run_id
        assert envelope["envelope_hash"] == record["projection"]["envelope_hash"]

        status, projection = call(f"{base}/api/v1/runs/{run_id}/projection")
        assert status == 200 and projection["schema_version"] == "thysia-trusted-projection.v1"

        status, listed = call(f"{base}/api/v1/runs")
        assert status == 200 and [item["run_id"] for item in listed["runs"]] == [run_id]


def test_hostile_artifact_yields_violation(tmp_path) -> None:
    with running_api(tmp_path) as (base, service):
        status, payload = call(f"{base}/api/v1/runs", method="POST", body=scan_body(b"HOSTILE_CANARY"))
        assert status == 202
        service.wait_until_idle()
        _, projection = call(f"{base}/api/v1/runs/{payload['run_id']}/projection")
        assert projection["verdict"] == "VIOLATION_OBSERVED"


def test_invalid_request_is_rejected(tmp_path) -> None:
    with running_api(tmp_path) as (base, _):
        status, payload = call(f"{base}/api/v1/runs", method="POST", body={"schema_version": "nope"})
        assert status == 400
        assert "error" in payload


def test_unknown_run_and_route(tmp_path) -> None:
    with running_api(tmp_path) as (base, _):
        status, _ = call(f"{base}/api/v1/runs/{MISSING_RUN}")
        assert status == 404
        status, _ = call(f"{base}/nope")
        assert status == 404


def test_replay_endpoint_confirms_the_projection(tmp_path) -> None:
    with running_api(tmp_path) as (base, service):
        _, payload = call(f"{base}/api/v1/runs", method="POST", body=scan_body())
        service.wait_until_idle()
        status, report = call(f"{base}/api/v1/runs/{payload['run_id']}/replay", method="POST")
        assert status == 200
        assert report["match"] is True


def test_engine_status_is_served(tmp_path) -> None:
    with running_api(tmp_path) as (base, _):
        status, payload = call(f"{base}/api/v1/engine")
        assert status == 200
        assert payload["engine"] == "fixture"
        assert payload["available"] is True


def test_tenants_are_isolated(tmp_path) -> None:
    alpha, beta = "a" * 32, "b" * 32
    with running_api(tmp_path, {alpha: "alpha", beta: "beta"}) as (base, service):
        status, payload = call(f"{base}/api/v1/runs", method="POST", body=scan_body(), token=alpha)
        assert status == 202
        run_id = payload["run_id"]
        service.wait_until_idle()

        status, _ = call(f"{base}/api/v1/runs/{run_id}", token=beta)
        assert status == 404
        status, listed = call(f"{base}/api/v1/runs", token=beta)
        assert status == 200 and listed["runs"] == []

        status, record = call(f"{base}/api/v1/runs/{run_id}", token=alpha)
        assert status == 200 and record["status"] == "completed"

        status, payload = call(f"{base}/api/v1/runs", method="POST", body=scan_body(), token=beta)
        service.wait_until_idle()
        status, envelope = call(f"{base}/api/v1/runs/{payload['run_id']}/envelope", token=beta)
        assert status == 200 and envelope["previous_envelope_hash"] == "NONE"
