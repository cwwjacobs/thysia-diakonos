"""Exercise the HTTP handler with in-memory streams and no live listener."""

from __future__ import annotations

import io
import json
from http.server import ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from thysia_diakonos import server
from thysia_diakonos.store import RunStore

TOKEN = b"t" * 32
ADMIN = b"a" * 32
RUNS = b"/api/v1/runs"
GRANTS = b"/api/v1/admin/credits"
GRANT_BODY = b'{"tenant":"default","credits":1}'
GRANT_LENGTH = b"Content-Length: %d" % len(GRANT_BODY)


@pytest.fixture
def api():
    store = RunStore(":memory:")
    service = SimpleNamespace(engine=SimpleNamespace(name="fixture"), store=store)
    context = server.ApiContext(service, {TOKEN.decode(): "default"}, admin_token=ADMIN.decode())
    handler = server.make_handler(context)

    def request(method, path, *, token=TOKEN, body=b"", framing=None):
        if framing is None:
            framing = b"Content-Length: %d" % len(body)
        raw = b"%s %s HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n" % (method, path)
        if token:
            raw += b"Authorization: Bearer " + token + b"\r\n"
        if framing:
            raw += framing + b"\r\n"
        sock = Mock()
        sock.makefile.return_value = io.BytesIO(raw + b"\r\n" + body)
        response = bytearray()
        sock.sendall.side_effect = response.extend
        instance = handler(sock, ("127.0.0.1", 1234), None)
        sock.settimeout.assert_called_once_with(server.SOCKET_TIMEOUT_SECONDS)
        assert instance.close_connection
        headers, payload = response.split(b"\r\n\r\n", 1)
        assert b"Connection: close" in headers
        assert response.count(b"HTTP/1.1 ") == 1
        return int(headers.split()[1]), json.loads(payload) if payload else None

    try:
        yield request
    finally:
        store.close()


@pytest.mark.parametrize(
    "method,path,token,status",
    [
        (b"POST", RUNS, None, 401),
        (b"POST", b"/unknown", TOKEN, 404),
        (b"POST", RUNS + b"/run_0000000000000000/replay", TOKEN, 404),
        (b"GET", b"/health", None, 200),
        (b"OPTIONS", RUNS, None, 204),
    ],
)
def test_early_responses_close_with_an_unread_body(api, method, path, token, status):
    assert api(method, path, token=token, body=b"ignored")[0] == status


@pytest.mark.parametrize(
    "framing",
    [
        b"",
        b"Content-Length: +%d" % len(GRANT_BODY),
        GRANT_LENGTH + b"\r\n" + GRANT_LENGTH,
        GRANT_LENGTH + b"\r\nTransfer-Encoding: chunked",
        b"Transfer-Encoding: chunked",
        b"Content-Length: %d" % (len(GRANT_BODY) + 1),
    ],
)
def test_invalid_or_truncated_bodies_do_not_grant(api, framing):
    assert api(b"POST", GRANTS, token=ADMIN, framing=framing, body=GRANT_BODY)[0] == 400
    assert api(b"GET", b"/api/v1/credits")[1]["balance"] == 0


def test_oversized_body_rejected_before_read(api):
    status, _ = api(b"POST", RUNS, framing=b"Content-Length: %d" % (server.MAX_BODY_BYTES + 1))
    assert status == 413


def test_invalid_authorization_and_limit_are_client_errors(api):
    assert api(b"GET", RUNS, token=b"\xe9")[0] == 401
    assert api(b"POST", GRANTS, token=b"\xe9")[0] == 401
    for limit in (b"\xb2", b"%C2%B2", b"1" * 5000):
        assert api(b"GET", RUNS + b"?limit=" + limit)[0] == 400
    assert api(b"GET", RUNS + b"?limit=10")[0] == 200


def test_bad_json_and_admin_grants_leave_only_the_successful_ledger_entry(api):
    for body in (
        b"\xff",
        b"[" * 3000 + b"]" * 3000,
        b'{"tenant":"default","credits":1000,"reference":{}}',
        b'{"tenant":"unregistered","credits":1000}',
    ):
        assert api(b"POST", GRANTS, token=ADMIN, body=body)[0] == 400
    assert api(b"POST", GRANTS, token=ADMIN, body=GRANT_BODY)[0] == 200
    _, credits = api(b"GET", b"/api/v1/credits")
    assert credits["balance"] == 1
    assert [entry["delta"] for entry in credits["ledger"]] == [1]


def test_request_log_escapes_controls_and_omits_body(api, capsys):
    api(b"POST", b"/test\x1b", body=b"private-test-body")
    log = capsys.readouterr().out
    assert "/test" in log
    assert "\x1b" not in log and "private-test-body" not in log


def test_connections_are_capped_before_thread_creation_and_slots_are_reused(monkeypatch):
    # Replace the socket constructor and thread launch, keeping admission logic.
    monkeypatch.setattr(server, "MAX_HTTP_HANDLERS", 1)
    monkeypatch.setattr(ThreadingHTTPServer, "__init__", lambda self: None)
    launch = Mock()
    monkeypatch.setattr(ThreadingHTTPServer, "process_request", launch)
    httpd = server.BoundedHTTPServer()
    httpd.finish_request = Mock()
    httpd.shutdown_request = Mock()
    address = ("127.0.0.1", 1234)
    first, second = Mock(), Mock()
    httpd.process_request(first, address)
    httpd.process_request(second, address)
    launch.assert_called_once_with(first, address)
    httpd.shutdown_request.assert_called_once_with(second)
    httpd.process_request_thread(first, address)
    httpd.process_request(Mock(), address)
    assert launch.call_count == 2
