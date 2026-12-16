# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The concurrency suite: one RelyingParty, one SignalsReceiver and the demo
application shared by many request threads.

Threads start together on a barrier, the interpreter switches threads as
often as it can (sys.setswitchinterval), and each race runs for many rounds.
"""

from __future__ import annotations

import json
import sys
import threading
import uuid
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlencode, urlsplit

import pytest

from demo.app import App
from stub_idp import signed_assertion, wresult
from test_http import _cookies, base  # noqa: F401 - base is a fixture
from test_rp import config, post
from test_ssf import _JWK, _Log, _login, _set, _Stub, stub  # noqa: F401 - stub is a fixture
from wsfed_caep import EVENT, MemorySessionIndex, RelyingParty, SignalsReceiver, WsFedError
from wsfed_caep.replay import MemoryReplayCache
from wsfed_caep.ssf.receiver import SignalEvent


@pytest.fixture(autouse=True)
def _switch_often():
    before = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    yield
    sys.setswitchinterval(before)


def _race(fn, threads: int = 16):
    barrier = threading.Barrier(threads)
    out = [None] * threads
    errors: list = []

    def run(index):
        barrier.wait()
        try:
            out[index] = fn(index)
        except Exception as error:  # noqa: BLE001 - a test collects every failure
            errors.append(error)

    workers = [threading.Thread(target=run, args=(i,)) for i in range(threads)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(30)
    assert not any(worker.is_alive() for worker in workers), "a raced thread did not finish"
    return out, errors


# -- one-time values ---------------------------------------------------------------


def test_concurrency_the_replay_cache_accepts_one_assertion_once():
    expires = datetime.now(timezone.utc) + timedelta(minutes=5)
    for _round in range(300):
        cache = MemoryReplayCache()
        out, errors = _race(lambda index: cache.check_and_record("_a1", expires))
        assert errors == []
        assert out.count(False) == 1, "the same assertion was accepted more than once"


def test_concurrency_the_replay_cache_holds_its_bound_under_concurrent_records():
    expires = datetime.now(timezone.utc) + timedelta(minutes=5)
    cache = MemoryReplayCache(max_entries=100)

    def record(index):
        stored = refused = 0
        for n in range(10):
            try:
                assert cache.check_and_record(f"_t{index}-{n}", expires) is False
                stored += 1
            except RuntimeError:
                refused += 1
        return stored, refused

    out, errors = _race(record)
    assert errors == []
    assert sum(stored for stored, _ in out) == 100
    assert sum(refused for _, refused in out) == 60
    assert len(cache._entries) == 100


def test_concurrency_one_reply_posted_by_many_threads_signs_in_once():
    rp = RelyingParty.create(config())
    for _round in range(5):
        result = wresult()

        def reply(index):
            return post(rp, result, "_r")

        out, errors = _race(reply, 8)
        assert sum(1 for login in out if login is not None) == 1
        assert len(errors) == 7 and all(isinstance(error, WsFedError) and error.code == "replay" for error in errors)


# -- the session index ----------------------------------------------------------------


def test_concurrency_the_session_index_survives_lookups_over_expired_sessions():
    past = datetime.now(timezone.utc) - timedelta(seconds=1)
    for _round in range(50):
        index = MemorySessionIndex()
        for number in range(300):
            index.add({"local_id": f"s{number}", "person": f"p{number % 30}", "expires_at": past if number < 200 else None})

        def look(thread):
            if thread % 4 == 0:
                index.add({"local_id": f"new-{thread}", "person": "p1"})
                return None
            if thread % 4 == 1:
                return index.contains("s250")
            return index.by_person("p1")

        _out, errors = _race(look, 12)
        assert errors == [], errors
        assert {f"new-{thread}" for thread in range(0, 12, 4)} <= set(index.by_person("p1"))


def test_concurrency_the_session_index_loses_no_entries_under_concurrent_adds_and_removes():
    index = MemorySessionIndex()

    def churn(thread):
        for number in range(200):
            index.add({"local_id": f"t{thread}-{number}", "person": f"p{thread}", "email": f"P{thread}@x.example"})
            if number % 2:
                assert index.take(f"t{thread}-{number}") is not None

    _out, errors = _race(churn, 8)
    assert errors == []
    for thread in range(8):
        assert len(index.by_person(f"p{thread}")) == 100
        assert len(index.by_email(f"p{thread}@x.example")) == 100


# -- Shared Signals ---------------------------------------------------------------------


class _SubjectStub(_Stub):
    """The stub transmitter with Add and Remove Subject endpoints, recording each call."""

    def __init__(self):
        super().__init__()
        self.calls: list[tuple[str, str]] = []

    def start(self) -> None:
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _out(self, status: int, body=None) -> None:
                raw = b"" if body is None else json.dumps(body).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                self._route("GET")

            def do_POST(self):
                self._route("POST")

            def _route(self, method: str) -> None:
                length = int(self.headers.get("content-length") or 0)
                text = self.rfile.read(length).decode() if length else ""
                path = self.path.split("?", 1)[0]
                url = stub.url
                if path == "/.well-known/ssf-configuration":
                    return self._out(200, {
                        "issuer": url, "jwks_uri": f"{url}/jwks", "configuration_endpoint": f"{url}/ssf/stream",
                        "add_subject_endpoint": f"{url}/ssf/subjects:add",
                        "remove_subject_endpoint": f"{url}/ssf/subjects:remove",
                        "delivery_methods_supported": ["urn:ietf:rfc:8936"],
                    })
                if path == "/jwks":
                    return self._out(200, {"keys": [_JWK]})
                if path == "/ssf/stream" and method == "GET":
                    return self._out(200, [])
                if path == "/ssf/stream" and method == "POST":
                    body = json.loads(text)
                    return self._out(201, {
                        "stream_id": "s1", "iss": url, "aud": "my-app",
                        "delivery": {"method": body["delivery"]["method"], "endpoint_url": f"{url}/ssf/poll/s1"},
                        "events_requested": body["events_requested"], "events_delivered": body["events_requested"],
                    })
                if path.startswith("/ssf/subjects:"):
                    body = json.loads(text)
                    with stub._lock:
                        stub.calls.append((path.rsplit(":", 1)[1], body["subject"].get("sub")))
                    return self._out(204)
                if path.startswith("/ssf/poll/"):
                    with stub._lock:
                        return self._out(200, {"sets": dict(stub.queue), "moreAvailable": False})
                return self._out(404, {"err": "not found"})

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._httpd.server_address[1]}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()


def test_concurrency_a_session_revoked_for_one_person_ends_only_their_sessions():
    stub = _Stub()
    stub.start()
    try:
        ended: list[str] = []
        receiver = SignalsReceiver(stub.url, lambda ids, _event: ended.extend(ids), poll_interval_ms=60_000, log=_Log())
        receiver.start()

        def sign_in(thread):
            person = "alice" if thread % 2 == 0 else "bob"
            receiver.track(f"L-{person}-{thread}", _login(person, f"IDP-{person}-{thread}"))

        _out, errors = _race(sign_in, 8)
        assert errors == []
        _set(stub, EVENT["session_revoked"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:alice"})
        receiver.poll_once()
        receiver.stop()
        assert sorted(ended) == sorted(f"L-alice-{thread}" for thread in range(0, 8, 2))
        for thread in range(8):
            person = "alice" if thread % 2 == 0 else "bob"
            assert receiver.is_tracked(f"L-{person}-{thread}") is (person == "bob")
    finally:
        stub.close()


def test_concurrency_tracking_and_untracking_one_person_keeps_the_subscription_right():
    stub = _SubjectStub()
    stub.start()
    try:
        receiver = SignalsReceiver(stub.url, lambda ids, _event: None, poll_interval_ms=60_000, log=_Log())
        receiver.start()
        for round_number in range(40):
            receiver.track(f"L-old-{round_number}", _login("alice", "IDP-old"))

            def one(thread):
                if thread == 0:
                    receiver.untrack(f"L-old-{round_number}")
                else:
                    receiver.track(f"L-new-{round_number}", _login("alice", "IDP-new"))

            _out, errors = _race(one, 2)
            assert errors == []
            with stub._lock:
                last = [kind for kind, sub in stub.calls if sub == "urn:uuid:alice"][-1]
            assert receiver.is_tracked(f"L-new-{round_number}")
            assert last == "add", "alice is signed in and the last subject call removed her"
            receiver.untrack(f"L-new-{round_number}")
            with stub._lock:
                assert [kind for kind, sub in stub.calls if sub == "urn:uuid:alice"][-1] == "remove"
        receiver.stop()
    finally:
        stub.close()


def test_concurrency_poll_once_racing_stop_neither_hangs_nor_keeps_polling(stub):  # noqa: F811
    for _round in range(10):
        receiver = SignalsReceiver(stub.url, lambda ids, _event: None, poll_interval_ms=10, log=_Log())
        receiver.start()

        def one(thread):
            if thread == 0:
                receiver.stop()
                return None
            return receiver.poll_once()

        _out, errors = _race(one, 6)
        assert errors == []
        assert receiver._timer is None or not receiver._timer.is_alive()


# -- the demo ---------------------------------------------------------------------------


def test_concurrency_the_demo_ends_only_the_revoked_persons_sessions_on_an_unmatched_event():
    rp = RelyingParty.create(config())
    app = App(rp)
    app.sessions["A1"] = _login("alice", "IDP-A1")
    app.sessions["A2"] = _login("alice", "IDP-A2")
    app.sessions["B1"] = _login("bob", "IDP-B1")
    event = SignalEvent(type=EVENT["session_revoked"], payload={}, subject={"person": "urn:uuid:alice", "idp_session": "SSO-1"},
                        jti=str(uuid.uuid4()), sessions=[], ended=False, iat=None, txn=None)
    app._remember(event)
    assert sorted(app.sessions) == ["B1"], "a session-revoked about alice ended someone else's session"
    by_mail = SignalEvent(type=EVENT["session_revoked"], payload={}, subject={"email": "BOB@example.com"},
                          jti=str(uuid.uuid4()), sessions=[], ended=False, iat=None, txn=None)
    app._remember(by_mail)
    assert app.sessions == {}
    app.sessions["C1"] = _login("carol", "IDP-C1")
    app._remember(SignalEvent(type=EVENT["session_revoked"], payload={}, subject={}, jti="x", sessions=[],
                              ended=False, iat=None, txn=None))
    assert list(app.sessions) == ["C1"], "an event about nobody ended a session"


def _sign_in_as(host: str, port: int, name: str) -> str:
    conn = HTTPConnection(host, port, timeout=10)
    conn.request("GET", "/login")
    login = conn.getresponse()
    login.read()
    params = dict(parse_qsl(urlsplit(login.getheader("location")).query))
    pending = _cookies(login)["wsfed_caep_python_pending"]
    body = urlencode({
        "wa": "wsignin1.0",
        "wresult": wresult(token=signed_assertion(name_id=name)["xml"]),
        "wctx": params["wctx"],
    }).encode()
    conn.request("POST", "/wsfed", body=body, headers={"content-type": "application/x-www-form-urlencoded", "cookie": f"wsfed_caep_python_pending={pending}"})
    reply = conn.getresponse()
    reply.read()
    assert reply.status == 303
    conn.close()
    return _cookies(reply)["wsfed_caep_python_sid"]


def _home(host: str, port: int, sid: str) -> str:
    conn = HTTPConnection(host, port, timeout=10)
    conn.request("GET", "/", headers={"cookie": f"wsfed_caep_python_sid={sid}"})
    page = conn.getresponse().read().decode()
    conn.close()
    return page


def test_concurrency_several_people_use_the_demo_at_once_and_see_only_their_own_session(base):  # noqa: F811
    host, port = base.split(":")
    names = [f"person-{index}" for index in range(8)]
    out, errors = _race(lambda index: _sign_in_as(host, int(port), names[index]), len(names))
    assert errors == []
    assert len(set(out)) == len(names)
    pages, errors = _race(lambda index: _home(host, int(port), out[index]), len(names))
    assert errors == []
    for index, page in enumerate(pages):
        assert f"Signed in as <strong>{names[index]}</strong>" in page
        assert 'role="tablist"' in page
        assert ">Identity</a>" in page
        assert "CAEP &amp; RISC events" in page
        assert ">Policy enforcement</a>" in page
        for other in names:
            if other != names[index]:
                assert f"<strong>{other}</strong>" not in page
    conn = HTTPConnection(host, int(port), timeout=10)
    conn.request("POST", "/logout", headers={"cookie": f"wsfed_caep_python_sid={out[0]}"})
    conn.getresponse().read()
    conn.close()
    assert "Sign in with WS-Federation" in _home(host, int(port), out[0])
    for index in range(1, len(names)):
        assert f"Signed in as <strong>{names[index]}</strong>" in _home(host, int(port), out[index])
