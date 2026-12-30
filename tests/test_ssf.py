# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The Shared Signals receiver against a stub transmitter. No live iya-sts."""

from __future__ import annotations

import json
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from wsfed_caep import CAEP_EVENTS, EVENT, MemorySessionIndex, RISC_EVENTS, SignalsReceiver, WsFedError, subject_of
from wsfed_caep.ssf.jws import verify_compact_jws
from wsfed_caep.token import WsFedLogin

_PRIVATE = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_OTHER = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _b64url(data: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _jwk(key: rsa.RSAPrivateKey, kid: str = "k1") -> dict:
    numbers = key.public_key().public_numbers()
    return {
        "kty": "RSA",
        "kid": kid,
        "alg": "RS256",
        "use": "sig",
        "n": _b64url(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
        "e": _b64url(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
    }


_JWK = _jwk(_PRIVATE)


def jws(payload: dict, key: rsa.RSAPrivateKey = _PRIVATE, header: dict | None = None) -> str:
    head = header or {"alg": "RS256", "kid": "k1", "typ": "secevent+jwt"}
    h = _b64url(json.dumps(head, separators=(",", ":")).encode())
    p = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    sig = key.sign(f"{h}.{p}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{h}.{p}.{_b64url(sig)}"


class _Stub:
    def __init__(self):
        self.queue: dict[str, str] = {}
        self.acked: list[str] = []
        self.errs: dict = {}
        self.created = 0
        self.url = ""
        self._streams: list[dict] = []
        self._lock = threading.Lock()
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _read(self) -> str:
                length = int(self.headers.get("content-length") or 0)
                return self.rfile.read(length).decode() if length else ""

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
                text = self._read()
                path = self.path.split("?", 1)[0]
                with stub._lock:
                    if path == "/.well-known/ssf-configuration":
                        return self._out(200, {
                            "issuer": stub.url,
                            "jwks_uri": f"{stub.url}/jwks",
                            "configuration_endpoint": f"{stub.url}/ssf/stream",
                            "verification_endpoint": f"{stub.url}/ssf/verify",
                            "delivery_methods_supported": ["urn:ietf:rfc:8936"],
                        })
                    if path == "/jwks":
                        return self._out(200, {"keys": [_JWK]})
                    if path == "/ssf/stream" and method == "GET":
                        return self._out(200, stub._streams)
                    if path == "/ssf/stream" and method == "POST":
                        body = json.loads(text)
                        stub.created += 1
                        stream = {
                            "stream_id": f"s{stub.created}",
                            "iss": stub.url,
                            "aud": "my-app",
                            "delivery": {"method": body["delivery"]["method"], "endpoint_url": f"{stub.url}/ssf/poll/s{stub.created}"},
                            "events_requested": body["events_requested"],
                            "events_delivered": body["events_requested"],
                        }
                        stub._streams.append(stream)
                        return self._out(201, stream)
                    if path.startswith("/ssf/poll/"):
                        body = json.loads(text or "{}")
                        for jti in body.get("ack") or []:
                            stub.acked.append(jti)
                            stub.queue.pop(jti, None)
                        for jti, err in (body.get("setErrs") or {}).items():
                            stub.errs[jti] = err
                            stub.queue.pop(jti, None)
                        return self._out(200, {"sets": dict(stub.queue), "moreAvailable": False})
                self._out(404, {"err": "not found"})

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._httpd.server_address[1]}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()


@pytest.fixture()
def stub():
    made = _Stub()
    made.start()
    yield made
    made.close()


def _set(stub: _Stub, event_type: str, sub_id: dict, extra: dict | None = None, key=None, aud: str | None = None, iss: str | None = None, txn: str | None = None, iat: int | None = None) -> str:
    jti = str(uuid.uuid4())
    payload = {
        "iss": iss or stub.url,
        "aud": aud or "my-app",
        "jti": jti,
        "iat": int(time.time()) if iat is None else iat,
        "sub_id": sub_id,
        "events": {event_type: {"event_timestamp": 1, **(extra or {})}},
        **({"txn": txn} if txn else {}),
    }
    with stub._lock:
        stub.queue[jti] = jws(payload, key or _PRIVATE)
    return jti


def _login(person: str, session_index: str) -> WsFedLogin:
    return WsFedLogin(
        name_id=person,
        issuer="x",
        realm="https://rp.test/",
        trust_version="2005/02",
        encrypted=False,
        assertion_id=str(uuid.uuid4()),
        attributes={
            "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier": [f"urn:uuid:{person}"],
            "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress": [f"{person}@example.com"],
        },
        attribute_friendly_names={},
        session_index=session_index,
    )


class _Log:
    def __init__(self):
        self.errors: list[str] = []

    def info(self, _message: str) -> None:
        return None

    def warn(self, _message: str) -> None:
        return None

    def error(self, message: str) -> None:
        self.errors.append(message)


def test_verifies_a_set_and_refuses_the_wrong_key():
    token = jws({"a": 1})
    assert verify_compact_jws(token, [_JWK])["payload"] == {"a": 1}
    with pytest.raises(WsFedError, match="does not verify"):
        verify_compact_jws(jws({"a": 1}, _OTHER), [_JWK])
    with pytest.raises(WsFedError, match="no RSA signing key with kid nope"):
        verify_compact_jws(jws({"a": 1}, _PRIVATE, {"alg": "RS256", "kid": "nope"}), [_JWK])
    with pytest.raises(WsFedError, match="does not verify"):
        verify_compact_jws(jws({"a": 1}, _PRIVATE, {"alg": "none"}), [_JWK])
    with pytest.raises(WsFedError, match="does not verify"):
        verify_compact_jws(jws({"a": 1}, _PRIVATE, {"alg": "HS256", "kid": "k1"}), [_JWK])


def test_subjects():
    assert subject_of({"format": "complex", "user": {"format": "iss_sub", "iss": "https://i", "sub": "urn:uuid:a"}, "session": {"format": "opaque", "id": "S1"}}, "https://i") == {"person": "urn:uuid:a", "idp_session": "S1"}
    assert subject_of({"format": "iss_sub", "iss": "https://other", "sub": "urn:uuid:a"}, "https://i") == {}
    assert subject_of({"format": "email", "email": "A@x.com"}, "https://i") == {"email": "A@x.com"}


def test_poll_stream_ends_the_named_sessions(stub: _Stub):
    ended: list[list[str]] = []
    seen = []
    receiver = SignalsReceiver(stub.url, lambda ids, _event: ended.append(list(ids)), poll_interval_ms=60_000, log=_Log())
    receiver.on("*", seen.append)
    receiver.start()
    receiver.stop()
    assert stub.created == 1
    assert receiver.stream["stream_id"] == "s1"
    receiver.track("L-a1", _login("alice", "IDP-A1"))
    receiver.track("L-a2", _login("alice", "IDP-A2"))
    receiver.track("L-b1", _login("bob", "IDP-B1"))
    j1 = _set(stub, EVENT["session_revoked"], {"format": "complex", "user": {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:alice"}, "session": {"format": "opaque", "id": "IDP-A1"}})
    j2 = _set(stub, EVENT["credential_change"], {"format": "complex", "user": {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:bob"}}, {"credential_type": "password", "change_type": "update"})
    receiver.poll_once()
    assert ended == [["L-a1"]]
    change = next(event for event in seen if event.jti == j2)
    assert change.ended is False
    assert change.sessions == ["L-b1"]
    j3 = _set(stub, EVENT["account_disabled"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:alice"})
    receiver.poll_once()
    assert ended == [["L-a1"], ["L-a2"]]
    assert j1 in stub.acked and j2 in stub.acked
    _set(stub, EVENT["credential_compromise"], {"format": "email", "email": "BOB@example.com"}, {"credential_type": "password"})
    receiver.poll_once()
    assert ended[2] == ["L-b1"]
    receiver.poll_once()
    assert j3 in stub.acked
    again = SignalsReceiver(stub.url, lambda ids, _event: None, log=_Log())
    again.start()
    again.stop()
    assert stub.created == 1
    assert again.stream["stream_id"] == "s1"


def test_forged_sets_are_reported(stub: _Stub):
    ended: list = []
    index = MemorySessionIndex()
    receiver = SignalsReceiver(stub.url, lambda ids, _event: ended.append(ids), session_index=index, log=_Log())
    receiver.start()
    receiver.stop()
    receiver.track("L-c1", _login("carol", "IDP-C1"))
    subject = {"format": "complex", "user": {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:carol"}, "session": {"format": "opaque", "id": "IDP-C1"}}
    forged = _set(stub, EVENT["session_revoked"], subject, key=_OTHER)
    misaddressed = _set(stub, EVENT["session_revoked"], subject, aud="someone-else")
    foreign = _set(stub, EVENT["session_revoked"], subject, iss="https://evil.example")
    receiver.poll_once()
    assert ended == []
    assert index.by_person("urn:uuid:carol") == ["L-c1"]
    receiver.poll_once()
    for jti in (forged, misaddressed, foreign):
        assert jti in stub.errs


def test_event_catalog():
    assert len(CAEP_EVENTS) == 8
    assert len(RISC_EVENTS) == 14
    assert EVENT["risk_level_change"] in CAEP_EVENTS
    assert EVENT["opt_out_effective"] in RISC_EVENTS


def test_handler_and_on_end_errors_are_still_acknowledged(stub: _Stub):
    log = _Log()
    seen: list[str] = []

    def boom(_ids, _event):
        raise RuntimeError("store down")

    def handler_bug(_event):
        raise RuntimeError("handler bug")

    receiver = SignalsReceiver(stub.url, boom, log=log)
    receiver.on(EVENT["credential_change"], handler_bug)
    receiver.on("*", lambda event: seen.append(event.jti))
    receiver.start()
    receiver.stop()
    receiver.track("L-d1", _login("dave", "IDP-D1"))
    j1 = _set(stub, EVENT["credential_change"], {"format": "complex", "user": {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:dave"}}, {"credential_type": "password", "change_type": "update"})
    j2 = _set(stub, EVENT["session_revoked"], {"format": "complex", "user": {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:dave"}, "session": {"format": "opaque", "id": "IDP-D1"}})
    receiver.poll_once()
    receiver.poll_once()
    receiver.poll_once()
    assert j1 in stub.acked and j2 in stub.acked
    assert j1 not in stub.errs and j2 not in stub.errs
    assert sorted(seen) == sorted([j1, j2])
    assert any("handler for" in message and "credential-change" in message and "threw" in message for message in log.errors)
    assert any("onEndSessions threw" in message for message in log.errors)


def test_overlapping_polls_handle_a_set_once(stub: _Stub):
    seen: list[str] = []
    receiver = SignalsReceiver(stub.url, lambda _ids, _event: None, log=_Log())
    receiver.on("*", lambda event: seen.append(event.jti))
    receiver.start()
    receiver.stop()
    jti = _set(stub, EVENT["account_enabled"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:erin"})
    threads = [threading.Thread(target=receiver.poll_once) for _ in range(3)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    receiver.poll_once()
    assert [item for item in seen if item == jti] == [jti]


def test_refuses_a_transmitter_without_poll_delivery():
    receiver = SignalsReceiver("http://127.0.0.1:1", lambda _ids, _event: None, log=_Log())
    with pytest.raises(WsFedError) as caught:
        receiver.start()
    assert caught.value.code == "ssf"


def test_a_session_that_could_not_be_removed_leaves_the_set_to_be_delivered_again(stub: _Stub):
    ended: list[list[str]] = []
    receiver = SignalsReceiver(stub.url, lambda ids, _event: ended.append(list(ids)), log=_Log())
    receiver.start()
    receiver.stop()
    receiver.track("L-f1", _login("fay", "IDP-F1"))
    real = receiver._index.take
    calls: list[str] = []

    def contended(local_id, **kwargs):
        calls.append(local_id)
        if len(calls) == 1:
            raise ConnectionError("the store is down")
        return real(local_id, **kwargs)

    receiver._index.take = contended
    jti = _set(stub, EVENT["session_revoked"], {"format": "complex", "user": {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:fay"}, "session": {"format": "opaque", "id": "IDP-F1"}})
    receiver.poll_once()
    receiver.poll_once()
    assert jti not in stub.errs, "not refused"
    assert jti not in stub.acked and jti in stub.queue, "delivered again"
    receiver.poll_once()
    receiver.poll_once()
    assert jti in stub.acked and jti not in stub.errs
    assert ended == [["L-f1"]], "the callback runs once, after the removal succeeds"
    assert calls == ["L-f1", "L-f1"]


def _fay_revoked(stub):
    return _set(stub, EVENT["session_revoked"], {"format": "complex", "user": {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:fay"}, "session": {"format": "opaque", "id": "IDP-F1"}})


def test_a_session_removal_that_keeps_failing_refuses_the_set_and_is_retried_locally(stub):
    log = _Log()
    errors = log.errors

    receiver = SignalsReceiver(stub.url, lambda ids, event=None: None, log=log,
                               session_removal_retry_sec=0)
    receiver.start()
    receiver.stop()
    receiver.track("L-f1", _login("fay", "IDP-F1"))
    real = receiver._index.take
    away = {"on": True}

    def take(local_id, **kwargs):
        if away["on"]:
            raise ConnectionError("the store is down")
        return real(local_id, **kwargs)

    receiver._index.take = take
    jti = _fay_revoked(stub)
    receiver.poll_once()
    receiver.poll_once()
    assert jti in stub.errs and jti not in stub.acked
    assert any(jti in line and "session-revoked" in line and "ConnectionError" in line for line in errors)
    assert len(receiver._retries) == 1 and receiver._index.contains("L-f1")
    away["on"] = False  # the store comes back
    receiver.poll_once()
    assert not receiver._index.contains("L-f1") and len(receiver._retries) == 0


def test_the_session_removal_bound_runs_from_the_sets_first_failure(stub, monkeypatch):
    import time as real_time

    from wsfed_caep.ssf import receiver as receiver_module

    class _Shifted:
        offset = 0.0

        def time(self):
            return real_time.time() + self.offset

        def __getattr__(self, name):
            return getattr(real_time, name)

    clock = _Shifted()
    monkeypatch.setattr(receiver_module, "time", clock)
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: None, log=_Log())
    receiver.start()
    receiver.stop()
    receiver.track("L-g1", _login("gil", "IDP-G1"))
    receiver.track("L-g2", _login("gil", "IDP-G2"))

    def down(_local_id, **_kwargs):
        raise ConnectionError("the store is down")

    receiver._index.take = down
    jti = _set(stub, EVENT["account_disabled"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:gil"})
    receiver.poll_once()
    receiver.poll_once()
    assert jti not in stub.errs and jti not in stub.acked
    clock.offset = receiver_module.SESSION_REMOVAL_RETRY_SEC + 1
    receiver.poll_once()
    receiver.poll_once()
    assert jti in stub.errs and jti not in stub.acked
    assert len(receiver._retries) == 2


def test_a_failed_look_up_while_ending_a_session_does_not_lose_its_remove_subject(stub):
    armed = {"on": False}
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: None, log=_Log())
    receiver.start()
    receiver.stop()
    receiver.track("L-h1", _login("hal", "IDP-H1"))
    removed = []
    receiver._subject_call = lambda add, session: removed.append(session.get("person")) if not add else None
    real = receiver._index.by_person

    def by_person(person):
        if armed["on"]:
            armed.update(on=False, used=True)
            raise ConnectionError("the store is down")
        return real(person)

    receiver._index.by_person = by_person
    real_peek = receiver._index.peek

    def peek(local_id):
        armed.update(on=not armed.get("used"))
        return real_peek(local_id)

    receiver._index.peek = peek
    jti = _set(stub, EVENT["session_revoked"], {"format": "complex", "user": {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:hal"}, "session": {"format": "opaque", "id": "IDP-H1"}})
    for _ in range(4):
        receiver.poll_once()
    assert jti in stub.acked and jti not in stub.errs
    assert "urn:uuid:hal" in removed



@pytest.mark.parametrize("later, kept", [(120, True), (30, False)])
def test_a_local_retry_ends_only_sessions_tracked_by_the_sets_iat_plus_the_tolerance(stub, later, kept):
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: None, log=_Log(),
                               session_removal_retry_sec=0)
    receiver.start()
    receiver.stop()
    receiver.track("L-k1", _login("kim", "IDP-K1"))
    real = receiver._index.take
    away = {"on": True}

    def take(local_id, **kwargs):
        if away["on"]:
            raise ConnectionError("the store is down")
        return real(local_id, **kwargs)

    receiver._index.take = take
    jti = _set(stub, EVENT["session_revoked"], {"format": "complex", "user": {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:kim"}, "session": {"format": "opaque", "id": "IDP-K1"}})
    receiver.poll_once()
    receiver.poll_once()
    assert jti in stub.errs and len(receiver._retries) == 1
    receiver._index.cache._clock = lambda: time.time() + later  # signed in again, after the SET
    receiver.track("L-k1", _login("kim", "IDP-K1"))
    away["on"] = False
    receiver.poll_once()
    assert receiver._index.contains("L-k1") is kept, "kept only past the 60 s clock tolerance"
    assert len(receiver._retries) == 0


def test_a_lookup_failure_leaves_the_set_to_be_delivered_again_then_is_refused_and_retried(stub):
    ended = []
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: (ended.append(list(ids)), events.append(event)),
                               log=_Log())
    events = []
    before = int(time.time())
    receiver.start()
    receiver.stop()
    receiver.track("L-m1", _login("mia", "IDP-M1"))
    real = receiver._index.find_strict
    away = {"on": True}

    def find_strict(kind, value):
        if away["on"]:
            raise ConnectionError("the store is down")
        return real(kind, value)

    receiver._index.find_strict = find_strict
    jti = _set(stub, EVENT["session_revoked"], {"format": "complex", "user": {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:mia"}, "session": {"format": "opaque", "id": "IDP-M1"}}, txn="txn-m1")
    receiver.poll_once()
    receiver.poll_once()
    assert jti not in stub.errs and jti not in stub.acked, "delivered again"
    receiver._removal_retry_sec = 0
    receiver.poll_once()
    receiver.poll_once()
    assert jti in stub.errs and len(receiver._retries) == 1
    away["on"] = False
    receiver.poll_once()
    assert not receiver._index.contains("L-m1")
    assert ended == [["L-m1"]]
    assert events and before <= events[0].iat <= int(time.time()), "the SET's own iat, not the retry bound"
    assert events[0].txn == "txn-m1"


def test_the_librarys_removals_run_before_a_callback_that_throws_and_the_set_is_acknowledged(stub):
    receiver = None
    at_callback = []

    def on_end(ids, event=None):
        at_callback.append([receiver._index.contains(local_id) for local_id in ids])
        raise RuntimeError("the application's callback failed")

    receiver = SignalsReceiver(stub.url, on_end, log=_Log())
    receiver.start()
    receiver.stop()
    receiver.track("L-n1", _login("noa", "IDP-N1"))
    jti = _set(stub, EVENT["account_disabled"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:noa"})
    receiver.poll_once()
    receiver.poll_once()
    assert at_callback == [[False]], "removed before the callback ran"
    assert jti in stub.acked and jti not in stub.errs


def test_two_processes_ending_a_persons_last_two_sessions_at_once_still_send_remove_subject():
    from wsfed_caep.token_cache import MemoryRecordStore

    shared = MemoryRecordStore()
    receivers = [SignalsReceiver("http://127.0.0.1:1", lambda ids, event=None: None,
                                 session_index=MemorySessionIndex(store=shared), log=_Log()) for _ in range(2)]
    receivers[0].track("L-p1", _login("pat", "IDP-P1"))
    receivers[1].track("L-p2", _login("pat", "IDP-P2"))
    removed = []
    barrier = threading.Barrier(2)
    for receiver in receivers:
        receiver._subject_call = lambda add, session: removed.append(session.get("person")) if not add else None
        real = receiver._index.take

        def take(local_id, real=real, **kwargs):
            barrier.wait(timeout=5)  # both have looked up the other's session
            return real(local_id, **kwargs)

        receiver._index.take = take
    threads = [threading.Thread(target=receivers[0]._forget, args=("L-p1",)),
               threading.Thread(target=receivers[1]._forget, args=("L-p2",))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert "urn:uuid:pat" in removed


def test_the_failure_windows_hold_as_many_as_the_retry_list_and_an_evicted_jti_is_past_the_bound():
    from wsfed_caep.ssf import receiver as receiver_module

    assert receiver_module._FailureWindows()._limit == receiver_module.LOCAL_RETRIES_MAX
    windows = receiver_module._FailureWindows(limit=2)
    assert windows.first("a", 10.0) == 10.0
    windows.first("b", 11.0)
    windows.first("c", 12.0)  # evicts "a"
    assert windows.first("a", 13.0) == float("-inf")
    assert windows.first("c", 14.0) == 12.0
    windows.done("a")
    assert windows.first("a", 15.0) == 15.0


def test_a_poll_spends_a_bounded_turn_on_the_retry_list_and_every_entry_gets_one():
    from wsfed_caep.ssf import receiver as receiver_module

    tried = []

    def failing(name):
        def remove():
            tried.append(name)
            raise ConnectionError("down")
        return remove

    retries = receiver_module._LocalRetries(_Log(), per_poll=3)
    for name in "abcde":
        retries.add("e", failing(name), float("inf"))
    retries.run(0.0)
    assert tried == ["a", "b", "c"]
    retries.run(0.0)
    assert tried == ["a", "b", "c", "d", "e", "a"]
    assert len(retries) == 5
    idle = receiver_module._LocalRetries(_Log(), per_poll_sec=0)
    idle.add("e", failing("x"), float("inf"))
    idle.run(0.0)
    assert "x" not in tried


def test_a_set_ending_two_sessions_tells_the_callback_of_the_first_when_the_second_fails(stub):
    ended = []
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: ended.append(list(ids)),
                               log=_Log())
    receiver.start()
    receiver.stop()
    receiver.track("L-r1", _login("ray", "IDP-R1"))
    receiver.track("L-r2", _login("ray", "IDP-R2"))
    real = receiver._index.take
    calls = []

    def take(local_id, **kwargs):
        calls.append(local_id)
        if len(calls) == 2:  # the second session's removal fails once
            raise ConnectionError("the store is down")
        return real(local_id, **kwargs)

    receiver._index.take = take
    jti = _set(stub, EVENT["account_disabled"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:ray"})
    receiver.poll_once()
    assert ended == [[calls[0]]], "told of the session removed before the failure"
    assert jti not in stub.acked and jti not in stub.errs
    receiver.poll_once()
    receiver.poll_once()
    assert ended == [[calls[0]], [calls[1]]]
    assert sorted(calls[:2]) == ["L-r1", "L-r2"]
    assert jti in stub.acked


def test_the_retry_time_is_the_earlier_of_iat_and_the_first_failure():
    from wsfed_caep.ssf import receiver as receiver_module

    assert receiver_module._set_time({"iat": 100}, 50.0) == 50.0
    assert receiver_module._set_time({"iat": 100}, 150.0) == 100.0
    assert receiver_module._set_time({}, 70.0) == 70.0
    windows = receiver_module._FailureWindows()
    assert windows.seen("j") is None
    windows.first("j", 40.0)
    windows.first("j", 90.0)
    assert windows.seen("j") == 40.0, "the first failure, not the last delivery"


def _keys(*names):
    from wsfed_caep.token_cache import StaticCacheKeyProvider

    every = {"k1": bytes(range(32)), "k2": bytes(range(32, 64))}
    return lambda current: StaticCacheKeyProvider({name: every[name] for name in names}, current, bytes(range(64, 96)))


def test_untrack_of_a_session_under_an_unknown_key_returns_and_removes_it():
    from wsfed_caep.token_cache import MemoryRecordStore

    store = MemoryRecordStore()
    MemorySessionIndex(store=store, cache_key_provider=_keys("k1")("k1")).add(
        {"local_id": "L-w1", "person": "urn:uuid:wes", "email": "wes@example.com", "idp_session": "IDP-W1", "expires_at": None})
    index = MemorySessionIndex(store=store, cache_key_provider=_keys("k2")("k2"))
    receiver = SignalsReceiver("http://127.0.0.1:1", lambda ids, event=None: None, session_index=index, log=_Log())
    receiver.untrack("L-w1")
    assert store.get(index.cache.slot("L-w1")) is None


def test_a_set_ends_the_sessions_it_can_read_and_retries_the_rest(stub):
    from wsfed_caep.token_cache import MemoryRecordStore

    store = MemoryRecordStore()
    MemorySessionIndex(store=store, cache_key_provider=_keys("k1", "k2")("k1")).add(
        {"local_id": "L-x1", "person": "urn:uuid:xan", "email": "xan@example.com", "idp_session": "IDP-X1", "expires_at": None})
    MemorySessionIndex(store=store, cache_key_provider=_keys("k1", "k2")("k2")).add(
        {"local_id": "L-x2", "person": "urn:uuid:xan", "email": "xan@example.com", "idp_session": "IDP-X2", "expires_at": None})
    ended = []
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: ended.append(list(ids)), session_index=MemorySessionIndex(
        store=store, cache_key_provider=_keys("k2")("k2")), log=_Log())
    receiver.start()
    receiver.stop()
    jti = _set(stub, EVENT["account_disabled"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:xan"})
    receiver.poll_once()
    receiver.poll_once()
    assert ended == [["L-x2"]], "the session it can read is ended at once"
    assert jti not in stub.acked and jti not in stub.errs, "left to be delivered again for the one it cannot read"


def test_past_the_bound_a_retry_removes_a_listed_session_it_cannot_read(stub):
    from wsfed_caep.token_cache import MemoryRecordStore

    store = MemoryRecordStore()
    MemorySessionIndex(store=store, cache_key_provider=_keys("k1", "k2")("k1")).add(
        {"local_id": "L-x1", "person": "urn:uuid:xan", "email": "xan@example.com", "idp_session": "IDP-X1", "expires_at": None})
    MemorySessionIndex(store=store, cache_key_provider=_keys("k1", "k2")("k2")).add(
        {"local_id": "L-x2", "person": "urn:uuid:xan", "email": "xan@example.com", "idp_session": "IDP-X2", "expires_at": None})
    ended = []
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: ended.append(list(ids)), session_index=MemorySessionIndex(
        store=store, cache_key_provider=_keys("k2")("k2")), log=_Log(), session_removal_retry_sec=0)
    receiver.start()
    receiver.stop()
    jti = _set(stub, EVENT["account_disabled"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:xan"})
    receiver.poll_once()
    receiver.poll_once()
    assert jti in stub.errs and ended == [["L-x2"]]
    receiver.poll_once()  # the retry removes the session it cannot read; its id cannot be reported
    assert store.get(receiver._index.cache.slot("L-x1")) is None
    assert len(receiver._retries) == 0 and ended == [["L-x2"]]


def test_a_retry_whose_session_is_already_gone_tells_the_callback_once(stub):
    ended = []
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: ended.append(list(ids)), log=_Log(), session_removal_retry_sec=0)
    receiver.start()
    receiver.stop()
    receiver.track("L-y1", _login("yan", "IDP-Y1"))
    real = receiver._index.take
    calls = []

    def take(local_id, **kwargs):
        calls.append(local_id)
        if len(calls) == 1:
            real(local_id, **kwargs)  # the session goes, then the call fails
            raise ConnectionError("the store is down")
        return real(local_id, **kwargs)

    receiver._index.take = take
    jti = _set(stub, EVENT["session_revoked"], {"format": "complex", "user": {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:yan"}, "session": {"format": "opaque", "id": "IDP-Y1"}})
    for _ in range(4):
        receiver.poll_once()
    assert jti in stub.errs
    assert ended == [["L-y1"]], "told exactly once"
    assert len(receiver._retries) == 0


def test_with_a_cap_of_one_an_evicted_jti_is_past_the_bound_never_given_a_fresh_window():
    from wsfed_caep.ssf import receiver as receiver_module

    windows = receiver_module._FailureWindows(limit=1)
    assert windows.first("a", 100.0) == 100.0
    assert windows.first("b", 101.0) == 101.0  # evicts "a"
    first = windows.first("a", 102.0)
    assert first == float("-inf")
    assert not 102.0 - first < 15 * 60, "past the 15-minute bound at once"
    assert windows.first("a", 103.0) == float("-inf"), "and stays so; no fresh window"


def test_running_out_of_the_retry_budget_is_logged_once():
    from wsfed_caep.ssf import receiver as receiver_module

    class _Recording:
        def __init__(self):
            self.warnings = []

        def info(self, message):
            return None

        def warn(self, message):
            self.warnings.append(message)

        def error(self, message):
            return None

    log = _Recording()
    retries = receiver_module._LocalRetries(log, per_poll=2)

    def failing():
        raise ConnectionError("down")

    for _ in range(5):
        retries.add("e", failing, float("inf"))
    retries.run(0.0)
    retries.run(0.0)
    retries.run(0.0)
    assert len(log.warnings) == 1 and "budget" in log.warnings[0]
    small = receiver_module._LocalRetries(log, per_poll=10)
    small.add("e", failing, float("inf"))
    small.run(0.0)
    assert len(log.warnings) == 1, "a list within the budget logs nothing"


def test_a_set_older_than_the_bound_is_past_it_however_its_jti_is_remembered(stub):
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: None, log=_Log())
    receiver.start()
    receiver.stop()
    receiver.track("L-z1", _login("zed", "IDP-Z1"))

    def down(_local_id, **_kwargs):
        raise ConnectionError("the store is down")

    receiver._index.take = down
    jti = _set(stub, EVENT["account_disabled"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:zed"},
               iat=int(time.time()) - 16 * 60)
    receiver.poll_once()
    receiver.poll_once()
    assert jti in stub.errs, "refused at once: its iat is more than 15 minutes ago"
    assert len(receiver._retries) == 1


def _xan_split(store, unreadable_ids, readable_ids):
    """Sessions of xan: those in unreadable_ids sealed under k1 (which the receiver lacks), the
    rest under k2."""
    for local_id in unreadable_ids:
        MemorySessionIndex(store=store, cache_key_provider=_keys("k1", "k2")("k1")).add(
            {"local_id": local_id, "person": "urn:uuid:xan", "email": "xan@example.com",
             "idp_session": "IDP-" + local_id, "expires_at": None})
    for local_id in readable_ids:
        MemorySessionIndex(store=store, cache_key_provider=_keys("k1", "k2")("k2")).add(
            {"local_id": local_id, "person": "urn:uuid:xan", "email": "xan@example.com",
             "idp_session": "IDP-" + local_id, "expires_at": None})


def _poll_until(receiver, done, times=4):
    for _ in range(times):
        receiver.poll_once()
        if done():
            return
    raise AssertionError("never happened")


def test_a_retry_keeps_an_unreadable_session_listed_after_the_set(stub):
    from wsfed_caep.token_cache import MemoryRecordStore

    store = MemoryRecordStore()
    _xan_split(store, ["L-x1"], ["L-x0"])  # the listing is last written under k2, so it reads
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: None, session_index=MemorySessionIndex(
        store=store, cache_key_provider=_keys("k2")("k2")), log=_Log(), session_removal_retry_sec=0)
    receiver.start()
    receiver.stop()
    _set(stub, EVENT["account_disabled"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:xan"})
    _poll_until(receiver, lambda: len(receiver._retries) == 1)
    _xan_split(store, ["L-x3"], ["L-x4"])  # another node's sign-in after the SET; then one here
    receiver.poll_once()
    assert store.get(receiver._index.cache.slot("L-x1")) is None, "listed when the SET arrived: removed"
    assert store.get(receiver._index.cache.slot("L-x3")) is not None, "listed after it: kept"
    assert len(receiver._retries) == 0


def test_a_retry_keeps_an_unreadable_session_signed_in_again_before_the_drop(stub):
    from wsfed_caep.token_cache import MemoryRecordStore

    store = MemoryRecordStore()
    _xan_split(store, ["L-x1"], ["L-x0"])  # the listing is last written under k2, so it reads
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: None, session_index=MemorySessionIndex(
        store=store, cache_key_provider=_keys("k2")("k2")), log=_Log(), session_removal_retry_sec=0)
    receiver.start()
    receiver.stop()
    _set(stub, EVENT["account_disabled"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:xan"})
    _poll_until(receiver, lambda: len(receiver._retries) == 1)
    before = store.get(receiver._index.cache.slot("L-x1"))["version"]
    _xan_split(store, ["L-x1"], ["L-x4"])  # signed in again on a node holding k1; then one here
    assert store.get(receiver._index.cache.slot("L-x1"))["version"] != before
    receiver.poll_once()
    assert store.get(receiver._index.cache.slot("L-x1")) is not None, "signed in again: a newer sign-in, kept"
    assert len(receiver._retries) == 0


def test_a_session_whose_removal_is_retried_on_its_own_is_reported_once(stub):
    from wsfed_caep.token_cache import MemoryRecordStore

    store = MemoryRecordStore()
    _xan_split(store, ["L-q2"], ["L-q1"])
    ended = []
    index = MemorySessionIndex(store=store, cache_key_provider=_keys("k2")("k2"))
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: ended.extend(ids),
                               session_index=index, log=_Log(), session_removal_retry_sec=0)
    receiver.start()
    receiver.stop()
    real = index.take
    calls = []

    def take(local_id, **kwargs):
        calls.append(local_id)
        if len(calls) <= 2:
            raise ConnectionError("the store is down")  # the SET's removal, then its first retry
        return real(local_id, **kwargs)

    index.take = take
    _set(stub, EVENT["account_disabled"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:xan"})
    _poll_until(receiver, lambda: len(receiver._retries) == 2)
    for _ in range(3):
        receiver.poll_once()
    assert ended.count("L-q1") == 1, "told once, by its own retry"
    assert len(receiver._retries) == 0


def test_a_lookup_that_fails_for_an_event_that_ends_nothing_is_acknowledged(stub):
    from wsfed_caep.token_cache import MemoryRecordStore

    store = MemoryRecordStore()
    _xan_split(store, ["L-x1"], [])
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: None, session_index=MemorySessionIndex(
        store=store, cache_key_provider=_keys("k2")("k2")), log=_Log())
    receiver.start()
    receiver.stop()
    jti = _set(stub, EVENT["credential_change"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:xan"})
    _poll_until(receiver, lambda: jti in stub.acked)
    assert len(receiver._retries) == 0


@pytest.mark.parametrize("iat", [float("inf"), float("-inf"), float("nan"), 10 ** 400])
def test_an_iat_that_is_not_a_finite_number_is_refused(stub, iat):
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: None, log=_Log())
    receiver.start()
    receiver.stop()
    receiver.track("L-n1", _login("nan", "IDP-N1"))
    jti = _set(stub, EVENT["account_disabled"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:nan"}, iat=iat)
    _poll_until(receiver, lambda: jti in stub.errs)
    assert "finite" in stub.errs[jti]["description"]
    assert receiver._index.contains("L-n1"), "an invalid SET ends nothing"


def test_an_account_wide_event_naming_only_a_session_ends_every_session_of_its_owner(stub):
    ended = []
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: ended.extend(ids), log=_Log())
    receiver.start()
    receiver.stop()
    receiver.track("L-o1", _login("ola", "IDP-O1"))
    receiver.track("L-o2", _login("ola", "IDP-O2"))
    receiver.track("L-p1", _login("pat", "IDP-P1"))
    jti = _set(stub, EVENT["account_disabled"], {"format": "complex", "session": {"format": "opaque", "id": "IDP-O1"}})
    _poll_until(receiver, lambda: jti in stub.acked)
    assert sorted(ended) == ["L-o1", "L-o2"], "every session of the person who owns it"
    assert receiver._index.contains("L-p1")


def test_an_account_wide_event_naming_only_a_session_with_no_owner_ends_that_session(stub):
    ended = []
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: ended.extend(ids), log=_Log())
    receiver.start()
    receiver.stop()
    receiver._index.add({"local_id": "L-u1", "idp_session": "IDP-U1", "expires_at": None})
    receiver.track("L-p1", _login("pat", "IDP-P1"))
    jti = _set(stub, EVENT["account_disabled"], {"format": "complex", "session": {"format": "opaque", "id": "IDP-U1"}})
    _poll_until(receiver, lambda: jti in stub.acked)
    assert ended == ["L-u1"]
    assert receiver._index.contains("L-p1")


def _k1_cache(store, current="k1"):
    return MemorySessionIndex(store=store, cache_key_provider=_keys("k1", "k2")(current)).cache


def test_a_retry_deletes_an_unreadable_session_touched_before_the_drop(stub):
    from wsfed_caep.token_cache import MemoryRecordStore

    store = MemoryRecordStore()
    _xan_split(store, ["L-x1"], ["L-x0"])  # the listing is last written under k2, so it reads
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: None, session_index=MemorySessionIndex(
        store=store, cache_key_provider=_keys("k2")("k2")), log=_Log(), session_removal_retry_sec=0)
    receiver.start()
    receiver.stop()
    _set(stub, EVENT["account_disabled"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:xan"})
    _poll_until(receiver, lambda: len(receiver._retries) == 1)
    other = _k1_cache(store)
    slot = other.slot("L-x1")
    body, version = other._read_slot(slot)
    assert other._cas(slot, version, dict(body, last_used_at=body["last_used_at"] + 1, version=version + 1))  # a touch
    receiver.poll_once()
    assert store.get(slot) is None, "the same sign-in, touched: still removed"
    assert len(receiver._retries) == 0


def test_a_retry_whose_index_listing_cannot_be_read_stays_pending(stub):
    from wsfed_caep.token_cache import MemoryRecordStore

    store = MemoryRecordStore()
    _xan_split(store, ["L-x1"], [])  # the listing too is under k1
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: None, session_index=MemorySessionIndex(
        store=store, cache_key_provider=_keys("k2")("k2")), log=_Log(), session_removal_retry_sec=0)
    receiver.start()
    receiver.stop()
    _set(stub, EVENT["account_disabled"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:xan"})
    _poll_until(receiver, lambda: len(receiver._retries) == 1)
    receiver.poll_once()
    receiver.poll_once()
    assert len(receiver._retries) == 1, "nothing it cannot list is judged"
    assert store.get(receiver._index.cache.slot("L-x1")) is not None


@pytest.mark.parametrize("late", [False, True])
def test_a_slot_that_has_become_readable_goes_through_the_cut_off(stub, late):
    from wsfed_caep.token_cache import MemoryRecordStore

    store = MemoryRecordStore()
    _xan_split(store, ["L-x1"], ["L-x0"])
    ended = []
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: ended.extend(ids), session_index=MemorySessionIndex(
        store=store, cache_key_provider=_keys("k2")("k2")), log=_Log(), session_removal_retry_sec=0)
    receiver.start()
    receiver.stop()
    # late: the SET was issued ten minutes before these sign-ins, so none of them is its own.
    _set(stub, EVENT["account_disabled"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:xan"},
            iat=int(time.time()) - 600 if late else None)
    _poll_until(receiver, lambda: len(receiver._retries) == 1)
    both = _k1_cache(store, current="k2")
    body, version = both._read_slot(both.slot("L-x1"))
    assert both.replace("L-x1", version, body["entry"])  # sealed again under k2: readable here now
    receiver.poll_once()
    assert len(receiver._retries) == 0
    if late:
        assert receiver._index.contains("L-x1") and "L-x1" not in ended, "newer than the cut-off: kept"
    else:
        assert not receiver._index.contains("L-x1") and "L-x1" in ended


class _NoPeek:
    """A replacement index with the required methods only: no peek(), no find_strict()."""

    def __init__(self):
        self._inner = MemorySessionIndex()

    def add(self, session):
        self._inner.add(session)

    def take(self, local_id):
        return self._inner.take(local_id)

    def remove(self, local_id):
        self._inner.remove(local_id)

    def contains(self, local_id):
        return self._inner.contains(local_id)

    def by_person(self, person):
        return self._inner.by_person(person)

    def by_email(self, email):
        return self._inner.by_email(email)

    def by_idp_session(self, idp_session):
        return self._inner.by_idp_session(idp_session)


def test_an_index_without_peek_ends_what_an_event_names(stub):
    ended = []
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: ended.extend(ids),
                               session_index=_NoPeek(), log=_Log())
    receiver.start()
    receiver.stop()
    receiver.track("L-o1", _login("ola", "IDP-O1"))
    receiver.track("L-o2", _login("ola", "IDP-O2"))
    receiver.track("L-p1", _login("pat", "IDP-P1"))
    first = _set(stub, EVENT["account_disabled"], {"format": "complex", "session": {"format": "opaque", "id": "IDP-O1"}})
    _poll_until(receiver, lambda: first in stub.acked)
    assert ended == ["L-o1"], "with no peek() no owner can be found: the session's own"
    second = _set(stub, EVENT["account_disabled"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:pat"})
    _poll_until(receiver, lambda: second in stub.acked)
    assert ended == ["L-o1", "L-p1"] and receiver._index.contains("L-o2")


def test_a_late_set_ends_no_sign_in_made_after_it_and_one_of_unknown_age(stub):
    ended = []
    index = MemorySessionIndex(absolute_lifetime_ms=0)
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: ended.extend(ids),
                               session_index=index, log=_Log())
    receiver.start()
    receiver.stop()
    receiver.track("L-d1", _login("dee", "IDP-D1"))
    receiver.track("L-d2", _login("dee", "IDP-D2"))
    slot = index.cache.slot("L-d2")
    body, version = index.cache._read_slot(slot)
    old = {key: value for key, value in body.items() if key != "created_at"}  # as an earlier release wrote it
    assert index.cache._cas(slot, version, dict(old, version=version + 1))
    jti = _set(stub, EVENT["account_disabled"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:dee"},
                  iat=int(time.time()) - 600)
    _poll_until(receiver, lambda: jti in stub.acked)
    assert ended == ["L-d2"], "only the sign-in whose age is unknown"
    assert index.contains("L-d1"), "made ten minutes after the event: kept"


def test_what_a_retry_removes_is_what_was_listed_at_the_first_failure(stub):
    from wsfed_caep.token_cache import MemoryRecordStore

    store = MemoryRecordStore()
    _xan_split(store, ["L-x1"], ["L-x0"])
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: None, session_index=MemorySessionIndex(
        store=store, cache_key_provider=_keys("k2")("k2")), log=_Log())
    receiver.start()
    receiver.stop()
    jti = _set(stub, EVENT["account_disabled"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:xan"})
    receiver.poll_once()
    receiver.poll_once()
    assert jti in stub.queue and len(receiver._retries) == 0, "within the bound: left to be delivered again"
    _xan_split(store, ["L-x3"], ["L-x4"])  # another node's sign-in between the deliveries; then one here
    receiver._removal_retry_sec = 0  # the next delivery is past the bound
    _poll_until(receiver, lambda: len(receiver._retries) == 1)
    receiver.poll_once()
    assert store.get(receiver._index.cache.slot("L-x1")) is None
    assert store.get(receiver._index.cache.slot("L-x3")) is not None, "listed after the first failure: kept"



def test_a_retry_judges_the_sessions_listed_when_the_listing_was_first_read(stub):
    from wsfed_caep.token_cache import MemoryRecordStore

    store = MemoryRecordStore()
    _xan_split(store, ["L-x1"], [])  # the listing too is under k1
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: None, session_index=MemorySessionIndex(
        store=store, cache_key_provider=_keys("k2")("k2")), log=_Log())
    receiver.start()
    receiver.stop()
    jti = _set(stub, EVENT["account_disabled"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:xan"})
    receiver.poll_once()  # the listing cannot be read
    _xan_split(store, [], ["L-x4"])  # now it is under k2
    receiver.poll_once()  # read: L-x1 is what it lists
    assert jti in stub.queue and len(receiver._retries) == 0
    _xan_split(store, ["L-x3"], ["L-x5"])  # a later sign-in elsewhere; the listing reads again
    receiver._removal_retry_sec = 0
    _poll_until(receiver, lambda: len(receiver._retries) == 1)
    receiver.poll_once()
    assert store.get(receiver._index.cache.slot("L-x1")) is None
    assert store.get(receiver._index.cache.slot("L-x3")) is not None
    assert len(receiver._retries) == 0


def test_a_listing_is_dropped_with_its_jti_and_never_taken_again_once_evicted():
    from wsfed_caep.ssf import receiver as receiver_module

    windows = receiver_module._FailureWindows(limit=1)
    assert windows.listed("a", "e", None, 0.0) == (None, False, False)
    assert windows.listed("a", "e", [("s", 1)], 1.0) == ([("s", 1)], False, False), "a None is replaced"
    assert windows.listed("a", "e", [("t", 2)], 2.0) == ([("s", 1)], False, False), "the first read is kept"
    windows.done("a")
    assert windows._listed == {}, "dropped with the jti"
    assert windows.listed("b", "e", [("s", 1)], 3.0) == ([("s", 1)], False, False)
    assert windows.listed("c", "e", [("u", 3)], 4.0) == ([("u", 3)], False, False)  # evicts b
    assert "b" not in windows._listed
    assert windows.listed("b", "e", [("s", 1)], 5.0) == (None, True, True), "evicted: unknown, logged"
    assert windows.listed("b", "e", [("s", 1)], 6.0) == (None, True, False), "logged once"


def test_a_retry_takes_the_listing_when_it_first_reads_it(stub):
    from wsfed_caep.token_cache import MemoryRecordStore

    store = MemoryRecordStore()
    _xan_split(store, ["L-x1"], [])  # the listing too is under k1
    receiver = SignalsReceiver(stub.url, lambda ids, event=None: None, session_index=MemorySessionIndex(
        store=store, cache_key_provider=_keys("k2")("k2")), log=_Log(), session_removal_retry_sec=0)
    receiver.start()
    receiver.stop()
    _set(stub, EVENT["account_disabled"], {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:xan"})
    _poll_until(receiver, lambda: len(receiver._retries) == 1)  # past the bound with no listing read
    receiver.poll_once()
    assert len(receiver._retries) == 1 and store.get(receiver._index.cache.slot("L-x1")) is not None
    _xan_split(store, [], ["L-x4"])  # the listing is now under k2
    receiver.poll_once()
    assert store.get(receiver._index.cache.slot("L-x1")) is None, "taken and judged in the same run"
    assert len(receiver._retries) == 0
