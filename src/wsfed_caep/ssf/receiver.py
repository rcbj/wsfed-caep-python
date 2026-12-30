# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Shared Signals poll receiver (OpenID SSF 1.0, RFC 8936). The relying party does not start one."""

from __future__ import annotations

import contextlib
import json
import math
import sys
import threading
import time
from collections import OrderedDict, deque

from wsfed_caep.errors import WsFedError
from wsfed_caep.http_client import send
from wsfed_caep.ssf.events import DEFAULT_ENDING_EVENTS, DEFAULT_EVENTS_REQUESTED, EVENT, subject_of
from wsfed_caep.ssf.jws import verify_compact_jws
from wsfed_caep.ssf.session_index import MemorySessionIndex, tracked_from
from wsfed_caep.token_cache import KeyUnavailableError

POLL_METHOD = "urn:ietf:rfc:8936"


# How long a SET whose ended sessions could not be removed (a store or key service that is
# down, or contention) is left unacknowledged, so the transmitter delivers it again: measured
# from the SET's first failure, until the whole SET is handled. Past it the SET is refused and
# the removal is retried locally. SignalsReceiver(session_removal_retry_sec=...) changes it.
SESSION_REMOVAL_RETRY_SEC = 15 * 60


class _ForgetPending(Exception):
    """A session an event ends could not be taken out of the index: the SET is neither
    acknowledged nor refused, so the transmitter delivers it again and the session is ended then."""


# The removals that kept failing past the bound: their SET is refused, and each is kept on a
# bounded list in this process and tried again at the start of every poll until it succeeds or
# its deadline (the absolute lifetime of what it removes) passes. A poll spends at most
# LOCAL_RETRIES_PER_POLL entries or LOCAL_RETRIES_PER_POLL_SEC seconds on it, and an entry that
# fails again goes to the back, so every entry gets its turn. Each entry carries the SET's iat
# (or the time it arrived) and removes only what was created at or before it, plus
# RETRY_CLOCK_TOLERANCE_SEC.
LOCAL_RETRIES_MAX = 10_000
LOCAL_RETRIES_PER_POLL = 100
LOCAL_RETRIES_PER_POLL_SEC = 2.0
LOCAL_RETRY_DEFAULT_SEC = 30 * 24 * 3600
# The transmitter's clock and this one can differ: a retried removal also ends what was created
# up to this long after the SET's iat. Signing a re-sign-in within it out once more is the safer
# error. SignalsReceiver(retry_clock_tolerance_sec=...) changes it.
RETRY_CLOCK_TOLERANCE_SEC = 60.0


# What _forgetting returns when a removal was put on the local retry list.
_QUEUED = object()


class _RemovalRefused(Exception):
    """Removing what a SET ends kept failing past the bound: the SET is refused (setErrs), and
    each removal that failed is retried locally."""


class _LocalRetries:
    """A bounded list of (event type, removal, deadline), in the order they get their turn."""

    def __init__(self, log, limit=LOCAL_RETRIES_MAX, per_poll=LOCAL_RETRIES_PER_POLL,
                 per_poll_sec=LOCAL_RETRIES_PER_POLL_SEC):
        self._items = deque()
        self._log = log
        self._limit = limit
        self._per_poll = per_poll
        self._per_poll_sec = per_poll_sec
        self._lock = threading.Lock()
        self._budget_logged = False  # logged once until a poll gets through the whole list again

    def __len__(self):
        with self._lock:
            return len(self._items)

    def add(self, event_type, remove, until):
        with self._lock:
            self._items.append((event_type, remove, until))
            self._trim()

    def _trim(self):
        while len(self._items) > self._limit:
            dropped = self._items.popleft()
            self._log.error(f"ssf: the local retry list holds {self._limit} removals; dropped the oldest, for {dropped[0]}")

    def run(self, now):
        """Gives up to per_poll entries, for up to per_poll_sec, one try each, from the front;
        an entry that fails again goes to the back. When the budget runs out with entries not
        yet tried, that is logged once, until a poll gets through the whole list again."""
        started = time.monotonic()
        with self._lock:
            waiting = len(self._items)
        tried = 0
        while tried < waiting:
            if tried >= self._per_poll or time.monotonic() - started >= self._per_poll_sec:
                if not self._budget_logged:
                    self._budget_logged = True
                    self._log.warn(
                        f"ssf: the local retry list holds {waiting} removals, more than one poll's budget "
                        f"({self._per_poll} entries or {self._per_poll_sec} s); the rest wait for the next polls"
                    )
                return
            tried += 1
            with self._lock:
                if not self._items:
                    break
                item = self._items.popleft()
            event_type, remove, until = item
            try:
                remove()
            except Exception as err:
                if now < until:
                    with self._lock:
                        self._items.append(item)
                        self._trim()
                else:
                    self._log.error(f"ssf: a local retry of a removal for {event_type} reached its deadline and was dropped ({type(err).__name__})")
        self._budget_logged = False


class _FailureWindows:
    """jti -> when removing what its SET ends first failed, kept until the whole SET is handled.
    At most LOCAL_RETRIES_MAX, the oldest evicted first; a jti evicted from it that fails again
    is treated as past the bound. Also holds, per jti and event type, the sessions a lookup
    could not read when the listing was first read (listed()), dropped with the jti. The poll
    thread only."""

    def __init__(self, limit=LOCAL_RETRIES_MAX):
        self._first = OrderedDict()
        self._evicted = OrderedDict()  # jti -> whether the loss of its listing is still to be logged
        self._listed: dict = {}
        self._limit = limit

    def first(self, jti, now):
        if jti is None:
            return float("-inf")
        if jti in self._first:
            return self._first[jti]
        if jti in self._evicted:
            return float("-inf")
        while len(self._first) >= self._limit:
            old, _when = self._first.popitem(last=False)
            self._listed.pop(old, None)
            self._evicted[old] = True
            while len(self._evicted) > self._limit:
                self._evicted.popitem(last=False)
        self._first[jti] = now
        return now

    def seen(self, jti):
        """When removing what the SET ends first failed, or None."""
        return None if jti is None else self._first.get(jti)

    def listed(self, jti, event_type, listed, now):
        """(the listing a retry judges, whether the jti was lost, whether that is not logged
        yet). listed is this lookup's (slot, generation) pairs, or None when the index listing
        itself could not be read. The first listing that could be read is kept, a None is
        replaced by it, and a jti this process stopped tracking gets None and lost: what it
        listed is unknown, and is never taken afresh. The record of an evicted jti is itself
        bounded (LOCAL_RETRIES_MAX): after that many more evictions the jti is unknown here
        again, and a failure of it starts a fresh window and a fresh listing."""
        if self.first(jti, now) == float("-inf"):
            unlogged = bool(self._evicted.get(jti))
            if jti in self._evicted:
                self._evicted[jti] = False
            return None, True, unlogged
        held = self._listed.setdefault(jti, {})
        if held.get(event_type) is None:
            held[event_type] = None if listed is None else list(listed)
        return held[event_type], False, False

    def done(self, jti):
        self._first.pop(jti, None)
        self._evicted.pop(jti, None)
        self._listed.pop(jti, None)


def _failed_for(now, first):
    return "longer than this process remembers" if first == float("-inf") else f"{int(now - first)} s"


def _number(value):
    """A JSON number (not a bool) as a float, or None for anything else. A number that is not
    finite (Python's json reads Infinity, -Infinity and NaN) raises ValueError."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except OverflowError:
        raise ValueError("not a finite number") from None
    if not math.isfinite(number):
        raise ValueError("not a finite number")
    return number


def _set_time(payload, arrived):
    """The earlier of the SET's iat (when it carries a number) and the time it arrived, which
    for a SET delivered again is the time of its first failure."""
    iat = payload.get("iat") if isinstance(payload, dict) else None
    if isinstance(iat, (int, float)) and not isinstance(iat, bool):
        return min(float(iat), float(arrived))
    return float(arrived)


class _Log:
    def info(self, message: str) -> None:
        print(message)

    def warn(self, message: str) -> None:
        print(message, file=sys.stderr)

    def error(self, message: str) -> None:
        print(message, file=sys.stderr)


class SignalEvent:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


class SignalsReceiver:
    def __init__(self, transmitter: str, on_end_sessions, tls: dict | None = None, headers=None,
                 events_requested=None, end_on=None, session_index=None, subject_attribute: str | None = None,
                 description: str | None = None, poll_interval_ms: int = 5000, max_events: int = 50, log=None,
                 add_subjects: bool = True, pep=None, session_removal_retry_sec: float = SESSION_REMOVAL_RETRY_SEC,
                 retry_clock_tolerance_sec: float = RETRY_CLOCK_TOLERANCE_SEC):
        if not callable(on_end_sessions):
            raise WsFedError("config", "onEndSessions is required")
        if not isinstance(transmitter, str) or not (transmitter.startswith("http://") or transmitter.startswith("https://")):
            raise WsFedError("config", "transmitter must be an http(s) URL")
        self.transmitter = transmitter.rstrip("/")
        self._on_end = on_end_sessions
        self._tls = tls or {}
        self._headers = headers
        self._end_on = list(end_on or DEFAULT_ENDING_EVENTS)
        self._index = session_index or MemorySessionIndex()
        self._subject_attribute = subject_attribute
        self._description = description
        self._poll_interval_ms = poll_interval_ms
        self._max_events = max_events
        self._log = log or _Log()
        self._removal_retry_sec = float(session_removal_retry_sec)
        self._retry_tolerance_sec = float(retry_clock_tolerance_sec)
        self._windows = _FailureWindows()
        self._set_iat = None  # the iat of the SET being handled; the poll thread only
        self._retries = _LocalRetries(self._log)
        self._refused_removals = 0  # in the SET being handled; the poll thread only
        self._add_subjects = add_subjects
        self._config = None
        self._stream = None
        self._keys: list[dict] = []
        self._keys_at = 0.0
        self._timer: threading.Timer | None = None
        self._running = False
        self._ack: list[str] = []
        self._errs: dict = {}
        self._handlers: dict[str, list] = {}
        self._poll_lock = threading.Lock()
        self._subject_locks = _KeyedLocks()
        self._timer_lock = threading.Lock()
        self._health_lock = threading.Lock()
        self._subjects = {"added": 0, "removed": 0, "refused": 0, "failed": 0, "last_error": ""}
        self._inflight = None
        self._thread: threading.Thread | None = None
        self._pep_stream = None
        requested = list(events_requested or DEFAULT_EVENTS_REQUESTED)
        kept = None
        if pep is not None:
            from wsfed_caep import pep as embedded

            client = embedded.pem_thumbprint((tls or {}).get("key"))
            theirs = embedded.key_thumbprint(pep)
            if client and theirs and client == theirs:
                raise WsFedError(
                    "config",
                    "the receiver's TLS client key is pep.assertionKey; the PEP needs a key of its own",
                )
            if embedded.wants_events(pep):
                kept = pep
                event_name = embedded.policies_changed_event()
                if event_name not in requested:
                    requested.append(event_name)

                def _policy(event, policy_pep=pep, name=event_name):
                    try:
                        embedded.on_policy_event(policy_pep, getattr(event, "payload", {}) or {})
                    except Exception as err:
                        self._log.warn(f"ssf: a handler for {name} threw (the SET is still acknowledged): {err}")

                self._handlers.setdefault(event_name, []).append(_policy)
        self._events_requested = requested
        self._pep = kept

    @property
    def stream(self):
        return self._stream

    @property
    def events_requested(self) -> list[str]:
        """The event types this receiver asks its stream for."""
        return list(self._events_requested)

    def is_tracked(self, local_id: str) -> bool:
        """Tracked, not untracked, not past its expiry, and not ended by an event."""
        return self._index.contains(local_id)

    def subjects_health(self) -> dict:
        """What Add Subject and Remove Subject have done since the receiver was made."""
        with self._health_lock:
            return dict(self._subjects)

    def track(self, local_id: str, login, expires_at=None) -> None:
        """Tracks a local session and, when add_subjects is on and the receiver is running, asks the transmitter to send events about that person.

        The call is inline and never fails the sign-in. A track and an untrack
        of the same person are serialised, index change and subject call
        together, so the transmitter's last word on a person matches the index.
        local_id must be unique for each sign-in and never reused: it names the
        session in the index, in every retry and to on_end_sessions.
        """
        session = tracked_from(local_id, login, self._subject_attribute, expires_at)
        with self._subject_locks.held(_subject_key(session)):
            self._index.add(session)
            self._subject_call(True, session)

    def untrack(self, local_id: str) -> None:
        """Forgets a local session at sign-out. A key problem never fails the sign-out: it is
        logged, and the session the index could not read is removed without a Remove Subject."""
        try:
            self._forget(local_id)
        except KeyUnavailableError as err:
            self._log.warn(f"ssf: untrack could not read every record it touched ({type(err).__name__})")

    def on(self, event_type: str, handler):
        self._handlers.setdefault(event_type, []).append(handler)
        return self

    def _call(self, method: str, url: str, body=None) -> dict:
        headers = {"accept": "application/json"}
        if self._headers:
            headers.update(self._headers() or {})
        if body is not None:
            headers["content-type"] = "application/json"
        answer = send(url, {"method": method, "headers": headers, **({"body": json.dumps(body)} if body is not None else {})}, self._tls, "ssf")
        parsed = None
        if answer["body"]:
            try:
                parsed = json.loads(answer["body"])
            except json.JSONDecodeError:
                parsed = answer["body"]
        return {"status": answer["status"], "json": parsed}

    def _discover(self) -> dict:
        url = f"{self.transmitter}/.well-known/ssf-configuration"
        response = self._call("GET", url)
        config = response["json"]
        if response["status"] != 200 or not isinstance(config, dict) or not config.get("configuration_endpoint") or not config.get("jwks_uri"):
            raise WsFedError("ssf", f"{url} answered {response['status']} without a usable transmitter configuration")
        supported = config.get("delivery_methods_supported")
        if supported and POLL_METHOD not in supported:
            raise WsFedError("ssf", "the transmitter does not offer poll delivery (RFC 8936)")
        return config

    def _jwks(self, force: bool = False) -> list[dict]:
        import time

        if not force and self._keys and time.time() - self._keys_at < 3600:
            return self._keys
        response = self._call("GET", self._config["jwks_uri"])
        keys = response["json"].get("keys") if isinstance(response["json"], dict) else None
        if response["status"] != 200 or not isinstance(keys, list):
            raise WsFedError("ssf", f"the transmitter's JWKS answered {response['status']}")
        self._keys = keys
        self._keys_at = time.time()
        return keys

    def _ensure_stream(self) -> dict:
        endpoint = self._config["configuration_endpoint"]
        listed = self._call("GET", endpoint)
        if listed["status"] == 200:
            raw = listed["json"]
            all_streams = raw if isinstance(raw, list) else ([raw] if raw else [])
            mine = next((item for item in all_streams if isinstance(item, dict) and item.get("delivery", {}).get("method") == POLL_METHOD and item.get("stream_id")), None)
            if mine:
                return self._with_requested_events(mine, endpoint)
        elif listed["status"] != 404:
            raise WsFedError("ssf", f"listing the streams at {endpoint} answered {listed['status']}: {json.dumps(listed['json'])[:300]}")
        body = {"delivery": {"method": POLL_METHOD}, "events_requested": self._events_requested}
        if self._description:
            body["description"] = self._description
        created = self._call("POST", endpoint, body)
        stream = created["json"] if isinstance(created["json"], dict) else {}
        if created["status"] not in (200, 201) or not stream.get("stream_id"):
            raise WsFedError("ssf", f"creating a stream at {endpoint} answered {created['status']}: {json.dumps(created['json'])[:300]}")
        return stream

    def start(self) -> None:
        if self._running:
            return
        self._config = self._discover()
        self._jwks(True)
        self._stream = self._ensure_stream()
        if not (self._stream.get("delivery") or {}).get("endpoint_url"):
            raise WsFedError("ssf", "the stream has no poll endpoint_url")
        if self._pep is not None:
            carried = self._carries(self._stream, "events_delivered")
            if not isinstance(self._stream.get("events_delivered"), list):
                carried = self._carries(self._stream, "events_requested")
            if not isinstance(self._stream.get("events_delivered"), list) and not isinstance(self._stream.get("events_requested"), list):
                carried = True
            self._pep_stream = self._stream_state("requested" if carried else "excluded")
            self._report_pep_stream(self._pep_stream)
        self._running = True
        delivered = self._stream.get("events_delivered") or []
        self._log.info(f"ssf: polling stream {self._stream.get('stream_id')} at {self._stream['delivery']['endpoint_url']}, delivering {len(delivered)} event type(s)")
        if self._add_subjects and self._pep is not None:
            from wsfed_caep.pep import config_of, field

            try:
                application = field(config_of(self._pep), "application")
            except Exception:
                application = None
            if application:
                self._send_subject(True, {"format": "opaque", "id": application})
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        # Under _timer_lock, so a poll finishing now cannot arm a timer after
        # this cancels the last one.
        with self._timer_lock:
            self._running = False
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
        self._report_pep_stream(self._stream_state("down") if self._pep is not None else None)
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=20)
            self._thread = None

    def _loop(self) -> None:
        if not self._running:
            return
        delay = self._poll_interval_ms
        try:
            more = self.poll_once()
            if more:
                delay = 0
        except Exception as err:
            self._log.warn(f"ssf: poll failed: {err}")
            delay = min(self._poll_interval_ms * 4, 60_000)
        with self._timer_lock:
            if self._running:
                self._timer = threading.Timer(delay / 1000, self._loop)
                self._timer.daemon = True
                self._timer.start()

    def poll_once(self) -> bool:
        with self._poll_lock:
            if self._inflight is None:
                flight = {"event": threading.Event(), "result": None, "error": None}
                self._inflight = flight
                owner = True
            else:
                flight = self._inflight
                owner = False
        if not owner:
            flight["event"].wait()
            if flight["error"] is not None:
                raise flight["error"]
            return flight["result"]
        try:
            flight["result"] = self._poll_now()
            self._report_pep_stream(self._pep_stream)
            return flight["result"]
        except Exception as err:
            self._report_pep_stream(self._stream_state("down") if self._pep is not None else None)
            flight["error"] = err
            raise
        finally:
            with self._poll_lock:
                if self._inflight is flight:
                    self._inflight = None
            flight["event"].set()

    def _poll_now(self) -> bool:
        url = self._stream["delivery"]["endpoint_url"]
        ack = self._ack
        self._ack = []
        set_errs = self._errs
        self._errs = {}
        body = {"maxEvents": self._max_events, "returnImmediately": True}
        if ack:
            body["ack"] = ack
        if set_errs:
            body["setErrs"] = set_errs
        self._retries.run(time.time())
        response = self._call("POST", url, body)
        if response["status"] != 200:
            self._ack = ack + self._ack
            self._errs = {**set_errs, **self._errs}
            raise WsFedError("ssf", f"the poll answered {response['status']}: {json.dumps(response['json'])[:300]}")
        payload = response["json"] if isinstance(response["json"], dict) else {}
        for jti, token in (payload.get("sets") or {}).items():
            self._refused_removals = 0
            try:
                self._handle(jti, token)
                if self._refused_removals:
                    raise _RemovalRefused(
                        f"{self._refused_removals} removal(s) of the sessions it ends kept failing; retried locally")
                self._windows.done(jti)
                self._ack.append(jti)
            except _ForgetPending as err:
                self._log.warn(f"ssf: SET {jti} is left to be delivered again: {err}")
            except Exception as err:
                self._windows.done(jti)
                description = str(err)
                self._log.warn(f"ssf: SET {jti} refused: {description}")
                code = "invalid_key" if isinstance(err, WsFedError) and err.code == "signature" else "invalid_request"
                self._errs[jti] = {"err": code, "description": description}
        return bool(payload.get("moreAvailable"))

    def _handle(self, jti: str, token: str) -> None:
        try:
            verified = verify_compact_jws(token, self._jwks())
        except WsFedError as err:
            if not ("publishes no" in str(err) or "does not verify" in str(err)):
                raise
            verified = verify_compact_jws(token, self._jwks(True))
        header, payload = verified["header"], verified["payload"]
        if header.get("typ") is not None and str(header["typ"]).lower() != "secevent+jwt":
            raise WsFedError("validation", f"the SET's typ is {header.get('typ')}")
        if payload.get("iss") != self._config["issuer"]:
            raise WsFedError("validation", f"the SET was issued by {payload.get('iss')}, not {self._config['issuer']}")
        want = self._stream.get("aud")
        want_list = want if isinstance(want, list) else ([want] if want else [])
        aud = payload.get("aud")
        aud_list = [str(item) for item in (aud if isinstance(aud, list) else ([aud] if aud is not None else []))]
        if want_list and not any(item in want_list for item in aud_list):
            raise WsFedError("validation", f"the SET is for {', '.join(aud_list)}, not this stream")
        if payload.get("jti") is not None and payload.get("jti") != jti:
            raise WsFedError("validation", "the SET's jti is not the one it was delivered under")
        events = payload.get("events")
        if not isinstance(events, dict) or not events:
            raise WsFedError("validation", "the SET carries no events")
        try:
            iat = _number(payload.get("iat"))
        except ValueError:
            raise WsFedError("validation", "the SET's iat is not a finite number") from None
        # A SET this old is past the bound however this process remembers its jti.
        self._set_iat = iat
        # Toward revocation: a retry also ends what was created up to the tolerance after it.
        arrived = self._windows.seen(jti)
        when = _set_time(payload, time.time() if arrived is None else arrived) + self._retry_tolerance_sec
        for event_type, body in events.items():
            subject = subject_of(payload.get("sub_id") if payload.get("sub_id") is not None else (body or {}).get("subject") if isinstance(body, dict) else None, self._config["issuer"])
            sessions, lookup_error = self._looking_up(jti, event_type, subject)
            ends = event_type in self._end_on and len(sessions) > 0
            queued: list = []  # sessions whose removal is retried on its own
            event = SignalEvent(
                type=event_type,
                payload=body or {},
                subject=subject,
                jti=jti,
                sessions=sessions,
                ended=ends,
                iat=payload.get("iat") if isinstance(payload.get("iat"), (int, float)) and not isinstance(payload.get("iat"), bool) else None,
                txn=payload.get("txn") if isinstance(payload.get("txn"), str) else None,
            )
            if ends:
                # The library's own removals come first, then the application's callback, told
                # of each session removed so far, even when a later one fails (pending or
                # refused); a callback that throws is logged and the SET is still acknowledged.
                removed = []
                try:
                    for local_id in sessions:
                        outcome = self._forgetting(jti, event_type, local_id, when, event)
                        if outcome is _QUEUED:
                            queued.append(local_id)
                        elif outcome:
                            removed.append(local_id)
                finally:
                    self._tell_ended(removed, event)
            if lookup_error is not None and event_type in self._end_on:
                self._lookup_unfinished(jti, event_type, subject, when, body, payload, lookup_error, queued)
            for handler in [*(self._handlers.get(event_type) or []), *(self._handlers.get("*") or [])]:
                try:
                    handler(event)
                except Exception as err:
                    self._log.error(f"ssf: a handler for {event_type} threw (SET {jti} is still acknowledged): {err}")

    def _sessions_for(self, event_type: str, subject: dict) -> list[str]:
        if event_type in (EVENT["verification"], EVENT["stream_updated"]):
            return []
        # Only CAEP session-revoked is narrowed to the session a complex subject names; an
        # account-wide event (account-disabled, credential-compromise, ...) ends every session of
        # the user, and of the named session too.
        found: list = []
        unreadable: list = []
        problem = None
        listings_read = True

        def look(kind, value):
            nonlocal problem, listings_read
            try:
                ids = list(self._lookup(kind, value))
            except KeyUnavailableError as err:
                ids = list(getattr(err, "found", []) or [])
                listed = list(getattr(err, "unreadable", []) or [])
                if not listed:
                    listings_read = False  # the listing itself could not be read
                unreadable.extend(one for one in listed if one not in unreadable)
                problem = err
            found.extend(one for one in ids if one not in found)

        if event_type == EVENT["session_revoked"] and subject.get("idp_session"):
            look("sid", subject["idp_session"])
        else:
            if subject.get("person"):
                look("sub", subject["person"])
            elif subject.get("email"):
                look("email", subject["email"])
            if subject.get("idp_session") and (subject.get("person") or subject.get("email")):
                look("sid", subject["idp_session"])
            elif subject.get("idp_session"):
                # An account-wide event that names only a session ends every session of the
                # people who own that session's sessions; the sessions under the sid alone are
                # what is ended when no owner can be found.
                before = len(found)
                look("sid", subject["idp_session"])
                for kind, value in self._owners_of(found[before:]):
                    look(kind, value)
        if problem is not None:
            # The readable sessions travel with the error, so the caller ends them first.
            err = KeyUnavailableError(str(problem))
            err.found = found
            err.unreadable = unreadable
            err.listings_read = listings_read
            raise err
        return found

    def _owners_of(self, local_ids) -> list[tuple[str, str]]:
        """The people who own these sessions, as ("sub", person) or, for a session with no
        person, ("email", address); none when the index has no peek()."""
        peek = getattr(self._index, "peek", None)
        if not callable(peek):
            return []
        owners: list = []
        for local_id in local_ids:
            record = peek(local_id) or {}
            owner = ("sub", record["person"]) if record.get("person") else \
                (("email", record["email"]) if record.get("email") else None)
            if owner is not None and owner not in owners:
                owners.append(owner)
        return owners

    def _lookup(self, kind: str, value) -> list:
        """A SET's lookup: through the index's find_strict() when it has one, so a listed session
        under a key this process does not hold raises (and the SET goes through the bound and the
        retry list) rather than being left out."""
        strict = getattr(self._index, "find_strict", None)
        if callable(strict):
            return strict(kind, value)
        if kind == "sid":
            return self._index.by_idp_session(value)
        return self._index.by_email(value) if kind == "email" else self._index.by_person(value)

    def verify(self, state: str | None = None) -> None:
        endpoint = (self._config or {}).get("verification_endpoint") if self._config else None
        if not isinstance(endpoint, str):
            raise WsFedError("ssf", "the transmitter publishes no verification_endpoint")
        body = {"stream_id": self._stream["stream_id"]}
        if state:
            body["state"] = state
        response = self._call("POST", endpoint, body)
        if response["status"] not in (200, 204):
            raise WsFedError("ssf", f"verification answered {response['status']}")

    def _with_requested_events(self, found: dict, endpoint: str) -> dict:
        """A stream found rather than created can predate an event type this receiver asks for now.

        PATCH merges the missing types in. A transmitter that refuses leaves
        the stream as it was; the receiver still starts.
        """
        requested = self._event_names(found.get("events_requested"))
        if requested is None:
            requested = self._event_names(found.get("events_delivered"))
        if requested is None:
            return found
        missing = [event for event in self._events_requested if event not in requested]
        if not missing:
            return found
        stream_id = str(found.get("stream_id"))
        body = {"stream_id": stream_id, "events_requested": [*requested, *missing]}
        try:
            updated = self._call("PATCH", endpoint, body)
            nxt = updated["json"] if isinstance(updated["json"], dict) else None
            if updated["status"] == 200 and isinstance(nxt, dict) and stream_id == str(nxt.get("stream_id")):
                if "delivery" not in nxt and found.get("delivery") is not None:
                    nxt["delivery"] = found["delivery"]
                return nxt
            self._log.error(
                f"ssf: adding {', '.join(missing)} to stream {stream_id} answered {updated['status']}: {json.dumps(updated['json'])[:300]}"
            )
        except Exception as err:
            self._log.error(f"ssf: adding {', '.join(missing)} to stream {stream_id} failed: {err}")
        return found

    def _past_bound(self, jti, event_type: str, what: str, err: Exception) -> bool:
        """For a failure while handling a SET: False within session_removal_retry_sec of the
        SET's first failure (the caller leaves it to be delivered again); past that, logs it at
        error level, counts the SET as refused, and returns True (the caller queues a retry)."""
        now = time.time()
        first = self._windows.first(jti, now)
        iat = getattr(self, "_set_iat", None)
        old = iat is not None and now - iat > self._removal_retry_sec
        if now - first < self._removal_retry_sec and not old:
            return False
        self._log.error(
            f"ssf: {what} for SET {jti} ({event_type}) has failed for {_failed_for(now, first)} "
            f"({type(err).__name__}: {err}); the SET is refused and it is retried locally"
        )
        self._refused_removals += 1
        return True

    def _looking_up(self, jti, event_type: str, subject: dict) -> tuple:
        """(the sessions an event names that could be read, the lookup error or None). A
        lookup that could read only some of them returns those with the error."""
        try:
            return self._sessions_for(event_type, subject), None
        except Exception as err:
            return list(getattr(err, "found", []) or []), err

    def _lookup_unfinished(self, jti, event_type: str, subject: dict, when: float, body, payload, err,
                           queued=()) -> None:
        """After the readable sessions were ended: a lookup that could not read every session
        leaves the SET to be delivered again, within the bound; past it the rest of the ending
        is retried locally and the SET is refused. The sessions listed then that could not be
        read travel with the retry, with the version each held, and sessions whose removal is
        retried on its own (queued) are left to that retry."""
        listed = None
        if isinstance(err, KeyUnavailableError) and getattr(err, "listings_read", False):
            listed = [tuple(one) for one in (getattr(err, "unreadable", None) or [])]
        # A retry judges the sessions listed when the listing was first read: a delivery again
        # is later, and a session listed by then may be newer than the event.
        listed, lost, unlogged = self._windows.listed(jti, event_type, listed, time.time())
        if unlogged:
            self._log.warn(f"ssf: SET {jti} ({event_type}) is no longer tracked here; the sessions "
                           "it could not read are kept, and its retry waits until its deadline")
        if not self._past_bound(jti, event_type, "looking up the sessions it names", err):
            raise _ForgetPending(f"a lookup failed ({type(err).__name__})") from err
        iat = _number(payload.get("iat"))
        txn = payload.get("txn") if isinstance(payload.get("txn"), str) else None
        skip = frozenset(queued)
        # Shared with the retry, which takes the listing itself when none could be read yet.
        cell = {"listed": listed, "lost": lost}
        self._retries.add(event_type,
                          lambda: self._end_later(jti, event_type, subject, when, body, iat, txn, cell, skip),
                          time.time() + self._retry_lifetime())

    def _end_later(self, jti, event_type: str, subject: dict, when: float, body, iat=None, txn=None,
                   cell=None, skip=frozenset()) -> None:
        """A local retry of an ending whose lookup failed: only sessions tracked at or before
        when are removed, and the callback is told of those. Of the sessions it could not read,
        only those listed when the listing was first read (cell["listed"], (slot, generation)
        pairs) are removed, each only while it is still that sign-in; a newer sign-in is kept,
        and a slot that kept changing keeps the retry on the list. When no listing could be read
        yet, the first retry that reads one takes it and judges it in the same run, unless the
        event's jti was lost (cell["lost"])."""
        if event_type not in self._end_on:
            return
        ended, failure = [], None
        ids, lookup_error = self._looking_up(jti, event_type, subject)
        cell = cell if cell is not None else {"listed": None, "lost": True}
        read = isinstance(lookup_error, KeyUnavailableError) and getattr(lookup_error, "listings_read", False)
        if cell["listed"] is None and not cell["lost"] and read:
            cell["listed"] = [tuple(one) for one in (getattr(lookup_error, "unreadable", None) or [])]
        listed = cell["listed"]
        if listed is not None and read:
            # What cannot be read now is judged by what was listed when the event arrived:
            # a session listed since is newer than the event, and is not this retry's.
            lookup_error = None
        changed = 0
        if listed:
            drop = getattr(self._index, "drop_unreadable_slots", None)
            if callable(drop):
                result = drop(listed)
                ids = list(ids) + [one for one in result.get("readable", []) if one not in ids]
                changed = int(result.get("pending", 0))
                if result.get("dropped"):
                    # Its id cannot be read, so the callback is not told.
                    self._log.warn(f"ssf: a local retry of SET {jti} ({event_type}) removed "
                                   f"{result['dropped']} session(s) it could not read")
            else:
                changed = len(listed)
        for local_id in ids:
            if local_id in skip:
                continue
            try:
                if self._forget(local_id, created_before=when):
                    ended.append(local_id)
            except Exception as err:
                failure = err
        if ended:
            event = SignalEvent(type=event_type, payload=body or {}, subject=subject, jti=jti, sessions=ended,
                                ended=True, iat=iat, txn=txn)
            try:
                self._on_end(ended, event)
            except Exception as err:
                self._log.error(f"ssf: onEndSessions threw for {event_type} (a local retry of SET {jti}): {err}")
        if failure is not None:
            raise failure  # kept on the list; the sessions already ended are not asked again
        if lookup_error is not None:
            raise lookup_error
        if changed:
            raise KeyUnavailableError(f"{changed} session(s) listed when the SET first failed kept changing while being removed")

    def _forgetting(self, jti, event_type: str, local_id: str, when: float, event=None):
        """Removes a session an event ends. A failure of any kind leaves the SET unacknowledged
        (_ForgetPending), until session_removal_retry_sec have passed since the SET's first
        failure; past that it is logged at error level, the removal (of a session tracked at or
        before when) goes on the local retry list, the rest of the SET is handled, and the SET is
        refused."""
        try:
            # The same cut-off as a retry: a sign-in made after the event (past the tolerance)
            # is not the event's, however late the SET arrives.
            if self._forget(local_id, created_before=when):
                return True
            return not self._index.contains(local_id)  # gone already: ended; newer: kept
        except Exception as err:
            if not self._past_bound(jti, event_type, "removing a session it ends", err):
                raise _ForgetPending(f"a session it ends could not be removed ({type(err).__name__})") from err
            self._retries.add(event_type, lambda: self._retried_forget(local_id, when, event),
                              time.time() + self._retry_lifetime())
            return _QUEUED

    def _tell_ended(self, removed: list, event) -> None:
        """on_end_sessions for the sessions removed; a callback that throws is logged."""
        if not removed or event is None:
            return
        try:
            self._on_end(list(removed), event)
        except Exception as err:
            self._log.error(f"ssf: onEndSessions threw for {event.type} (SET {event.jti} is still acknowledged): {err}")

    def _retried_forget(self, local_id: str, when: float, event) -> None:
        """A local retry of a session's removal; the callback is told once no session tracked by
        the SET's time remains (removed now, or already gone), and not when a newer one is kept."""
        if self._forget(local_id, created_before=when) or not self._index.contains(local_id):
            self._tell_ended([local_id], event)

    def _retry_lifetime(self) -> float:
        cache = getattr(self._index, "cache", None)
        absolute = getattr(cache, "_absolute", 0) or 0
        return absolute if absolute > 0 else LOCAL_RETRY_DEFAULT_SEC

    def _forget(self, local_id: str, created_before=None) -> bool:
        """Takes the session out of the index and sends the Remove Subject call it owes; True
        when a session was taken. The index's peek() is optional: with it, the look-ups come
        first, so a failure in one leaves the session in place for the SET delivered again."""
        while True:
            # The key comes from the indexed session; the lock is taken before
            # the session is removed, and the removal checks it is the same
            # session, so a concurrent re-track under another person retries.
            key = self._key_of(local_id)
            if key is None:
                # Not found by peek(): only a record this process cannot read is removed here
                # (or, for a retry, raises); a session tracked meanwhile is taken under its
                # person's lock on the next turn.
                drop = getattr(self._index, "drop_unreadable", None)
                if not callable(drop):
                    return False
                state = drop(local_id, raise_instead=created_before is not None)
                if state is None:
                    continue
                return bool(state)
            with self._subject_locks.held(key):
                if self._key_of(local_id) != key:
                    continue
                return self._forget_held(local_id, created_before)

    def _key_of(self, local_id: str):
        """The lock key of a tracked session, or None when it is not tracked.
        An index without peek() shares one key for every person."""
        peek = getattr(self._index, "peek", None)
        if peek is None:
            return "*" if self._index.contains(local_id) else None
        session = peek(local_id)
        return None if session is None else _subject_key(session)

    def _take(self, local_id: str, created_before):
        if created_before is not None and getattr(self._index, "takes_created_before", False):
            return self._index.take(local_id, created_before=created_before)
        return self._index.take(local_id)

    def _forget_held(self, local_id: str, created_before=None) -> bool:
        peek = getattr(self._index, "peek", None)
        last = False
        if callable(peek):
            session = peek(local_id)
            last = session is not None and self._last_holder(session, local_id)
        taken = self._take(local_id, created_before)
        if taken is None:
            return False
        if last:
            self._subject_call(False, taken)
            return True
        # Another process may have ended the person's other session between the look-up and
        # the removal: checked again, and sent when nobody holds it now.
        try:
            now_last = self._last_holder(taken, local_id)
        except Exception as err:
            self._log.warn(f"ssf: checking a person's other sessions after a removal failed: {type(err).__name__}")
            now_last = False
        if now_last:
            self._subject_call(False, taken)
        return True

    def _last_holder(self, session: dict, local_id: str) -> bool:
        """Whether no other tracked session holds this session's person (or email)."""
        person = session.get("person")
        email = session.get("email")
        if person:
            holders = self._index.by_person(person)
        elif email:
            holders = self._index.by_email(email)
        else:
            holders = []
        return not [other for other in holders if other != local_id]

    def _subject_call(self, add: bool, session: dict) -> None:
        """Add Subject or Remove Subject for a tracked person. Never retried, never an error to the caller."""
        if not self._add_subjects or not self._running:
            return
        issuer = "" if not self._config or self._config.get("issuer") is None else str(self._config.get("issuer"))
        subject = self._subject_of_session(session, issuer)
        if subject is None:
            return
        self._send_subject(add, subject)

    @staticmethod
    def _subject_of_session(session: dict, issuer: str) -> dict | None:
        person = session.get("person")
        if person and issuer:
            return {"format": "iss_sub", "iss": issuer, "sub": person}
        email = session.get("email")
        if email:
            return {"format": "email", "email": email}
        return None

    def _send_subject(self, add: bool, subject: dict) -> None:
        """Add Subject or Remove Subject for ``subject`` on this stream, once. Counted, never thrown."""
        name = "add_subject_endpoint" if add else "remove_subject_endpoint"
        endpoint = "" if not self._config or self._config.get(name) is None else str(self._config.get(name))
        stream_id = "" if not self._stream or self._stream.get("stream_id") is None else str(self._stream.get("stream_id"))
        if not endpoint or endpoint == "null" or not stream_id or stream_id == "null":
            return
        body = {"stream_id": stream_id, "subject": subject}
        if add:
            body["verified"] = True
        what = "adding" if add else "removing"
        fmt = subject.get("format")
        try:
            outcome = self._call("POST", endpoint, body)
            line = f"ssf: {what} a subject ({fmt}) on stream {stream_id} answered {outcome['status']}: {json.dumps(outcome['json'])[:300]}"
            with self._health_lock:
                if 200 <= outcome["status"] < 300:
                    self._subjects["added" if add else "removed"] += 1
                    return
                if 400 <= outcome["status"] < 500:
                    self._subjects["refused"] += 1
                else:
                    self._subjects["failed"] += 1
                self._subjects["last_error"] = line
            if outcome["status"] == 403:
                self._log.warn(line)
            else:
                self._log.error(line)
        except Exception as err:
            line = f"ssf: {what} a subject ({fmt}) on stream {stream_id} failed: {err}"
            with self._health_lock:
                self._subjects["failed"] += 1
                self._subjects["last_error"] = line
            self._log.error(line)

    def _report_pep_stream(self, state) -> None:
        if self._pep is None or state is None:
            return
        from wsfed_caep.pep import set_event_stream

        try:
            set_event_stream(self._pep, state)
        except Exception as err:
            self._log.warn(f"ssf: the PEP was not told the stream state: {err}")

    def _stream_state(self, name: str):
        from wsfed_caep.pep import stream_state

        return stream_state(name)

    @staticmethod
    def _carries(stream: dict, name: str) -> bool:
        from wsfed_caep.pep import policies_changed_event

        listed = stream.get(name)
        if not isinstance(listed, list):
            return False
        wanted = policies_changed_event()
        return any(str(item) == wanted for item in listed)

    @staticmethod
    def _event_names(value) -> list[str] | None:
        if not isinstance(value, list):
            return None
        return [str(item) for item in value if item is not None]


def _subject_key(session: dict) -> str:
    """Which person a session's Add and Remove Subject calls are about."""
    person = session.get("person")
    if person:
        return "person:" + str(person)
    email = session.get("email")
    if email:
        return "email:" + str(email).lower()
    return "*"


class _KeyedLocks:
    """A lock per key, dropped when nobody holds or waits for it."""

    def __init__(self) -> None:
        self._guard = threading.Lock()
        self._locks: dict[str, list] = {}

    @contextlib.contextmanager
    def held(self, key: str):
        with self._guard:
            entry = self._locks.get(key)
            if entry is None:
                entry = [threading.RLock(), 0]
                self._locks[key] = entry
            entry[1] += 1
        try:
            with entry[0]:
                yield
        finally:
            with self._guard:
                entry[1] -= 1
                if entry[1] == 0:
                    self._locks.pop(key, None)
