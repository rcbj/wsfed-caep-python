#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""WS-Federation demo. stdlib HTTP only.

GET /healthz is 200 ok before the identity provider is reachable. GET /login redirects with
wa=wsignin1.0. POST at the reply URL accepts the sign-in. GET there with wsignoutcleanup1.0
is a GIF. POST /logout signs out here and at the identity provider. POST /signals/verify asks
the receiver for a verification event. GET /live-status is JSON: whether this process is signed
in, and the Shared Signals events it has accepted. The signed-in home has three tabs.

A loopback realm and reply URL follow PORT. PUBLIC_URL or --public-url replaces the origin and
keeps the path. The default http://localhost:3000 is not an explicit public URL.
"""

from __future__ import annotations

import atexit
import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "src"))

from configure_iya_sts import endpoints_for  # noqa: E402
from wsfed_caep import RelyingParty, SignalsReceiver  # noqa: E402
from wsfed_caep.ssf.session_index import tracked_from  # noqa: E402

_GIF = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")
_HERE = Path(__file__).resolve().parent


def _sign(secret: bytes, value: str) -> str:
    mac = base64.urlsafe_b64encode(hmac.new(secret, value.encode(), hashlib.sha256).digest()).decode().rstrip("=")
    return f"{value}.{mac}"


def _unsign(secret: bytes, signed: str | None) -> str | None:
    if not signed or "." not in signed:
        return None
    if hmac.compare_digest(_sign(secret, signed.rsplit(".", 1)[0]), signed):
        return signed.rsplit(".", 1)[0]
    return None


def _cookies(header: str | None) -> dict[str, str]:
    out = {}
    for part in (header or "").split(";"):
        if "=" not in part:
            continue
        name, value = part.strip().split("=", 1)
        if name and value:
            out[name] = value
    return out


def _attribute_named(login, names: tuple[str, ...]) -> str:
    """The first non-empty value of an attribute named (last segment or FriendlyName) one of ``names``."""
    attributes = getattr(login, "attributes", None) or {}
    friendly = getattr(login, "attribute_friendly_names", None) or {}
    for wanted in names:
        for key in sorted(attributes):
            last = key.rsplit("/", 1)[-1].rsplit(":", 1)[-1].rsplit("#", 1)[-1]
            label = friendly.get(key) or ""
            if last.lower() == wanted.lower() or str(label).lower() == wanted.lower():
                for value in attributes[key]:
                    if value:
                        return value
    return ""


def _username_of(login) -> str:
    """A username claim, else upn, else the name claim, else preferred_username."""
    return _attribute_named(login, ("username", "upn", "name", "preferred_username"))


def _display_name(login) -> str:
    """The username, and the NameID only when no claim names the person."""
    named = _username_of(login)
    if named:
        return named
    return getattr(login, "name_id", None) or ""


def _esc(value: str) -> str:
    return (
        str(value)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def _fact_text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float)):
        if isinstance(value, float) and value.is_integer():
            return str(int(value))
        return str(value)
    return json.dumps(value, default=str, separators=(",", ":"))


def _tabs(active: str, count: int) -> str:
    def tab(name: str, label: str) -> str:
        current = ' aria-current="page"' if name == active else ""
        selected = "true" if name == active else "false"
        return f'<a class="page-tab" role="tab" href="/?tab={name}" aria-selected="{selected}"{current}>{label}</a>'

    shown = f'<span class="count" id="signal-count">{count or ""}</span>'
    return (
        '<nav class="page-tabs" role="tablist" aria-label="Sections">'
        + tab("identity", "Identity")
        + tab("events", "CAEP &amp; RISC events " + shown)
        + tab("pep", "Policy enforcement")
        + "</nav>"
    )


def _panel(tab: str, content: str) -> str:
    return f'<div role="tabpanel" id="panel" data-tab="{tab}">{content}</div>'


def _events_panel(events, state: str, verify: str) -> str:
    if verify == "sent":
        notice = '<p class="notice">A verification event was requested; it appears below when the transmitter sends it.</p>'
    elif verify in ("refused", "failed"):
        notice = '<p class="problem">The transmitter refused the verification request.</p>'
    else:
        notice = ""
    items = []
    for event in reversed(list(events)):
        event_type = event.get("type") if isinstance(event, dict) else ""
        jti = event.get("jti") if isinstance(event, dict) else None
        text = "" if event_type is None else str(event_type)
        if "verification" in text.lower():
            jti_row = f"<p><small>jti {_esc(jti)}</small></p>" if jti else ""
            outcome = "about the stream: the verification this session asked for"
            items.append(
                f'<li class="log-item"><div class="log-top"><strong>{_esc(text)}</strong></div>'
                f'<p class="log-outcome">{_esc(outcome)}</p>{jti_row}</li>'
            )
        else:
            items.append(f"<li><p>{_esc(text)}</p></li>")
    log = f'<ol class="log" id="log">{"".join(items)}</ol>'
    empty = "" if items else '<p class="empty" id="log-empty">No CAEP or RISC event yet.</p>'
    return (
        f'<section class="card"><h2>Shared Signals stream</h2>{notice}'
        f"<p><small>Shared Signals: {_esc(state)}</small></p>"
        '<form method="post" action="/signals/verify" class="inline" id="verify-form">'
        '<button type="submit">Request verification event</button></form></section>'
        f'<section class="card"><h2>Event log</h2>{log}{empty}</section>'
    )


def _pep_pick(status, *names):
    for name in names:
        if isinstance(status, dict) and name in status and status[name] is not None:
            return status[name]
    return None


def _pep_text(value):
    if value is None or value == "":
        return "—"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (int, float)):
        if isinstance(value, float) and value == int(value):
            return str(int(value))
        return str(value)
    if isinstance(value, str):
        return value
    return "—"


def _pep_mode(status):
    value = _pep_pick(status, "mode", "Mode")
    if isinstance(value, dict):
        value = value.get("value", value.get("name", ""))
    text = str(value or "").lower()
    if "." in text:
        text = text.rsplit(".", 1)[-1]
    return text


def _pep_duration(value, ago):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "—"
    seconds = max(0, int(value) // 1000)
    if seconds == 0:
        return "just now" if ago else "now"
    if seconds < 120:
        body = f"{seconds} s"
    elif seconds < 7200:
        body = f"{seconds // 60} min {seconds % 60} s"
    else:
        body = f"{seconds // 3600} h {(seconds % 3600) // 60} min"
    return f"{body} ago" if ago else f"in {body}"


def _pep_micros(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "—"
    if value >= 1000:
        return f"{value / 1000:.1f} ms"
    return f"{int(value)} µs"


def _pep_row(label, value):
    return f"<tr><th>{_esc(label)}</th><td>{_esc(value)}</td></tr>"


def _pep_pane(pane_id, title, rows):
    body = "".join(_pep_row(label, value) for label, value in rows)
    return (
        f'<details class="card pane" id="{pane_id}" open><summary><h2>{_esc(title)}</h2></summary>'
        f'<table class="facts">{body}</table></details>'
    )


def _policy_panel(status):
    """The same PEP stats the Rust demos report. No PEP is still a tab."""
    heading = "<h2>Policy enforcement</h2>"
    if status is None:
        return heading + "<p>No policy enforcement point is configured.</p>"
    if not isinstance(status, dict):
        status = {"status": status}
    local = _pep_mode(status) == "local"
    decisions = _pep_pick(status, "decisions", "Decisions")
    if isinstance(decisions, dict):
        total = decisions.get("total")
        allowed = _pep_pick(status, "allowed", "Allowed")
        if allowed is None:
            allowed = decisions.get("allowed")
        refused = _pep_pick(status, "refused", "Refused")
        if refused is None:
            refused = decisions.get("denied")
    else:
        total = decisions
        allowed = _pep_pick(status, "allowed", "Allowed")
        refused = _pep_pick(status, "refused", "Refused")
        if refused is None:
            refused = _pep_pick(status, "denied", "Denied")
    decision_rows = [
        ("Decisions", _pep_text(total)),
        ("Allowed", _pep_text(allowed)),
        ("Denied", _pep_text(refused)),
        ("Unavailable (no decision; refused)", _pep_text(_pep_pick(status, "unavailable", "Unavailable"))),
        ("Stopped by an obligation", _pep_text(_pep_pick(status, "undischargeable", "Undischargeable"))),
        ("Mean time per decision", _pep_micros(_pep_pick(status, "meanDecisionMicros", "mean_decision_micros", "MeanDecisionMicros"))),
        ("Slowest decision", _pep_micros(_pep_pick(status, "maxDecisionMicros", "max_decision_micros", "MaxDecisionMicros"))),
    ]
    if not local:
        entries = _pep_text(_pep_pick(status, "permitCacheEntries", "permit_cache_entries", "PermitCacheEntries"))
        hits = _pep_text(_pep_pick(status, "permitCacheHits", "permit_cache_hits", "PermitCacheHits"))
        decision_rows.append(("Permit cache", f"{entries} held, {hits} answered from it"))

    def since(*names):
        return _pep_duration(_pep_pick(status, *names), True)

    def until(*names):
        return _pep_duration(_pep_pick(status, *names), False)

    policy_rows = [
        ("Policies held", _pep_text(_pep_pick(status, "policyCount", "policy_count", "PolicyCount")) if local else "— (central mode: iya-sts decides)"),
        ("Last policy update", since("sincePolicyUpdateMs", "sincePolicyUpdate", "since_policy_update", "SincePolicyUpdate")),
        ("Last pull (changed or not)", since("sinceLastPullMs", "sinceLastPull", "since_last_pull", "SinceLastPull")),
        ("Next scheduled pull", until("untilNextPullMs", "untilNextPull", "until_next_pull", "UntilNextPull")),
        ("Pulls", "{} ({} brought changes, {} failed)".format(
            _pep_text(_pep_pick(status, "pulls", "Pulls")),
            _pep_text(_pep_pick(status, "pullsChanged", "pulls_changed", "PullsChanged")),
            _pep_text(_pep_pick(status, "pullFailures", "pull_failures", "PullFailures")),
        )),
        ("Policy-change events", "{} acted on, {} for another PEP; last {}".format(
            _pep_text(_pep_pick(status, "eventsReceived", "events_received", "EventsReceived")),
            _pep_text(_pep_pick(status, "eventsIgnored", "events_ignored", "EventsIgnored")),
            since("sinceLastEventMs", "sinceLastEvent", "since_last_event", "SinceLastEvent"),
        )),
        ("Catalogue claims sent", _pep_text(_pep_pick(status, "catalogueSubjectProperties", "catalogue_subject_properties", "CatalogueSubjectProperties"))),
    ]
    if local:
        policy_rows.append(("Policy set version", _pep_text(_pep_pick(status, "syncToken", "sync_token", "SyncToken"))))
    policy_rows.append(("Catalogue version", _pep_text(_pep_pick(status, "catalogueToken", "catalogue_token", "CatalogueToken"))))
    up = until("uptimeMs", "uptime", "Uptime")
    if up.startswith("in "):
        up = up[3:]
    pep_rows = [
        ("Name", _pep_text(_pep_pick(status, "name", "Name"))),
        ("Mode", _pep_text(_pep_mode(status) or None)),
        ("Application", _pep_text(_pep_pick(status, "application", "Application"))),
        ("iya-sts", _pep_text(_pep_pick(status, "pdpUrl", "pdp_url", "PDPURL"))),
        ("Registered", _pep_text(_pep_pick(status, "registered", "Registered"))),
        ("Running", "{} (up {})".format(_pep_text(_pep_pick(status, "running", "Running")), up)),
        ("Policy-change events on the stream", _pep_text(_pep_pick(status, "eventStream", "event_stream", "EventStream"))),
        ("Protocol version", _pep_text(_pep_pick(status, "protocolVersion", "protocol_version", "ProtocolVersion"))),
        ("Key thumbprint", _pep_text(_pep_pick(status, "keyThumbprint", "key_thumbprint", "KeyThumbprint"))),
    ]
    control_rows = [
        ("Heartbeats", "{} ({} failed)".format(
            _pep_text(_pep_pick(status, "heartbeats", "Heartbeats")),
            _pep_text(_pep_pick(status, "heartbeatFailures", "heartbeat_failures", "HeartbeatFailures")),
        )),
        ("Last heartbeat", since("sinceLastHeartbeatMs", "sinceLastHeartbeat", "since_last_heartbeat", "SinceLastHeartbeat")),
        ("Next heartbeat", until("untilNextHeartbeatMs", "untilNextHeartbeat", "until_next_heartbeat", "UntilNextHeartbeat")),
        ("Registrations", _pep_text(_pep_pick(status, "registrations", "Registrations"))),
        ("Decision records", "{} queued, {} sent, {} dropped".format(
            _pep_text(_pep_pick(status, "recordsQueued", "records_queued", "RecordsQueued")),
            _pep_text(_pep_pick(status, "recordsShipped", "records_shipped", "RecordsShipped")),
            _pep_text(_pep_pick(status, "recordsDropped", "records_dropped", "RecordsDropped")),
        )),
    ]
    problems = _pep_pick(status, "lastError", "last_error", "LastError", "problems")
    problem = ""
    if isinstance(problems, str) and problems:
        problem = (
            '<details class="card pane" id="pep-problems" open><summary><h2>Problems</h2></summary>'
            f'<p class="problem">{_esc(problems)}</p></details>'
        )
    return (
        heading
        + problem
        + _pep_pane("pep-decisions", "Decisions", decision_rows)
        + _pep_pane("pep-cached-policy", "Cached policy", policy_rows)
        + _pep_pane("pep-the-pep", "The PEP", pep_rows)
        + _pep_pane("pep-control-plane", "Control plane", control_rows)
    )


def _identity_panel(login) -> str:
    email = _attribute_named(login, ("email", "emailaddress", "mail"))
    username = _username_of(login)
    name = _attribute_named(login, ("name",))
    acr = _attribute_named(login, ("acr",))
    pairs = (
        ("Issuer", getattr(login, "issuer", "") or ""),
        ("Email", email),
        ("Name", name),
        ("Username", username),
        ("acr", acr),
    )
    rows = "".join(
        f"<tr><th>{_esc(label)}</th><td>{_esc(value)}</td></tr>"
        for label, value in pairs
        if isinstance(value, str) and value
    )
    table = f'<table class="facts">{rows}</table>' if rows else ""
    issuer = getattr(login, "issuer", "") or ""
    return (
        f"<p>Signed in as <strong>{_esc(_display_name(login))}</strong> by {_esc(issuer)}.</p>"
        f"{table}"
        '<form method="post" action="/logout"><button>Sign out</button></form>'
    )


class App:
    """The request handler the example application and the demo share."""

    def __init__(self, rp: RelyingParty, receiver: SignalsReceiver | None = None):
        self.rp = rp
        self.receiver = receiver
        self.sessions: dict[str, object] = {}
        self.events: list[dict] = []
        self.receiver_state = "not configured"
        self.secret = secrets.token_bytes(32)
        reply = urlsplit(rp.config.reply_url)
        self.reply_path = reply.path or "/wsfed"
        self.secure = "; Secure" if reply.scheme == "https" else ""

    def _pending(self, value: str, age: int) -> str:
        return f"wsfed_caep_python_pending={value}; Path={self.reply_path}; HttpOnly; SameSite=None{self.secure or '; Secure'}; Max-Age={age}"

    def __call__(self, method: str, target: str, headers: dict, body: bytes):
        url = urlsplit(target)
        path = url.path or "/"
        cookies = _cookies(headers.get("cookie"))
        sid = _unsign(self.secret, cookies.get("wsfed_caep_python_sid"))
        method = method.upper()

        if path == "/healthz" and method == "GET":
            return 200, [("content-type", "text/plain")], b"ok"

        if path == "/live-status" and method == "GET":
            return self._live_status(sid)

        if path == "/login" and method == "GET":
            query = dict(parse_qsl(url.query, keep_blank_values=True))
            request = self.rp.login(relay_state="/", force_authn=query.get("prompt") == "login")
            return 302, [("location", request.url), ("set-cookie", self._pending(_sign(self.secret, request.id), 600))], b""

        if path == self.reply_path and self.rp.is_sign_out_cleanup({"method": method, "url": target}):
            if sid:
                self.sessions.pop(sid, None)
                if self.receiver:
                    self.receiver.untrack(sid)
            return 200, [("content-type", "image/gif"), ("set-cookie", f"wsfed_caep_python_sid=; Path=/; HttpOnly; Max-Age=0{self.secure}")], _GIF

        if path == self.reply_path and method == "POST":
            try:
                who = self.rp.handle_reply(
                    {"method": "POST", "url": target, "body": body.decode("utf-8")},
                    _unsign(self.secret, cookies.get("wsfed_caep_python_pending")),
                )
            except Exception:
                return 400, [("content-type", "text/plain")], b"Sign-in failed."
            session_id = secrets.token_urlsafe(24)
            self.sessions[session_id] = who
            if self.receiver:
                self.receiver.track(session_id, who)
            relay = getattr(who, "relay_state", None)
            nxt = relay if isinstance(relay, str) and relay.startswith("/") and not relay.startswith("//") else "/"
            headers_out = [
                ("location", nxt),
                ("set-cookie", self._pending("", 0)),
                ("set-cookie", f"wsfed_caep_python_sid={_sign(self.secret, session_id)}; Path=/; HttpOnly; SameSite=Lax{self.secure}"),
            ]
            return 303, headers_out, b""

        if path == "/logout" and method == "POST":
            if sid:
                self.sessions.pop(sid, None)
                if self.receiver:
                    self.receiver.untrack(sid)
            origin = f"{urlsplit(self.rp.config.reply_url).scheme}://{urlsplit(self.rp.config.reply_url).netloc}/"
            return 303, [("location", self.rp.logout(reply=origin)), ("set-cookie", f"wsfed_caep_python_sid=; Path=/; HttpOnly; Max-Age=0{self.secure}")], b""

        if path == "/FederationMetadata/2007-06/FederationMetadata.xml" and method == "GET":
            xml = self.rp.metadata().encode()
            return 200, [("content-type", "application/samlmetadata+xml")], xml

        if path == "/attribute-protected":
            return self._enforce(sid, "read", "attribute-protected", "attr1")

        if path.startswith("/orders/"):
            order_id = path[len("/orders/"):]
            if order_id and "/" not in order_id:
                action = "read" if method == "GET" else "write"
                return self._enforce(sid, action, "order", order_id)

        if path == "/pep-status" and method == "GET":
            return self._pep_status(sid)

        if path == "/signals/verify" and method == "POST":
            return self._verify(sid, headers)

        if path == "/" and method == "GET":
            who = self.sessions.get(sid) if sid else None
            if who is None:
                page = '<p><a href="/login">Sign in with WS-Federation</a></p>'
                return 200, [("content-type", "text/html; charset=utf-8")], self._shell(page, who).encode()
            query = dict(parse_qsl(url.query, keep_blank_values=True))
            asked = query.get("tab") or ""
            tab = asked if asked in ("events", "pep") else "identity"
            if tab == "events":
                content = _events_panel(self.events, self.receiver_state, query.get("verify") or "")
            elif tab == "pep":
                from wsfed_caep.pep import status_map

                content = _policy_panel(status_map(self.rp.pep))
            else:
                content = _identity_panel(who)
            page = (
                f"<h1>Signed in as {_esc(_display_name(who))}</h1>"
                f"{_tabs(tab, len(self.events))}"
                f"{_panel(tab, content)}"
            )
            return 200, [("content-type", "text/html; charset=utf-8"), ("cache-control", "no-store")], self._shell(page, who).encode()

        if path == "/styles.css" and method == "GET":
            css = (_HERE / "public" / "styles.css").read_bytes() if (_HERE / "public" / "styles.css").exists() else b"body{font-family:sans-serif}\n"
            return 200, [("content-type", "text/css")], css

        return 404, [("content-type", "text/plain")], b"Not found"

    def _remember(self, event) -> None:
        event_type = getattr(event, "type", None)
        self.events.append({"type": event_type, "jti": getattr(event, "jti", None)})
        # iya-sts main sets the WS-Federation assertion's SessionIndex to the
        # assertion id. The CAEP session-revoked subject names the sign-on
        # session instead, so the index finds nobody and the end callback is
        # not asked to drop this login. The demo then ends the sessions of
        # the person the event is about, matched by person or email, and no
        # one else's: other people signed in here stay signed in.
        if (event_type == "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
                and not getattr(event, "sessions", None)):
            for local_id in self.sessions_of(getattr(event, "subject", None) or {}):
                self.sessions.pop(local_id, None)
                if self.receiver:
                    self.receiver.untrack(local_id)

    def sessions_of(self, subject: dict) -> list[str]:
        """The local sessions whose person or email is the event subject's."""
        person = subject.get("person")
        email = str(subject.get("email") or "").lower()
        if not person and not email:
            return []
        attribute = getattr(self.receiver, "_subject_attribute", None) if self.receiver else None
        out = []
        for local_id, who in list(self.sessions.items()):
            tracked = tracked_from(local_id, who, attribute)
            if person and tracked.get("person") == person:
                out.append(local_id)
            elif email and str(tracked.get("email") or "").lower() == email:
                out.append(local_id)
        return out

    def _live_status(self, sid: str | None):
        who = self.sessions.get(sid) if sid else None
        subject = _display_name(who) if who is not None else None
        body = {
            "signedIn": who is not None,
            "subject": None if not subject else str(subject),
            "receiver": self.receiver_state,
            "events": [{"type": item.get("type"), "jti": item.get("jti")} for item in self.events],
        }
        from wsfed_caep.pep import status_map

        pep = status_map(self.rp.pep)
        if pep is not None:
            body["pep"] = pep
        raw = json.dumps(body).encode()
        return 200, [("content-type", "application/json"), ("cache-control", "no-store")], raw

    def stop(self) -> None:
        """Stops the receiver and the embedded PEP. Safe when either was never started."""
        if self.receiver is not None:
            self.receiver.stop()
        if self.rp.pep is not None:
            self.rp.pep.stop()

    def _enforce(self, sid: str | None, action: str, resource_type: str, resource_id: str):
        """401 when nobody is signed in. Otherwise the PEP's status: 200 only for a Permit, 403 otherwise."""
        who = self.sessions.get(sid) if sid else None
        if who is None:
            page = self._shell("<h1>Sign in</h1><p>Sign in to continue.</p>", None)
            return 401, [("content-type", "text/html; charset=utf-8")], page.encode()
        from wsfed_caep.pep import access_of, http_status, is_permit, kind_name, obligations, why

        access = access_of(action, resource_type, resource_id)
        decision = self.rp.decide(who, access) if self.receiver is None else self.rp.decide_session(self.receiver, sid, who, access)
        status = http_status(decision)
        if is_permit(decision):
            if resource_type == "order":
                note = ""
                owed = obligations(decision)
                if owed:
                    note = f"<p><small>{len(owed)} obligation(s) to discharge.</small></p>"
                body = f"<h1>Order {_esc(resource_id)}</h1><p>The PEP permitted <code>{_esc(action)}</code>.</p>{note}"
            else:
                body = (
                    "<h1>Allowed</h1><p class=\"notice\">The PEP permitted it: your <code>attr1</code> is <code>abc123</code>.</p>"
                    "<p><small>The demo application's policy permits <code>read</code> on <code>attribute-protected</code> "
                    "when your directory attribute <code>attr1</code> is <code>abc123</code>. The PEP asked iya-sts's PIP for it: "
                    "it is not in your security token.</small></p>"
                )
        elif kind_name(decision) == "DENY":
            reason = _esc(why(decision))
            if resource_type == "order":
                body = f"<h1>Not allowed</h1><p class=\"problem\">The PEP denied <code>{_esc(action)}</code> on order {_esc(resource_id)}: {reason}</p>"
            else:
                body = f"<h1>Not allowed</h1><p class=\"problem\">The PEP denied it: {reason}</p>"
        else:
            reason = _esc(why(decision))
            body = f"<h1>No decision</h1><p class=\"problem\">The PEP could not decide: {reason}</p>"
        return status, [("content-type", "text/html; charset=utf-8"), ("cache-control", "no-store")], self._shell(body, who).encode()

    def _verify(self, sid: str | None, headers: dict):
        """POST /signals/verify. Calls SignalsReceiver.verify, then returns to the events tab."""
        if (self.sessions.get(sid) if sid else None) is None:
            return 303, [("location", "/"), ("cache-control", "no-store")], b""
        outcome = "refused"
        if self.receiver is not None:
            try:
                self.receiver.verify(secrets.token_urlsafe(12))
                outcome = "sent"
            except Exception as err:
                print(f"ssf: verification request refused: {err}", flush=True)
        if "application/json" in (headers.get("accept") or ""):
            status = 202 if outcome == "sent" else 502
            raw = json.dumps({"outcome": outcome}).encode()
            return status, [("content-type", "application/json"), ("cache-control", "no-store")], raw
        return 303, [("location", f"/?tab=events&verify={outcome}"), ("cache-control", "no-store")], b""

    def _pep_status(self, sid: str | None):
        """For a signed-in browser only, as in Rust's demo. Nothing in it is secret."""
        if (self.sessions.get(sid) if sid else None) is None:
            return 401, [("content-type", "text/plain; charset=utf-8")], b"sign in first"
        from wsfed_caep.pep import status_map

        status = status_map(self.rp.pep)
        body = {"configured": False} if status is None else status
        raw = json.dumps(body).encode()
        return 200, [("content-type", "application/json"), ("cache-control", "no-store")], raw

    def _shell(self, main: str, who) -> str:
        menu = _user_menu(who) if who is not None else ""
        nav = (
            '<nav class="site-nav" aria-label="Demo pages">'
            '<a href="/">Home</a>'
            '<a href="/orders/42">Order 42</a>'
            '<a href="/attribute-protected">Attribute-protected</a>'
            "</nav>"
        )
        return (
            '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<title>WS-Federation</title><link rel="stylesheet" href="/styles.css"></head><body>'
            f'<header class="topbar"><a href="/">wsfed-caep demo</a>{nav}{menu}</header>'
            f"<main>{main}</main></body></html>"
        )


def _user_menu(login) -> str:
    """The signed-in account, signing in with another account, and signing out."""
    name = _esc(_display_name(login))
    initial = "?"
    for char in _display_name(login):
        if char.isalnum():
            initial = _esc(char.upper())
            break
    return (
        '<details class="acct-menu"><summary aria-label="Account menu">'
        f'<span class="avatar" aria-hidden="true">{initial}</span>'
        f'<span class="menu-name" title="{name}">{name}</span>'
        '<span class="caret" aria-hidden="true">▾</span></summary>'
        '<div class="menu" role="menu"><p class="menu-head">Signed in</p>'
        f'<a class="menu-row" role="menuitem" href="/login?prompt=login">Sign in with another account</a>'
        '<form method="post" action="/logout"><button class="menu-row" type="submit" role="menuitem">'
        f"Sign out {name}</button></form></div></details>"
    )


def _public_url(argv: list[str]) -> tuple[str, bool]:
    given = bool(os.environ.get("PUBLIC_URL"))
    public = (os.environ.get("PUBLIC_URL") or "").rstrip("/")
    i = 0
    while i < len(argv):
        if argv[i] == "--public-url":
            if i + 1 >= len(argv) or not argv[i + 1]:
                raise SystemExit("--public-url is empty")
            public = argv[i + 1].rstrip("/")
            given = True
            i += 2
            continue
        i += 1
    return public, given


def _config_path(argv: list[str]) -> Path:
    configured = os.environ.get("WSFED_CONFIG")
    i = 0
    while i < len(argv):
        if argv[i] == "--config" and i + 1 < len(argv):
            configured = argv[i + 1]
        i += 1
    return Path(configured) if configured else _HERE / "wsfed.json"


_ssf_wait_deadline = None


def wait_for_ssf_client_files(config_path: Path) -> None:
    """The realm writes the receiver certificate after the application exists.

    One deadline per process. A file that never appears is left for the loader,
    which reports it. This function does not raise its own error.
    """
    global _ssf_wait_deadline
    import time
    try:
        raw = json.loads(Path(config_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeError):
        return
    if raw.get("signals") is False:
        return
    ssf = raw.get("ssf") if isinstance(raw.get("ssf"), dict) else {}
    base = Path(config_path).parent
    paths = []
    for member in ("clientKey", "clientCertificate"):
        value = ssf.get(member)
        if not isinstance(value, str) or not value:
            continue
        text = value[5:] if value.startswith("file:") else value
        if "-----BEGIN" in text or text.startswith("env:"):
            continue
        paths.append(Path(text) if Path(text).is_absolute() else base / text)
    if not paths:
        return
    if _ssf_wait_deadline is None:
        try:
            seconds = float(os.environ.get("SSF_CLIENT_WAIT_SECONDS", "30"))
        except ValueError:
            seconds = 30
        _ssf_wait_deadline = time.monotonic() + max(seconds, 0)
    for path in paths:
        while True:
            try:
                if path.is_file() and path.stat().st_size > 0:
                    break
            except OSError:
                pass
            if time.monotonic() >= _ssf_wait_deadline:
                return
            time.sleep(0.2)


def load_party(config_path: Path, port: int, public_url: str, public_url_given: bool) -> tuple[RelyingParty, dict]:
    wait_for_ssf_client_files(config_path)
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    endpoints = endpoints_for(
        raw.get("realm") or "",
        raw.get("replyUrl") or "",
        {"public_url": public_url, "public_url_given": public_url_given, "port": port},
    )
    overrides = {}
    if endpoints.get("realm"):
        overrides["realm"] = endpoints["realm"]
    if endpoints.get("reply_url"):
        overrides["replyUrl"] = endpoints["reply_url"]
    return RelyingParty.from_file(str(config_path), overrides), raw


def attach_receiver(app: "App", rp: RelyingParty, raw: dict) -> None:
    """Start the Shared Signals receiver the configuration asks for, or say
    on ``app.receiver_state`` why it is not running. A bad ssf block never
    stops the demo: the receiver stays off and the page shows the message,
    as Rust's demo does.
    """
    ssf = raw.get("ssf") if isinstance(raw.get("ssf"), dict) else None
    if raw.get("signals") is False:
        app.receiver_state = "not configured (signals are off)"
    elif not (ssf and ssf.get("transmitter")):
        app.receiver_state = "not configured (no ssf block in the configuration file)"
    elif rp.config.ssf_tls_client() is None:
        app.receiver_state = "not running: no TLS client identity (ssf.clientCertificate and ssf.clientKey, or the relying party's key pair)"
    elif ssf.get("addSubjects") is not None and not isinstance(ssf.get("addSubjects"), bool):
        app.receiver_state = "not running: ssf.addSubjects must be true or false"
        print("ssf: not started: ssf.addSubjects must be true or false", flush=True)
    else:
        def end(ids, _event):
            for local_id in ids:
                app.sessions.pop(local_id, None)

        cert, key = rp.config.ssf_tls_client()
        tls = {}
        if getattr(rp.config, "idp_ca", None):
            tls["ca"] = rp.config.idp_ca
        tls["cert"] = cert
        tls["key"] = key
        # ssf.addSubjects (default true): Add Subject at sign-in, Remove
        # Subject when a person's last session here ends.
        add_subjects = ssf.get("addSubjects") if ssf.get("addSubjects") is not None else True
        receiver = SignalsReceiver(
            ssf["transmitter"],
            end,
            tls=tls,
            poll_interval_ms=int(ssf.get("pollIntervalMs") or 5000),
            add_subjects=add_subjects,
            pep=rp.pep,
        )
        receiver.on("*", app._remember)
        try:
            receiver.start()
            app.receiver = receiver
            stream_id = (receiver.stream or {}).get("stream_id")
            app.receiver_state = f"polling stream {stream_id} at {ssf['transmitter']}"
        except Exception as err:
            app.receiver_state = f"not running: {err}"
            print(f"ssf: not started: {err}", flush=True)


def serve(port: int, get_app) -> None:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _read(self) -> bytes:
            length = int(self.headers.get("content-length") or 0)
            return self.rfile.read(length) if length else b""

        def _send(self, status: int, headers: list[tuple[str, str]], payload: bytes) -> None:
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def _go(self) -> None:
            path = urlsplit(self.path).path
            if path == "/healthz":
                self._send(200, [("content-type", "text/plain")], b"ok")
                return
            try:
                app = get_app()
            except Exception as err:
                self._send(503, [("content-type", "text/plain")], f"not ready: {err}\n".encode())
                return
            header_map = {name.lower(): value for name, value in self.headers.items()}
            status, headers, payload = app(self.command, self.path, header_map, self._read())
            self._send(status, headers, payload)

        def do_GET(self):
            self._go()

        def do_POST(self):
            self._go()

    httpd = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"wsfed-caep demo on port {port}", flush=True)
    httpd.serve_forever()


def main(argv: list[str] | None = None) -> None:
    argv = list(sys.argv[1:] if argv is None else argv)
    port = int(os.environ.get("PORT") or "3000")
    for i, arg in enumerate(argv):
        if arg == "--port" and i + 1 < len(argv):
            port = int(argv[i + 1])
    public, given = _public_url(argv)
    config_path = _config_path(argv)
    holder: dict = {}
    lock = threading.Lock()

    def get_app():
        # Built once, before the server listens; when the identity provider
        # was not ready then, the first request builds it, and the lock keeps
        # two requests from building two applications and two receivers.
        app = holder.get("app")
        if app is not None:
            return app
        with lock:
            if "app" in holder:
                return holder["app"]
            rp, raw = load_party(config_path, port, public, given)
            app = App(rp, None)
            attach_receiver(app, rp, raw)
            holder["app"] = app
            return app

    try:
        get_app()
    except Exception as err:
        print(f"not ready yet: {err}", flush=True)

    def shutdown() -> None:
        app = holder.get("app")
        if app is not None:
            app.stop()

    atexit.register(shutdown)
    serve(port, get_app)


if __name__ == "__main__":
    main()
