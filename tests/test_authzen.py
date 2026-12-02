# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The AuthZEN table, decided in process. The catalogue, cases and compiled policies are test resources."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from stub_idp import REALM, REPLY, idp_metadata
from wsfed_caep import RelyingParty, SignalsReceiver, WsFedLogin
from wsfed_caep.pep import (
    AUTHENTICATION_METHOD_CLAIM,
    access_of,
    field,
    kind_name,
    obligation_kind,
    obligations,
    why,
)

ACCESS_SUBJECT = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject"
XS_STRING = "http://www.w3.org/2001/XMLSchema#string"
STUB_PEP_DN = "uid=pep-wsfed-authzen,ou=users,dc=example,dc=com"
_RESOURCES = Path(__file__).resolve().parent / "resources"


def _load(name: str):
    return json.loads((_RESOURCES / name).read_text(encoding="utf-8"))


def _strings(value) -> list[str]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]


def _text(node, key: str) -> str:
    value = None if node is None else node.get(key)
    if not isinstance(value, str):
        raise AssertionError(key)
    return value


def _pick(spec, base, key: str):
    if isinstance(spec, dict) and key in spec:
        return spec[key]
    if isinstance(base, dict) and key in base:
        return base[key]
    return None


def _overlay(base, over) -> dict:
    out = dict(base) if isinstance(base, dict) else {}
    if isinstance(over, dict):
        for key, value in over.items():
            if value is None:
                out.pop(key, None)
            else:
                out[key] = value
    return out


def _uri(table, short: str) -> str:
    value = (table.get("claims") or {}).get(short)
    if not isinstance(value, str):
        raise AssertionError(f"no claim called {short}")
    return value


def _listed(array, text: str) -> bool:
    return isinstance(array, list) and text in array


def _ec_pkcs8(path: Path) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(path)


def _login_for(table, spec, application: str) -> WsFedLogin:
    base = (table.get("logins") or {}).get(_text(spec, "base"))
    if not isinstance(base, dict):
        raise AssertionError("a login names its base")
    login = WsFedLogin(
        attributes={},
        attribute_friendly_names={},
        name_id_format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
        issuer="https://iya-sts.test",
        realm=application,
        trust_version="2005/02",
        assertion_id="_authzen",
        not_on_or_after=datetime.now(timezone.utc) + timedelta(seconds=3600),
        session_index="authzen-session",
    )
    claims = _overlay(base.get("claims"), spec.get("claims") if isinstance(spec, dict) else None)
    for key, value in claims.items():
        login.attributes[_uri(table, key)] = _strings(value)
    amr = _strings(_pick(spec, base, "amr"))
    if amr:
        login.attributes[AUTHENTICATION_METHOD_CLAIM] = amr
    friendly = _overlay(base.get("friendly"), spec.get("friendly") if isinstance(spec, dict) else None)
    for key, value in friendly.items():
        if not isinstance(value, str):
            raise AssertionError(f"friendly {key}")
        login.attribute_friendly_names[_uri(table, key)] = value
    auth_time = _pick(spec, base, "auth_time")
    if not isinstance(auth_time, int) or isinstance(auth_time, bool):
        raise AssertionError("auth_time")
    login.authn_instant = datetime.fromtimestamp(auth_time, tz=timezone.utc)
    name_id = _pick(spec, base, "name_id")
    if not isinstance(name_id, str):
        raise AssertionError("name_id")
    login.name_id = name_id
    if isinstance(spec, dict) and spec.get("session_over") is True:
        login.session_not_on_or_after = datetime.now(timezone.utc) - timedelta(seconds=1)
    acr = _pick(spec, base, "acr")
    if isinstance(acr, str):
        login.authn_context_class_ref = acr
    return login


def _plain(value):
    if isinstance(value, dict):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_plain(item) for item in value]
    return value


def _access_for(spec):
    return access_of(
        _text(spec, "action"),
        _text(spec, "type"),
        _text(spec, "id"),
        resource_properties=_plain(spec.get("resource")) if isinstance(spec.get("resource"), dict) else None,
        action_properties=_plain(spec.get("action_properties")) if isinstance(spec.get("action_properties"), dict) else None,
        context=_plain(spec.get("context")) if isinstance(spec.get("context"), dict) else None,
    )


def _run_case(table, party, receiver, case, application: str):
    login = _login_for(table, case.get("login"), application)
    access = _access_for(case.get("access"))
    session = case.get("session")
    if not isinstance(session, str):
        return party.decide(login, access)
    local_id = "authzen-" + case.get("id", "")
    receiver.track(local_id, login)
    if session == "ended":
        receiver.untrack(local_id)
    return party.decide_session(receiver, local_id, login, access)


def _answer_of(decision) -> dict:
    label = kind_name(decision)
    if label == "PERMIT":
        handed = []
        for item in obligations(decision):
            handed.append({"type": obligation_kind(item)})
        return {"decision": "Permit", "obligations": handed}
    return {"decision": "Deny" if label == "DENY" else "Unavailable"}


def _as_expected(answer: dict, case: dict) -> bool:
    if answer.get("decision") != case.get("expect"):
        return False
    if answer.get("decision") != "Permit":
        return True
    handed = sorted(item.get("type") for item in answer.get("obligations") or [] if isinstance(item.get("type"), str))
    wanted = sorted(_strings(case.get("obligations") or []))
    return handed == wanted


def _cases(table, phase: str) -> list:
    return [case for case in table.get("cases") or [] if case.get("phase") == phase]


def _pulled_policies(table, documents, phase: str, application: str) -> list:
    rows = []
    for policy in table.get("policies") or []:
        if policy.get("phase") != phase:
            continue
        name = policy.get("name")
        held = ((documents.get("policies") or {}).get(name)) or {}
        if not isinstance(held.get("policyId"), str) or not isinstance(held.get("document"), str):
            raise AssertionError(f"test_authzen_policies.json has no {name}")
        rows.append({
            "name": name,
            "policyId": held["policyId"],
            "kind": held.get("kind") or "",
            "version": held.get("version") or "",
            "isRoot": policy.get("role") != "referenced",
            "description": "",
            "document": held["document"].replace("{{application}}", application),
        })
    rows.sort(key=lambda row: not row["isRoot"])
    return rows


def _config(pdp_url: str, key: str) -> dict:
    return {
        "realm": REALM,
        "replyUrl": REPLY,
        "signals": False,
        "idpMetadata": idp_metadata(),
        "pep": {
            "name": "pep-wsfed-authzen",
            "mode": "local",
            "assertionKey": key,
            "pdpUrl": pdp_url,
            "pollIntervalMs": 1000,
            "heartbeatIntervalMs": 60000,
            "supportedObligations": ["step-up"],
        },
    }


def _between(text: str, start: int, opener: str, closer: str):
    if text is None or start < 0 or start > len(text):
        return None
    at = text.find(opener, start)
    if at < 0:
        return None
    value = at + len(opener)
    stop = text.find(closer, value)
    if stop < 0:
        return None
    return text[value:stop], stop


def _pip_answer(directory, query: str) -> str:
    subject = ""
    subject_at = query.find("subject:subject-id")
    if subject_at >= 0:
        value_at = query.find("<AttributeValue", subject_at)
        if value_at >= 0:
            span = _between(query, value_at, '">', "</AttributeValue>")
            if span:
                subject = span[0]
    person = None
    if isinstance(directory, list):
        for entry in directory:
            username = entry.get("username") if isinstance(entry, dict) else None
            if username == subject:
                person = entry
                break
    attributes = []
    cursor = 0
    while True:
        designator = _between(query, cursor, "<AttributeDesignator", "/>")
        if designator is None:
            break
        cursor = designator[1]
        body = designator[0]
        attribute_id = (_between(body, 0, 'AttributeId="', '"') or ("", 0))[0]
        category = (_between(body, 0, 'Category="', '"') or ("", 0))[0]
        data_type = (_between(body, 0, 'DataType="', '"') or ("", 0))[0]
        value = None if person is None else (person.get("attributes") or {}).get(attribute_id)
        if not isinstance(value, str):
            continue
        if category != ACCESS_SUBJECT or data_type != XS_STRING:
            continue
        attributes.append(
            f'<Attribute AttributeId="{attribute_id}" IncludeInResult="false">'
            f'<AttributeValue DataType="{XS_STRING}">{value}</AttributeValue></Attribute>'
        )
    joined = "".join(attributes)
    return (
        '<PIPResponse xmlns="urn:sts:xacml:pip:1.0">'
        f'<Attributes xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" Category="{ACCESS_SUBJECT}">'
        f"{joined}</Attributes></PIPResponse>"
    )


class _Pdp:
    def __init__(self, table):
        self.evaluations = 0
        self._rows = json.loads(json.dumps(table.get("catalogue") or []))
        self._directory = table.get("directory")
        self._token = ""
        self._policies = []
        self._fga = []
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _body(self) -> str:
                length = int(self.headers.get("content-length") or 0)
                return self.rfile.read(length).decode("utf-8") if length else ""

            def _send(self, status: int, content_type: str, payload: str) -> None:
                raw = payload.encode()
                self.send_response(status)
                self.send_header("content-type", content_type)
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _json(self, status: int, body) -> None:
                self._send(status, "application/json", json.dumps(body))

            def _go(self) -> None:
                text = self._body()
                path = self.path.split("?", 1)[0]
                if path == "/oauth2/token":
                    self._json(200, {"access_token": "pep-token", "token_type": "DPoP", "expires_in": 300})
                    return
                if path == "/xacml/pep/register":
                    self._json(201, {"registered": True, "identity": STUB_PEP_DN})
                    return
                if path == "/xacml/pep/heartbeat":
                    self._json(200, {"acknowledged": True, "current": True})
                    return
                if path == "/xacml/pep/authzen-catalogue":
                    with outer._lock:
                        applications = list(outer._fga)
                        rows = json.loads(json.dumps(outer._rows))
                    self._json(200, {
                        "syncToken": f"authzen-rows-{len(applications)}",
                        "rows": rows,
                        "fgaApplications": applications,
                        "settings": {"obligationsProfile": True},
                    })
                    return
                if path == "/xacml/pep/policies":
                    with outer._lock:
                        sync = outer._token
                        held = json.loads(json.dumps(outer._policies))
                    root = None
                    for row in held:
                        if row.get("isRoot") and row.get("name"):
                            root = row["name"]
                            break
                    self._json(200, {"syncToken": sync, "root": root, "policies": held, "withheld": [], "note": ""})
                    return
                if path == "/xacml/pip":
                    self._send(200, "application/xml", _pip_answer(outer._directory, text))
                    return
                if path == "/admin-api/pep-audit":
                    self._json(200, {"acknowledged": 0})
                    return
                if path == "/access/v1/evaluation":
                    with outer._lock:
                        outer.evaluations += 1
                    self._json(500, {"error": "server_error"})
                    return
                self._json(404, {"error": "not_found"})

            def do_GET(self):
                self._go()

            def do_POST(self):
                self._go()

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._httpd.server_address[1]}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def serve(self, phase: str, policies: list) -> None:
        with self._lock:
            self._token = "authzen-" + phase
            self._policies = policies
            self._fga = [REALM] if phase == "application" else []

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


def _wait_for(party, what: str) -> None:
    pep = party.pep
    assert pep is not None
    deadline = datetime.now(timezone.utc) + timedelta(seconds=90)
    while datetime.now(timezone.utc) < deadline:
        status = pep.status()
        if field(status, "registered") and field(status, "holds_policy"):
            return
        threading.Event().wait(0.2)
    status = pep.status()
    name = field(pep.config() if not callable(pep.config) else pep.config(), "name")
    raise AssertionError(f"the {name} PEP never {what}: {field(status, 'last_error')}")


def test_the_table_covers_what_it_must_and_matches_its_compiled_policies():
    table = _load("test_authzen.json")
    documents = _load("test_authzen_policies.json")
    assert isinstance(table.get("cases"), list)
    assert isinstance(table.get("phases"), list)
    seen = set()
    for case in table["cases"]:
        identifier = case.get("id")
        assert identifier not in seen, f"case {identifier} twice"
        seen.add(identifier)
        assert case.get("expect") in {"Permit", "Deny", "Unavailable"}, identifier
        assert _listed(table.get("phases"), case.get("phase")), identifier
        _login_for(table, case.get("login"), REALM)
        _access_for(case.get("access"))
    for policy in table.get("policies") or []:
        name = policy.get("name")
        held = (documents.get("policies") or {}).get(name) or {}
        assert isinstance(held.get("policyId"), str), f"{name} is not compiled"
        alfa = "\n".join(_strings(policy.get("alfa")))
        policy_id = held["policyId"]
        assert f'id = "{policy_id}"' in alfa, f"{name}'s compiled PolicyId {policy_id} is not in its ALFA"
    kinds = []
    for row in table.get("catalogue") or []:
        data_type = row.get("dataType")
        kinds.append((row.get("object"), data_type if isinstance(data_type, str) else "string"))
    for wanted in ("integer", "double", "boolean", "dateTime"):
        assert any(kind[1] == wanted for kind in kinds), f"a {wanted} row"
    for obj in ("subject", "resource", "action", "context"):
        assert any(kind[0] == obj for kind in kinds), f"a {obj} row"


def test_every_case_answers_as_the_table_says_in_local_mode(tmp_path):
    table = _load("test_authzen.json")
    documents = _load("test_authzen_policies.json")
    pdp = _Pdp(table)
    receiver = SignalsReceiver("http://127.0.0.1:1", lambda sessions, event: None)
    failures = []
    ran = 0
    try:
        for phase in table.get("phases") or []:
            pdp.serve(phase, _pulled_policies(table, documents, phase, REALM))
            party = None
            try:
                party = RelyingParty.create(_config(pdp.url, _ec_pkcs8(tmp_path / f"pep-{phase}.pem")))
                _wait_for(party, "registered and held the policy")
                for case in _cases(table, phase):
                    ran += 1
                    decision = _run_case(table, party, receiver, case, REALM)
                    answer = _answer_of(decision)
                    if not _as_expected(answer, case):
                        detail = "" if kind_name(decision) == "PERMIT" else why(decision)
                        failures.append(f"{case.get('id')} ({phase}): got {answer} ({detail}), want {case.get('expect')}")
            finally:
                if party is not None and party.pep is not None:
                    party.pep.stop()
        assert ran == len(table.get("cases") or []), "every case is in a phase"
        assert not failures, f"{len(failures)} of {ran} cases:\n" + "\n".join(failures)
        assert pdp.evaluations == 0, "a local decision never asks the AuthZEN endpoint"
    finally:
        pdp.close()
