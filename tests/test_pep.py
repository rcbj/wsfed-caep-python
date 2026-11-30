# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The embedded PEP's subject, and the decisions the relying party gives."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from stub_idp import IDP_CERT, IDP_ENTITY, IDP_KEY, REALM, REPLY, RP_CERT, RP_KEY, idp_metadata
from wsfed_caep import RelyingParty, SignalsReceiver, WsFedError, WsFedLogin
from wsfed_caep.pep import (
    AUTHENTICATION_METHOD_CLAIM,
    NAME_CLAIM,
    access_of,
    field,
    http_status,
    is_permit,
    kind_name,
    subject_of,
    why,
)

READ_ONLY = (
    '<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="orders" Version="1.0" '
    'RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit">'
    "<Target/><Rule RuleId=\"read\" Effect=\"Permit\"><Target><AnyOf><AllOf>"
    '<Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal">'
    '<AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">read</AttributeValue>'
    '<AttributeDesignator Category="urn:oasis:names:tc:xacml:3.0:attribute-category:action" '
    'AttributeId="urn:oasis:names:tc:xacml:1.0:action:action-id" '
    'DataType="http://www.w3.org/2001/XMLSchema#string" MustBePresent="false"/>'
    "</Match></AllOf></AnyOf></Target></Rule></Policy>"
)


def _login(**kwargs) -> WsFedLogin:
    login = WsFedLogin(name_id="alice", attributes={}, attribute_friendly_names={})
    for key, value in kwargs.items():
        setattr(login, key, value)
    return login


def _base() -> dict:
    return {
        "realm": REALM,
        "replyUrl": REPLY,
        "privateKey": RP_KEY,
        "certificate": RP_CERT,
        "idpMetadata": idp_metadata(),
    }


def _value(node):
    if hasattr(node, "as_text") and callable(node.as_text):
        return node.as_text()
    if hasattr(node, "asText") and callable(node.asText):
        return node.asText()
    return node


def _props(subject) -> dict:
    raw = subject.properties
    if isinstance(raw, dict):
        return raw
    return dict(raw)


def _ec_pkcs8(path) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    path.write_bytes(pem)
    return str(path)


def test_subject_id_is_the_name_claim_else_the_name_id():
    login = _login(name_id="alice")
    login.attributes[NAME_CLAIM] = ["alice"]
    login.attributes["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier"] = ["urn:uuid:alice"]
    subject = subject_of(login)
    assert subject.id == "alice"
    assert str(getattr(subject.kind, "value", subject.kind)).lower().endswith("user")
    assert _value(_props(subject)["nameidentifier"]) == "urn:uuid:alice"
    assert subject.id != _value(_props(subject)["nameidentifier"])


def test_an_empty_name_claim_falls_through_to_the_name_id():
    login = _login(name_id="from-nameid")
    login.attributes[NAME_CLAIM] = ["", "  "]
    assert subject_of(login).id == "from-nameid"


def test_properties_use_friendly_name_else_the_last_segment_then_authentication():
    login = _login(name_id="alice", authn_context_class_ref="urn:example:acr", authn_instant=datetime.fromtimestamp(1_700_000_000, tz=timezone.utc))
    login.attributes["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"] = ["alice@example.com"]
    login.attribute_friendly_names["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"] = "mail"
    login.attributes["urn:oid:0.9.2342.19200300.100.1.1"] = ["dropped"]
    login.attributes["http://example.test/role"] = ["one", "", "two"]
    login.attributes["http://example.test/z-first"] = ["later"]
    login.attributes["http://example.test/a-first"] = ["earlier"]
    login.attribute_friendly_names["http://example.test/z-first"] = "shared"
    login.attribute_friendly_names["http://example.test/a-first"] = "shared"
    login.attributes[AUTHENTICATION_METHOD_CLAIM] = ["pwd", ""]
    login.attributes["http://example.test/acr"] = ["from-attribute"]
    properties = _props(subject_of(login))
    assert _value(properties["mail"]) == "alice@example.com"
    assert "emailaddress" not in properties
    assert "urn:oid:0.9.2342.19200300.100.1.1" not in properties
    role = properties["role"]
    assert [_value(item) for item in role] == ["one", "two"]
    assert _value(properties["shared"]) == "earlier"
    assert _value(properties["acr"]) == "urn:example:acr"
    amr = properties["amr"]
    assert [_value(item) for item in amr] == ["pwd"]
    assert int(_value(properties["auth_time"])) == 1_700_000_000


def test_a_single_authentication_method_is_still_an_array():
    login = _login()
    login.attributes[AUTHENTICATION_METHOD_CLAIM] = ["pwd"]
    amr = _props(subject_of(login))["amr"]
    assert [_value(item) for item in amr] == ["pwd"]


def test_no_pep_section_is_unavailable():
    party = RelyingParty.create(_base())
    decision = party.decide(_login(), access_of("read", "order", "42"))
    assert kind_name(decision) == "UNAVAILABLE"
    assert http_status(decision) == 403
    assert "no pep section is configured" in why(decision)


def test_a_session_that_ended_or_is_untracked_is_denied():
    party = RelyingParty.create(_base())
    receiver = SignalsReceiver("http://127.0.0.1:9", lambda ids, event: None)
    login = _login()
    receiver.track("local", login)
    ended_login = _login(session_not_on_or_after=datetime.now(timezone.utc) - timedelta(seconds=5))
    ended = party.decide_session(receiver, "local", ended_login, access_of("read", "order", "42"))
    assert kind_name(ended) == "DENY"
    assert http_status(ended) == 403
    assert "session has ended" in why(ended)
    missing = party.decide_session(receiver, "other", login, access_of("read", "order", "42"))
    assert kind_name(missing) == "DENY"
    assert "no signed-in session" in why(missing)
    assert receiver.is_tracked("local")


def test_pep_must_be_an_object():
    config = _base()
    config["pep"] = "local"
    with pytest.raises(WsFedError, match="pep must be an object"):
        RelyingParty.create(config)


def test_a_pep_section_without_the_package_is_refused_at_load(monkeypatch):
    # The package is the optional pep extra: a pep section without it is
    # refused when the configuration is read, with how to install it, as Rust
    # refuses one in a build without its pep feature.
    import sys

    from wsfed_caep.config import resolve_config

    monkeypatch.setitem(sys.modules, "iya_pep", None)
    config = _base()
    config["pep"] = {"name": "pep-test", "assertionKey": "/k.pem"}
    with pytest.raises(WsFedError) as caught:
        resolve_config(config)
    assert caught.value.code == "config"
    assert "iya-pep package is not installed" in str(caught.value)
    assert "wsfed-caep[pep]" in str(caught.value)
    del config["pep"]
    assert resolve_config(config).realm == REALM


def test_the_pep_key_must_differ_from_the_relying_party_key(tmp_path):
    key = tmp_path / "same.pem"
    key.write_text(RP_KEY, encoding="utf-8")
    config = _base()
    config["pep"] = {
        "name": "pep-demo",
        "assertionKey": str(key),
        "timeoutMs": 500,
        "pollIntervalMs": 60000,
        "fallbackPollMs": 60000,
        "heartbeatIntervalMs": 60000,
    }
    with pytest.raises(WsFedError, match="pep.assertionKey is the relying party's privateKey"):
        RelyingParty.create(config)


def _pep_section(tmp_path) -> dict:
    key = tmp_path / "pep.pem"
    key.write_text(IDP_KEY, encoding="utf-8")
    return {
        "name": "pep-demo",
        "mode": "central",
        "assertionKey": str(key),
        "pdpUrl": "http://127.0.0.1:9",
        "timeoutMs": 500,
        "pollIntervalMs": 60000,
        "fallbackPollMs": 60000,
        "heartbeatIntervalMs": 60000,
    }


def _break_thumbprints(monkeypatch, broken):
    """Every package thumbprint helper the library could call answers ``broken``."""
    import iya_pep
    import iya_pep.signing

    for module in (iya_pep, iya_pep.signing):
        for name in ("jwk_thumbprint", "pem_thumbprint"):
            monkeypatch.setattr(module, name, broken, raising=False)


@pytest.mark.parametrize("failure", ["raises", "none"])
def test_a_private_key_whose_thumbprint_cannot_be_computed_is_refused(tmp_path, monkeypatch, failure):
    def broken(_key):
        if failure == "raises":
            raise RuntimeError("thumbprint helper failed")
        return None

    _break_thumbprints(monkeypatch, broken)
    config = _base()
    config["pep"] = _pep_section(tmp_path)
    with pytest.raises(WsFedError, match="could not be computed") as caught:
        RelyingParty.create(config)
    assert caught.value.code == "config"


def test_a_pep_key_without_a_thumbprint_is_refused(tmp_path, monkeypatch):
    import iya_pep

    monkeypatch.setattr(iya_pep.Pep, "key_thumbprint", lambda self: "")
    config = _base()
    config["pep"] = _pep_section(tmp_path)
    with pytest.raises(WsFedError, match="could not be computed") as caught:
        RelyingParty.create(config)
    assert caught.value.code == "config"


def test_a_tls_client_key_whose_thumbprint_cannot_be_computed_is_refused(tmp_path, monkeypatch):
    config = _base()
    config["pep"] = _pep_section(tmp_path)
    party = RelyingParty.create(config)
    try:
        def broken(_key):
            raise RuntimeError("thumbprint helper failed")

        _break_thumbprints(monkeypatch, broken)
        with pytest.raises(WsFedError, match="could not be computed") as caught:
            SignalsReceiver(
                "http://127.0.0.1:9",
                lambda ids, event: None,
                tls={"key": RP_KEY, "cert": RP_CERT},
                pep=party.pep,
            )
        assert caught.value.code == "config"
    finally:
        party.pep.stop()


def test_a_section_without_a_mode_is_local_and_uses_the_library_defaults(tmp_path):
    key = tmp_path / "pep.pem"
    key.write_text(IDP_KEY, encoding="utf-8")
    config = _base()
    config["idpCa"] = IDP_CERT
    config["pep"] = {
        "name": "pep-demo",
        "assertionKey": str(key),
        "timeoutMs": 500,
        "pollIntervalMs": 60000,
        "fallbackPollMs": 60000,
        "heartbeatIntervalMs": 60000,
    }
    party = RelyingParty.create(config)
    try:
        pep = party.pep
        section = pep.config() if callable(pep.config) else pep.config
        mode = field(section, "mode")
        assert str(getattr(mode, "name", mode)).lower().endswith("local")
        assert field(section, "pdp_url") == IDP_ENTITY
        assert field(section, "application") == REALM
        assert str(field(section, "assertion_key")).endswith("pep.pem")
        assert "BEGIN" in field(section, "tls_ca")
        assert field(section, "signals") is True
        assert field(pep.status(), "running") is True
    finally:
        if party.pep is not None:
            party.pep.stop()


def test_the_receiver_refuses_a_tls_client_key_that_is_the_pep_key(tmp_path):
    key = tmp_path / "pep.pem"
    key.write_text(IDP_KEY, encoding="utf-8")
    config = _base()
    config["pep"] = {
        "name": "pep-demo",
        "mode": "central",
        "assertionKey": str(key),
        "pdpUrl": "http://127.0.0.1:9",
        "timeoutMs": 500,
        "pollIntervalMs": 60000,
        "fallbackPollMs": 60000,
        "heartbeatIntervalMs": 60000,
    }
    party = RelyingParty.create(config)
    try:
        with pytest.raises(WsFedError, match="the receiver's TLS client key is pep.assertionKey"):
            SignalsReceiver(
                "http://127.0.0.1:9",
                lambda ids, event: None,
                tls={"key": IDP_KEY, "cert": IDP_CERT},
                pep=party.pep,
            )
        mode = field(party.pep.config() if callable(party.pep.config) else party.pep.config, "mode")
        label = str(getattr(mode, "value", None) or getattr(mode, "name", mode)).lower()
        assert label == "central" or label.endswith("central")
    finally:
        party.pep.stop()


class _OrdersPdp:
    def __init__(self):
        self.policies_up = False
        self.policies = 0
        self.evaluations = 0
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _read(self) -> bytes:
                length = int(self.headers.get("content-length") or 0)
                return self.rfile.read(length) if length else b""

            def _send(self, status: int, body: dict) -> None:
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _go(self) -> None:
                self._read()
                path = self.path.split("?", 1)[0]
                auth = self.headers.get("Authorization") or ""
                if path != "/oauth2/token" and not auth.startswith("DPoP "):
                    self._send(401, {"error": "invalid_token"})
                    return
                if self.command == "POST" and path == "/oauth2/token":
                    self._send(200, {"access_token": "pep-token", "token_type": "DPoP", "expires_in": 300})
                    return
                if self.command == "POST" and path == "/xacml/pep/register":
                    self._send(201, {"registered": True})
                    return
                if self.command == "POST" and path == "/xacml/pep/heartbeat":
                    self._send(200, {"acknowledged": True, "current": True})
                    return
                if self.command == "GET" and path == "/xacml/pep/authzen-catalogue":
                    self._send(200, {
                        "syncToken": "c1",
                        "rows": [{"object": "subject", "property": "acr", "attributeId": "urn:example:acr"}],
                        "settings": {"obligationsProfile": False},
                    })
                    return
                if self.command == "GET" and path == "/xacml/pep/policies":
                    with outer._lock:
                        outer.policies += 1
                        up = outer.policies_up
                    if not up:
                        self._send(503, {"error": "server_error", "error_description": "not now"})
                        return
                    self._send(200, {
                        "syncToken": "p1",
                        "root": "orders",
                        "policies": [{
                            "name": "orders",
                            "policyId": "orders",
                            "kind": "Policy",
                            "version": "1.0",
                            "isRoot": True,
                            "description": "",
                            "combiningAlgId": "urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit",
                            "document": READ_ONLY,
                        }],
                        "withheld": [],
                        "note": "",
                    })
                    return
                if self.command == "POST" and path == "/admin-api/pep-audit":
                    self._send(200, {"acknowledged": 0})
                    return
                if self.command == "POST" and path == "/access/v1/evaluation":
                    with outer._lock:
                        outer.evaluations += 1
                    self._send(200, {"decision": True})
                    return
                self._send(404, {"error": "not_found"})

            def do_GET(self):
                self._go()

            def do_POST(self):
                self._go()

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._httpd.server_address[1]}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


def test_local_mode_fails_closed_then_decides_in_process(tmp_path):
    pdp = _OrdersPdp()
    party = None
    try:
        config = _base()
        config["signals"] = False
        config["pep"] = {
            "name": "pep-demo",
            "mode": "local",
            "signals": False,
            "pollIntervalMs": 1000,
            "heartbeatIntervalMs": 60000,
            "assertionKey": _ec_pkcs8(tmp_path / "pep.pem"),
            "pdpUrl": pdp.url,
        }
        party = RelyingParty.create(config)
        assert kind_name(party.decide(_login(), access_of("read", "order", "42"))) == "UNAVAILABLE"
        pdp.policies_up = True
        deadline = datetime.now(timezone.utc) + timedelta(seconds=8)
        held = False
        while datetime.now(timezone.utc) < deadline:
            status = party.pep.status()
            if field(status, "holds_policy"):
                held = True
                break
            threading.Event().wait(0.1)
        assert held, field(party.pep.status(), "last_error")
        assert is_permit(party.decide(_login(), access_of("read", "order", "42")))
        assert kind_name(party.decide(_login(), access_of("write", "order", "42"))) == "DENY"
        assert pdp.evaluations == 0
        assert pdp.policies > 0
    finally:
        if party is not None and party.pep is not None:
            party.pep.stop()
        pdp.close()
