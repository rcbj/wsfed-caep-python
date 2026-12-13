# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Wires ``iya_pep`` into this relying party.

The PEP knows no WS-Federation. This module fills the ``pep`` section's
defaults, refuses a key this library already uses, and turns a validated
sign-in into the PEP's subject. ``iya_pep`` is imported when a section is
present, not when this module is imported.
"""

from __future__ import annotations

import base64
import json

from cryptography.hazmat.primitives.asymmetric import rsa

from wsfed_caep.errors import WsFedError

# The claim iya-sts puts the person's username in (its directory's canonical
# uid). It is the PEP subject id. nameidentifier is the opaque sub and is
# never the id.
NAME_CLAIM = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"
# The claim that says how the person authenticated. Its values are amr.
AUTHENTICATION_METHOD_CLAIM = "http://schemas.microsoft.com/ws/2008/06/identity/claims/authenticationmethod"
POLICIES_CHANGED_EVENT = "urn:iya:sts:secevent:event-type:pep-policies-changed"

_SEGMENT = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_$@:-")


# How to enable the PEP, named by the refusal below. iya-pep is the optional
# ``pep`` extra, as Rust's ``pep`` feature is optional.
INSTALL_HINT = (
    'install the optional iya-pep package: pip install "wsfed-caep[pep]" '
    '-r requirements-pep.txt (the iya-pep release this library is tested with)'
)


def iya():
    """The shared PEP package. A missing install is a configuration error."""
    try:
        import iya_pep
    except ImportError as err:
        raise WsFedError(
            "config",
            "pep is configured, and the iya-pep package is not installed: " + INSTALL_HINT,
            err,
        ) from err
    return iya_pep


def _detail(err: BaseException) -> str:
    for name in ("detail", "message"):
        value = getattr(err, name, None)
        if callable(value):
            try:
                value = value()
            except TypeError:
                continue
        if isinstance(value, str) and value:
            return value
    text = str(err).strip()
    return text or "the decision failed"


def _camel(snake: str) -> str:
    head, *rest = snake.split("_")
    return head + "".join(part.capitalize() for part in rest)


def field(obj, snake: str):
    """A PepConfig or Status member, snake_case or the camelCase JSON name."""
    names = (snake, _camel(snake))
    if isinstance(obj, dict):
        for name in names:
            if name in obj:
                return obj[name]
        raise AttributeError(snake)
    for name in names:
        if hasattr(obj, name):
            return getattr(obj, name)
    raise AttributeError(snake)


def _text_enum(value):
    if value is None:
        return None
    for name in ("as_string", "as_str"):
        method = getattr(value, name, None)
        if callable(method):
            try:
                return method()
            except TypeError:
                continue
    raw = getattr(value, "value", None)
    if isinstance(raw, str):
        return raw
    name = getattr(value, "name", None)
    if isinstance(name, str):
        return name.lower()
    return str(value)


def config_of(pep):
    value = getattr(pep, "config")
    return value() if callable(value) else value


def key_thumbprint(pep) -> str:
    for name in ("key_thumbprint", "keyThumbprint"):
        value = getattr(pep, name, None)
        if value is None:
            continue
        if callable(value):
            value = value()
        if value:
            return str(value)
    return ""


def policies_changed_event() -> str:
    return getattr(iya(), "POLICIES_CHANGED_EVENT", POLICIES_CHANGED_EVENT)


def _call(obj, snake: str, *args):
    for name in (snake, _camel(snake)):
        method = getattr(obj, name, None)
        if callable(method):
            return method(*args)
    raise AttributeError(snake)


def set_event_stream(pep, state) -> None:
    _call(pep, "set_event_stream", state)


def on_policy_event(pep, payload) -> None:
    body = {} if payload is None else payload
    for name in ("on_policy_event", "onPolicyEvent"):
        method = getattr(pep, name, None)
        if not callable(method):
            continue
        try:
            method(body)
        except TypeError:
            method(json.dumps(body))
        return


def stream_state(name: str):
    """``requested``, ``excluded`` or ``down``, as ``iya_pep.EventStream`` spells it."""
    cls = iya().EventStream
    for candidate in (name.upper(), name.capitalize(), name):
        if hasattr(cls, candidate):
            return getattr(cls, candidate)
    raise WsFedError("config", f"iya_pep.EventStream has no {name}")


def _from_json(section: dict, issuer: str, application: str):
    method = iya().PepConfig.from_json
    try:
        return method(section, issuer, application)
    except TypeError:
        return method(json.dumps(section), issuer, application)


def _open_pep(pep_config):
    pep_cls = iya().Pep
    if hasattr(pep_cls, "create"):
        return pep_cls.create(pep_config)
    return pep_cls(pep_config)


def build(config, issuer: str | None):
    """The PEP for ``config.pep``, or None when there is no section. Does not start it.

    ``issuer`` is the identity provider's entityID, the default ``pdpUrl``.
    ``application`` defaults to the realm.
    """
    section = getattr(config, "pep", None) if config is not None else None
    if section is None:
        return None
    body = dict(section)
    if "signals" not in body:
        body["signals"] = getattr(config, "signals", None) is not False
    idp_ca = getattr(config, "idp_ca", None)
    if "tlsCa" not in body and isinstance(idp_ca, str) and "-----BEGIN" in idp_ca:
        body["tlsCa"] = idp_ca
    try:
        pep_config = _from_json(body, "" if issuer is None else issuer, config.realm)
        pep = _open_pep(pep_config)
    except WsFedError:
        raise
    except Exception as err:
        raise WsFedError("config", _detail(err), err) from err
    # Fails closed: a thumbprint that cannot be computed refuses the
    # configuration rather than skipping the comparison.
    theirs = key_thumbprint(pep)
    if not theirs:
        raise WsFedError(
            "config",
            "the PEP key's thumbprint could not be computed, so it cannot be compared with the relying party's keys",
        )
    # An ML-KEM privateKey (no private_key) is a KEM key and cannot be the PEP's signing key.
    private = getattr(config, "private_key", None)
    if private is not None:
        if rsa_thumbprint(private) == theirs:
            raise WsFedError(
                "config",
                "pep.assertionKey is the relying party's privateKey (its signing and decryption key); the PEP needs a key of its own",
            )
    return pep


def wants_events(pep) -> bool:
    """Whether a receiver given this PEP asks for ``pep-policies-changed``."""
    section = config_of(pep)
    mode = (_text_enum(field(section, "mode")) or "").lower()
    cache = field(section, "permit_cache_ms") or 0
    return mode == "local" or int(cache) > 0


def _segment(text: str | None) -> bool:
    if not text or len(text) > 64:
        return False
    return all(char in _SEGMENT for char in text)


def property_name(name: str | None, friendly: str | None) -> str | None:
    """FriendlyName, else the Name's last segment, when the catalogue can declare it.

    The set is ``[A-Za-z0-9_$@:-]``, 1 to 64. A dot is not in it, so an OID
    with no usable segment is left out.
    """
    if _segment(friendly):
        return friendly
    last = name or ""
    slash = last.rfind("/")
    if slash >= 0:
        last = last[slash + 1:]
    return last if _segment(last) else None


def _property_value(values):
    """A single remaining value is a string, several a list. Empty values are skipped."""
    if not values:
        return None
    kept = [value for value in values if value]
    if not kept:
        return None
    if len(kept) == 1:
        return kept[0]
    return kept


def subject_of(login):
    """The PEP subject for a validated sign-in.

    The id is the ``name`` claim, else the NameID. ``nameidentifier`` is never
    the id. Properties are attributes keyed by FriendlyName, else the Name's
    last segment, then ``acr``, ``amr`` and ``auth_time``. No request header
    is read.
    """
    properties: dict = {}
    attributes = getattr(login, "attributes", None) or {}
    friendly = getattr(login, "attribute_friendly_names", None) or {}
    for name in sorted(attributes):
        key = property_name(name, friendly.get(name))
        if key is None or key in properties:
            continue
        value = _property_value(attributes.get(name))
        if value is not None:
            properties[key] = value
    acr = getattr(login, "authn_context_class_ref", None)
    if acr:
        properties["acr"] = acr
    methods = _property_value(attributes.get(AUTHENTICATION_METHOD_CLAIM))
    if methods is not None:
        properties["amr"] = methods if isinstance(methods, list) else [methods]
    instant = getattr(login, "authn_instant", None)
    if instant is not None:
        properties["auth_time"] = int(instant.timestamp())
    identifier = ""
    for name in attributes.get(NAME_CLAIM) or []:
        if isinstance(name, str) and name.strip():
            identifier = name
            break
    if not identifier and getattr(login, "name_id", None):
        identifier = login.name_id
    return iya().Subject.user(identifier, properties)


def deny(why: str):
    """A Deny that did not ask the engine."""
    return iya().Decision.deny(why)


def unavailable(why: str):
    """No ``pep`` section is configured, so nothing is permitted."""
    return iya().Decision.unavailable(why)


def is_permit(decision) -> bool:
    for name in ("is_permit", "isPermit"):
        value = getattr(decision, name, None)
        if callable(value):
            return bool(value())
        if isinstance(value, bool):
            return value
    return kind_name(decision) == "PERMIT"


def kind_name(decision) -> str:
    kind = getattr(decision, "kind", None)
    if callable(kind):
        kind = kind()
    name = getattr(kind, "name", None)
    if isinstance(name, str) and name:
        text = name.upper()
    else:
        text = str(kind if kind is not None else decision).upper()
    for label in ("UNAVAILABLE", "PERMIT", "DENY"):
        if label in text:
            return label
    return text


def why(decision) -> str:
    value = getattr(decision, "why", None)
    if callable(value):
        try:
            value = value()
        except TypeError:
            value = None
    if isinstance(value, str):
        return value
    return ""


def http_status(decision) -> int:
    """200 for a Permit. 403 for a Deny and for Unavailable."""
    for name in ("http_status", "httpStatus"):
        value = getattr(decision, name, None)
        if callable(value):
            return int(value())
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return 200 if is_permit(decision) else 403


def obligations(decision) -> list:
    value = getattr(decision, "obligations", None)
    if callable(value):
        value = value()
    return list(value or [])


def obligation_kind(item) -> str:
    kind = getattr(item, "kind", None)
    if kind is None:
        kind = getattr(item, "type", "")
    return "" if kind is None else str(kind)


def obligation_properties(item) -> dict:
    props = getattr(item, "properties", None) or {}
    if isinstance(props, dict):
        return dict(props)
    if hasattr(props, "items"):
        return dict(props.items())
    return {}


def access_of(action: str, resource_type: str, resource_id: str, resource_properties=None, action_properties=None, context=None):
    """An ``iya_pep.Access``. ``of`` when the package has it, else the constructor."""
    access_cls = iya().Access
    if hasattr(access_cls, "of"):
        access = access_cls.of(action, resource_type, resource_id)
    else:
        try:
            access = access_cls(action=action, resource_type=resource_type, resource_id=resource_id)
        except TypeError:
            access = access_cls(action, resource_type, resource_id)
    pairs = (
        ("resource_properties", "resourceProperties", resource_properties),
        ("action_properties", "actionProperties", action_properties),
        ("context", "context", context),
    )
    for snake, camel, value in pairs:
        if value is None:
            continue
        if hasattr(access, snake):
            setattr(access, snake, value)
        elif hasattr(access, camel):
            setattr(access, camel, value)
    return access


def status_map(pep) -> dict | None:
    """``pep.status()`` as a map a health page can write. It holds no secret."""
    if pep is None:
        return None
    try:
        status = pep.status()
        mode = _text_enum(field(status, "mode"))
        stream = _text_enum(field(status, "event_stream"))
        def maybe(snake):
            try:
                return field(status, snake)
            except AttributeError:
                return None

        return {
            "name": field(status, "name"),
            "mode": mode,
            "application": field(status, "application"),
            "registered": bool(field(status, "registered")),
            "running": bool(field(status, "running")),
            "holdsPolicy": bool(field(status, "holds_policy")),
            "policyCount": field(status, "policy_count"),
            "syncToken": field(status, "sync_token"),
            "decisions": field(status, "decisions"),
            "allowed": field(status, "allowed"),
            "refused": field(status, "refused"),
            "unavailable": field(status, "unavailable"),
            "undischargeable": maybe("undischargeable"),
            "recordsQueued": maybe("records_queued"),
            "keyThumbprint": field(status, "key_thumbprint"),
            "lastError": field(status, "last_error"),
            "pdpUrl": field(status, "pdp_url"),
            "protocolVersion": maybe("protocol_version"),
            "eventStream": stream,
            "uptimeMs": maybe("uptime"),
            "sincePolicyUpdateMs": maybe("since_policy_update"),
            "sinceLastPullMs": maybe("since_last_pull"),
            "untilNextPullMs": maybe("until_next_pull"),
            "sinceLastHeartbeatMs": maybe("since_last_heartbeat"),
            "untilNextHeartbeatMs": maybe("until_next_heartbeat"),
            "sinceLastEventMs": maybe("since_last_event"),
            "catalogueToken": maybe("catalogue_token"),
            "catalogueSubjectProperties": field(status, "catalogue_subject_properties"),
            "pulls": maybe("pulls"),
            "pullsChanged": maybe("pulls_changed"),
            "pullFailures": maybe("pull_failures"),
            "heartbeats": maybe("heartbeats"),
            "heartbeatFailures": maybe("heartbeat_failures"),
            "registrations": maybe("registrations"),
            "eventsReceived": field(status, "events_received"),
            "eventsIgnored": maybe("events_ignored"),
            "recordsShipped": maybe("records_shipped"),
            "recordsDropped": maybe("records_dropped"),
            "permitCacheEntries": maybe("permit_cache_entries"),
            "permitCacheHits": maybe("permit_cache_hits"),
            "meanDecisionMicros": maybe("mean_decision_micros"),
            "maxDecisionMicros": maybe("max_decision_micros"),
        }
    except Exception:
        return {"error": "status could not be read"}


def _package_thumbprint(name: str):
    """iya_pep's ``jwk_thumbprint`` or ``pem_thumbprint``: exported by the
    package, else from ``iya_pep.signing``, where an older package keeps them."""
    package = iya()
    helper = getattr(package, name, None)
    if helper is None:
        from iya_pep import signing

        helper = getattr(signing, name)
    return helper


def rsa_thumbprint(key) -> str:
    """The RFC 7638 thumbprint of the relying party's RSA key, as Rust's ``rsa_thumbprint``.

    Raises ``WsFedError("config")`` when it cannot be computed: an exception
    here used to be None, and ``build`` then accepted a PEP key it had not
    compared.
    """
    problem = "the thumbprint of the relying party's privateKey could not be computed, so it cannot be compared with pep.assertionKey"
    from cryptography.hazmat.primitives.asymmetric import ec

    curves = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}
    if isinstance(key, ec.EllipticCurvePrivateKey) and key.curve.name in curves:
        size = (key.curve.key_size + 7) // 8
        point = key.public_key().public_numbers()
        jwk = {"kty": "EC", "crv": curves[key.curve.name],
               "x": _b64url(point.x.to_bytes(size, "big")), "y": _b64url(point.y.to_bytes(size, "big"))}
    elif not isinstance(key, rsa.RSAPrivateKey):
        raise WsFedError("config", problem)
    try:
        if isinstance(key, rsa.RSAPrivateKey):
            numbers = key.public_key().public_numbers()
            jwk = {
                "kty": "RSA",
                "n": _b64url(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
                "e": _b64url(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
            }
        thumbprint = _package_thumbprint("jwk_thumbprint")(jwk)
    except WsFedError:
        raise
    except Exception as err:
        raise WsFedError("config", problem, err) from err
    if not isinstance(thumbprint, str) or not thumbprint:
        raise WsFedError("config", problem)
    return thumbprint


def pem_thumbprint(pem: str | None) -> str | None:
    """The RFC 7638 thumbprint of a PEM private key, or None for a key the PEP
    could not use anyway (as Rust's ``pem_thumbprint``).

    A helper that fails raises ``WsFedError("config")`` rather than None, so
    a comparison is never skipped because of an error.
    """
    if not pem:
        return None
    try:
        thumbprint = _package_thumbprint("pem_thumbprint")(pem)
    except WsFedError:
        raise
    except Exception as err:
        raise WsFedError(
            "config",
            "the thumbprint of a configured key could not be computed, so it cannot be compared with pep.assertionKey",
            err,
        ) from err
    if not thumbprint:
        return None
    return str(thumbprint)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")
