# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Configuration. signals defaults to on. false is recorded; true and omitted are left off the result."""

from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.parse import urlparse

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from wsfed_caep.deckeys import load_decryption_key
from wsfed_caep.errors import WsFedError


class ResolvedConfig:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)

    def __repr__(self):
        """The settings with every private key, secret and password replaced."""
        from wsfed_caep.token_cache import redact
        return f"ResolvedConfig({redact(dict(self.__dict__))!r})"

    __str__ = __repr__

    def ssf_tls_client(self) -> tuple[str, str] | None:
        """The PEM chain (leaf first) and private key the receiver authenticates with.

        ``ssf.clientCertificate`` and ``ssf.clientKey`` when set, else this
        relying party's own pair. None when there is neither.
        """
        cert = getattr(self, "ssf_client_certificate", None)
        key = getattr(self, "ssf_client_key", None)
        if cert and key:
            return cert, key
        certificate = getattr(self, "certificate", None)
        private_key = getattr(self, "private_key", None)
        if certificate is None or private_key is None:
            return None
        try:
            cert_pem = certificate.public_bytes(serialization.Encoding.PEM).decode()
            key_pem = private_key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            ).decode()
        except Exception as err:
            raise WsFedError("config", "the relying party's key pair cannot be encoded", err) from err
        return cert_pem, key_pem


def _pem(value: str) -> bool:
    return "-----BEGIN " in value


def _material(value: str, base_dir: str, what: str) -> str:
    if value.startswith("env:"):
        name = value[4:]
        if not os.environ.get(name):
            raise WsFedError("config", f"{what} environment variable {name} is not set")
        value = os.environ[name]
    if value.startswith("file:"):
        value = value[5:]
    if _pem(value):
        return value
    path = value if os.path.isabs(value) else str(Path(base_dir) / value)
    try:
        return Path(path).read_text(encoding="utf-8")
    except OSError as err:
        raise WsFedError("config", f"{what} is neither a PEM nor a readable file ({path})", err) from err


def _absolute_url(value, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise WsFedError("config", f"{what} is required")
    try:
        parsed = urlparse(value)
        if parsed.scheme not in ("https", "http") or not parsed.netloc:
            raise ValueError("not http(s)")
    except Exception:
        raise WsFedError("config", f"{what} must be an absolute http(s) URL, not {value}") from None
    return value


def _flag(value, default: bool, what: str) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise WsFedError("config", f"{what} must be true or false")
    return value


def _number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def client_identity_problem(cert: str, key: str) -> str | None:
    """Why ``cert`` (a PEM chain, leaf first) and ``key`` cannot be a TLS client identity.

    None when they can. The same check the first connection would make, at
    configuration time.
    """
    try:
        if "-----BEGIN CERTIFICATE-----" not in (cert or ""):
            return "the certificate holds no CERTIFICATE block"
        chain = list(x509.load_pem_x509_certificates(cert.encode()))
        if not chain:
            return "the certificate holds no CERTIFICATE block"
        private_key = serialization.load_pem_private_key(key.encode(), password=None)
        if not _key_matches(private_key, chain[0]):
            return "the private key does not match the certificate"
        return None
    except Exception as err:
        message = str(err).strip()
        return message or "the client key cannot be read"


def _key_matches(key, certificate) -> bool:
    try:
        public = certificate.public_key()
        if isinstance(key, rsa.RSAPrivateKey):
            signature = key.sign(b"wsfed-tls-client", padding.PKCS1v15(), hashes.SHA256())
            public.verify(signature, b"wsfed-tls-client", padding.PKCS1v15(), hashes.SHA256())
            return True
        if isinstance(key, ec.EllipticCurvePrivateKey):
            signature = key.sign(b"wsfed-tls-client", ec.ECDSA(hashes.SHA256()))
            public.verify(signature, b"wsfed-tls-client", ec.ECDSA(hashes.SHA256()))
            return True
        return key.public_key().public_numbers() == public.public_numbers()
    except (InvalidSignature, Exception):
        return False


def _ssf_text(ssf: dict, name: str) -> str | None:
    if name not in ssf or ssf.get(name) is None:
        return None
    text = ssf.get(name)
    if not isinstance(text, str) or not text.strip():
        raise WsFedError("config", f"ssf.{name} must be a PEM or a file path")
    return text.strip()


def _assertion_key_path(key: str, base: str) -> str:
    """``file:`` dropped. A relative path is taken from the configuration's directory.

    The PEP reads the file. A PEM and an absolute path are left as they are.
    """
    path = key[5:] if key.startswith("file:") else key
    if not path or "-----BEGIN " in path or os.path.isabs(path):
        return path
    return str(Path(base) / path)


def _idp_metadata(value: str, base_dir: str) -> str:
    value = value.strip()
    if value.startswith("env:"):
        name = value[4:]
        if not os.environ.get(name):
            raise WsFedError("config", f"idpMetadata environment variable {name} is not set")
        value = os.environ[name].strip()
    if value.startswith("file:"):
        value = value[5:]
    if value.startswith("http://") or value.startswith("https://") or value.startswith("<"):
        return value
    return value if os.path.isabs(value) else str(Path(base_dir) / value)


def resolve_config(config: dict, base_dir: str | None = None) -> ResolvedConfig:
    if not isinstance(config, dict):
        raise WsFedError("config", "the configuration must be an object")
    base = base_dir or os.getcwd()
    realm = config.get("realm")
    if not isinstance(realm, str) or not realm.strip():
        raise WsFedError("config", "realm is required")
    reply_url = _absolute_url(config.get("replyUrl"), "replyUrl")
    raw_metadata = config.get("idpMetadata")
    if not isinstance(raw_metadata, str) or not raw_metadata.strip():
        raise WsFedError("config", "idpMetadata is required")
    skew = 60 if config.get("clockSkewSeconds") is None else config.get("clockSkewSeconds")
    if not _number(skew) or skew < 0 or skew > 600 or skew != skew:
        raise WsFedError("config", "clockSkewSeconds must be a number from 0 to 600")
    signals = _flag(config.get("signals") if "signals" in config else None, True, "signals")
    # A missing key and an explicit JSON null are both the default. A non-boolean is an error.
    if "signals" in config:
        signals = _flag(config.get("signals"), True, "signals")
    out = ResolvedConfig(
        realm=realm,
        reply_url=reply_url,
        idp_metadata=_idp_metadata(raw_metadata, base),
        clock_skew_ms=int(skew * 1000) if isinstance(skew, float) and not isinstance(skew, int) else int(skew) * 1000,
        want_assertions_encrypted=_flag(config.get("wantAssertionsEncrypted") if "wantAssertionsEncrypted" in config else None, False, "wantAssertionsEncrypted"),
        allow_unsolicited=_flag(config.get("allowUnsolicited") if "allowUnsolicited" in config else None, False, "allowUnsolicited"),
        request_token_type=_flag(config.get("requestTokenType") if "requestTokenType" in config else None, True, "requestTokenType"),
    )
    if "wantAssertionsEncrypted" in config:
        out.want_assertions_encrypted = _flag(config.get("wantAssertionsEncrypted"), False, "wantAssertionsEncrypted")
    if "allowUnsolicited" in config:
        out.allow_unsolicited = _flag(config.get("allowUnsolicited"), False, "allowUnsolicited")
    if "requestTokenType" in config:
        out.request_token_type = _flag(config.get("requestTokenType"), True, "requestTokenType")
    if not signals:
        out.signals = False
    has_key = config.get("privateKey") is not None
    has_cert = config.get("certificate") is not None
    if has_key != has_cert:
        raise WsFedError("config", "privateKey and certificate go together: give both or neither")
    if has_key and has_cert:
        try:
            key_pem = _material(config["privateKey"], base, "privateKey")
            certificate = x509.load_pem_x509_certificate(_material(config["certificate"], base, "certificate").encode())
        except WsFedError:
            raise
        except Exception as err:
            raise WsFedError("config", f"the private key or certificate cannot be read: {err}", err) from err
        decryption_key = load_decryption_key(key_pem, certificate)
        out.decryption_key = decryption_key
        # RSA and EC keys also serve as the receiver's TLS client key; an ML-KEM key cannot.
        out.private_key = decryption_key.key if decryption_key.tls_capable else None
        out.certificate = certificate
    else:
        out.decryption_key = None
    out.allow_cbc_encryption = _flag(config.get("allowCbcEncryption") if "allowCbcEncryption" in config else None, False, "allowCbcEncryption")
    if not has_key and out.want_assertions_encrypted:
        raise WsFedError("config", "wantAssertionsEncrypted needs privateKey and certificate: the assertion is encrypted to them")
    if config.get("idpCa"):
        out.idp_ca = _material(config["idpCa"], base, "idpCa")
    if config.get("idpEntityId"):
        out.idp_entity_id = config["idpEntityId"]
    ssf = config.get("ssf")
    if isinstance(ssf, dict):
        cert = _ssf_text(ssf, "clientCertificate")
        key = _ssf_text(ssf, "clientKey")
        if cert is not None or key is not None:
            if cert is None or key is None:
                raise WsFedError("config", "ssf.clientCertificate and ssf.clientKey go together: give both or neither")
            cert_pem = _material(cert, base, "ssf.clientCertificate")
            key_pem = _material(key, base, "ssf.clientKey")
            problem = client_identity_problem(cert_pem, key_pem)
            if problem is not None:
                raise WsFedError("config", f"ssf.clientCertificate and ssf.clientKey are not a TLS client identity: {problem}")
            out.ssf_client_certificate = cert_pem
            out.ssf_client_key = key_pem
    if "pep" in config and config.get("pep") is not None:
        raw = config.get("pep")
        if not isinstance(raw, dict):
            raise WsFedError("config", "pep must be an object")
        # Refused at load when the optional package is missing, as Rust
        # refuses a pep section in a build without its pep feature.
        from wsfed_caep.pep import iya

        iya()
        section = dict(raw)
        assertion_key = section.get("assertionKey")
        if isinstance(assertion_key, str):
            section["assertionKey"] = _assertion_key_path(assertion_key, base)
        out.pep = section
    return out


def read_config_file(path: str, overrides: dict | None = None) -> ResolvedConfig:
    overrides = overrides or {}
    try:
        parsed = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as err:
        raise WsFedError("config", f"{path} cannot be read as JSON: {err}", err) from err
    defined = {key: value for key, value in overrides.items() if value is not None}
    merged = {**parsed, **defined}
    return resolve_config(merged, str(Path(path).resolve().parent))
