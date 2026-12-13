# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The relying party's XML decryption key: RSA (2048 bits or more), EC P-256/384/521, or
ML-KEM-512/768/1024 (RFC 9935: a PKCS#8 key holding the 64-octet seed, alone or with the
expanded key as OpenSSL 3.5 writes it, and a certificate whose SPKI is id-alg-ml-kem-*)."""

from __future__ import annotations

import base64
import re

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from wsfed_caep.errors import WsFedError
from wsfed_caep.pqkem import MlKemKey
from wsfed_caep.sigalgs import certificate_spki

MIN_RSA_BITS = 2048
MLKEM_OIDS = {"2.16.840.1.101.3.4.4.1": "ML-KEM-512", "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
              "2.16.840.1.101.3.4.4.3": "ML-KEM-1024"}
EC_CURVES = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}


class DecryptionKey:
    """``kind`` is ``rsa``, ``ec`` or ``ML-KEM-512/768/1024``; ``key`` the private key object."""

    def __init__(self, kind: str, key, certificate: x509.Certificate | None) -> None:
        self.kind = kind
        self.key = key
        self.certificate = certificate

    @property
    def curve(self) -> str | None:
        return EC_CURVES.get(self.key.curve.name) if self.kind == "ec" else None

    @property
    def tls_capable(self) -> bool:
        """RSA and EC keys can also be a TLS client key; an ML-KEM key cannot."""
        return self.kind in ("rsa", "ec")


def _read(data: bytes, at: int) -> tuple[int, bytes, int]:
    tag, first = data[at], data[at + 1]
    at += 2
    if first & 0x80:
        count = first & 0x7F
        length = int.from_bytes(data[at:at + count], "big")
        at += count
    else:
        length = first
    if at + length > len(data):
        raise ValueError("truncated DER")
    return tag, data[at:at + length], at + length


def _oid_text(raw: bytes) -> str:
    parts, value = [], 0
    for octet in raw:
        value = (value << 7) | (octet & 0x7F)
        if not octet & 0x80:
            parts.append(value)
            value = 0
    first = min(parts[0] // 40, 2)
    return ".".join(str(n) for n in [first, parts[0] - 40 * first, *parts[1:]])


def _pkcs8(der: bytes) -> tuple[str, bytes]:
    _tag, body, _ = _read(der, 0)
    _tag, _version, at = _read(body, 0)
    _tag, alg_id, at = _read(body, at)
    _tag, oid, _ = _read(alg_id, 0)
    tag, private, _ = _read(body, at)
    if tag != 0x04:
        raise ValueError("not PKCS#8")
    return _oid_text(oid), private


def mlkem_seed(private: bytes, name: str) -> bytes:
    """The 64-octet seed of an RFC 9935 private key: seed-only ([0]) or both (SEQUENCE {seed, expanded})."""
    tag, content, end = _read(private, 0)
    if end == len(private):
        if tag == 0x80 and len(content) == 64:
            return content
        if tag == 0x30:
            inner, seed, _ = _read(content, 0)
            if inner == 0x04 and len(seed) == 64:
                return seed
    raise ValueError(f"the {name} private key must carry its 64-octet seed (seed-only or seed and expanded key)")


def decryption_key_of(key) -> DecryptionKey:
    """Wrap a cryptography RSA or EC private key (or pass a DecryptionKey through)."""
    if isinstance(key, DecryptionKey):
        return key
    if isinstance(key, rsa.RSAPrivateKey):
        if key.key_size < MIN_RSA_BITS:
            raise WsFedError("config", f"privateKey is an RSA key of {key.key_size} bits; at least {MIN_RSA_BITS} are required")
        return DecryptionKey("rsa", key, None)
    if isinstance(key, ec.EllipticCurvePrivateKey):
        if key.curve.name not in EC_CURVES:
            raise WsFedError("config", f"privateKey's curve {key.curve.name} is not P-256, P-384 or P-521")
        return DecryptionKey("ec", key, None)
    raise WsFedError("config", f"privateKey is a {type(key).__name__}; an RSA, EC or ML-KEM key is required")


def load_decryption_key(key_pem: str, certificate: x509.Certificate) -> DecryptionKey:
    """An RSA, EC or ML-KEM decryption key from a PKCS#8 PEM, checked against its certificate."""
    match = re.search(r"-----BEGIN PRIVATE KEY-----([\s\S]*?)-----END PRIVATE KEY-----", key_pem)
    oid = private = None
    if match:
        try:
            oid, private = _pkcs8(base64.b64decode("".join(match.group(1).split())))
        except Exception:
            oid = None
    if oid in MLKEM_OIDS:
        name = MLKEM_OIDS[oid]
        cert_oid, raw, _absent = certificate_spki(certificate)
        if MLKEM_OIDS.get(cert_oid) != name:
            raise WsFedError("config", f"the certificate is not for the private key ({name})")
        try:
            return DecryptionKey(name, MlKemKey(name, mlkem_seed(private, name), raw), certificate)
        except ValueError as err:
            raise WsFedError("config", f"privateKey cannot be used: {err}", err) from err
    try:
        key = serialization.load_pem_private_key(key_pem.encode("utf-8"), password=None)
    except Exception as err:
        raise WsFedError("config", f"the private key or certificate cannot be read: {err}", err) from err
    wrapped = decryption_key_of(key)
    try:
        same = key.public_key().public_numbers() == certificate.public_key().public_numbers()
    except Exception:
        same = False
    if not same:
        raise WsFedError("config", "the certificate is not for the private key")
    wrapped.certificate = certificate
    return wrapped
