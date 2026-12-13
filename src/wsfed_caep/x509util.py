# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""A self-signed certificate for the relying party's key. WS-Federation uses it as a public-key container."""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def _length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = []
    value = n
    while value > 0:
        raw.append(value & 0xFF)
        value >>= 8
    raw.reverse()
    return bytes([0x80 | len(raw), *raw])


def _tlv(tag: int, *content: bytes) -> bytes:
    body = b"".join(content)
    return bytes([tag]) + _length(len(body)) + body


def _seq(*content: bytes) -> bytes:
    return _tlv(0x30, *content)


def _set(*content: bytes) -> bytes:
    return _tlv(0x31, *content)


def _oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    out = [parts[0] * 40 + parts[1]]
    for number in parts[2:]:
        chunk = [number & 0x7F]
        value = number >> 7
        while value > 0:
            chunk.append((value & 0x7F) | 0x80)
            value >>= 7
        chunk.reverse()
        out.extend(chunk)
    return _tlv(0x06, bytes(out))


def _time(moment: datetime) -> bytes:
    moment = moment.astimezone(timezone.utc)
    iso = moment.strftime("%Y%m%d%H%M%S") + "Z"
    if moment.year < 2050:
        return _tlv(0x17, iso[2:].encode("ascii"))
    return _tlv(0x18, iso.encode("ascii"))


def _header(spki: bytes, at: int) -> tuple[int, int]:
    first = spki[at + 1]
    if first < 0x80:
        return at + 2, at + 2 + first
    count = first & 0x7F
    length = 0
    for i in range(count):
        length = length * 256 + spki[at + 2 + i]
    return at + 2 + count, at + 2 + count + length


def _subject_public_key_bits(spki: bytes) -> bytes:
    body, end = _header(spki, 0)
    _alg_body, alg_end = _header(spki, body)
    bits_body, bits_end = _header(spki, alg_end)
    return spki[bits_body + 1 : bits_end]


def _rdn(oid: str, value: str) -> bytes:
    return _set(_seq(_oid(oid), _tlv(0x0C, value.encode("utf-8"))))


def _name(common_name: str, unit: str = "") -> bytes:
    """One or two RDNs: ``OU=<unit>`` (when given) then ``CN=<common_name>``."""
    if not unit:
        return _seq(_rdn("2.5.4.3", common_name))
    return _seq(_rdn("2.5.4.11", unit), _rdn("2.5.4.3", common_name))


def _clip(value: str) -> str:
    """At most 64 characters, RFC 5280's upper bound for CN and OU."""
    return value[:64]


_SHA256_RSA = _seq(_oid("1.2.840.113549.1.1.11"), bytes([0x05, 0x00]))


@dataclass
class KeyPair:
    private_key_pem: str
    certificate_pem: str
    certificate: x509.Certificate


def create_self_signed_key_pair(common_name: str, days: int = 1095, bits: int = 3072,
                                unit: str = "", uri: str = "") -> KeyPair:
    """RSA key and a self-signed certificate: digitalSignature and keyEncipherment, not a CA.

    The subject is ``CN=<common_name>, OU=<unit>`` (each cut at 64
    characters), and ``uri`` (the relying party's realm) is a subjectAltName
    URI, as Rust's library names it.
    """
    common_name = _clip(common_name)
    unit = _clip(unit or "")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    public_key = private_key.public_key()
    serial = bytearray(os.urandom(16))
    serial[0] &= 0x7F
    if serial[0] == 0:
        serial[0] = 1
    not_before = datetime.now(timezone.utc) - timedelta(seconds=60)
    not_after = not_before + timedelta(days=days)
    spki = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    key_id = hashlib.sha1(_subject_public_key_bits(spki)).digest()
    extensions = _tlv(
        0xA3,
        _seq(
            _seq(_oid("2.5.29.14"), _tlv(0x04, _tlv(0x04, key_id))),
            _seq(_oid("2.5.29.35"), _tlv(0x04, _seq(_tlv(0x80, key_id)))),
            _seq(_oid("2.5.29.19"), _tlv(0x01, bytes([0xFF])), _tlv(0x04, _seq())),
            _seq(_oid("2.5.29.15"), _tlv(0x01, bytes([0xFF])), _tlv(0x04, _tlv(0x03, bytes([0x05, 0xA0])))),
            *([_seq(_oid("2.5.29.17"), _tlv(0x04, _seq(_tlv(0x86, uri.encode("ascii")))))] if uri else []),
        ),
    )
    tbs = _seq(
        _tlv(0xA0, _tlv(0x02, bytes([0x02]))),
        _tlv(0x02, bytes(serial)),
        _SHA256_RSA,
        _name(common_name, unit),
        _seq(_time(not_before), _time(not_after)),
        _name(common_name, unit),
        spki,
        extensions,
    )
    signature = private_key.sign(tbs, padding.PKCS1v15(), hashes.SHA256())
    der = _seq(tbs, _SHA256_RSA, _tlv(0x03, bytes([0]) + signature))
    b64 = _b64_lines(der)
    certificate_pem = f"-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n"
    certificate = x509.load_pem_x509_certificate(certificate_pem.encode())
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    return KeyPair(private_pem, certificate_pem, certificate)


def _b64_lines(data: bytes) -> str:
    import base64

    raw = base64.b64encode(data).decode("ascii")
    return "\n".join(raw[i : i + 64] for i in range(0, len(raw), 64))


KEY_ALGS = ("rsa", "ec-p256", "ec-p384", "ec-p521", "ml-kem-512", "ml-kem-768", "ml-kem-1024")
_MLKEM_OIDS = {"ml-kem-512": "2.16.840.1.101.3.4.4.1", "ml-kem-768": "2.16.840.1.101.3.4.4.2",
               "ml-kem-1024": "2.16.840.1.101.3.4.4.3"}
_ECDSA_SHA = {"ec-p256": ("1.2.840.10045.4.3.2", hashes.SHA256), "ec-p384": ("1.2.840.10045.4.3.3", hashes.SHA384),
              "ec-p521": ("1.2.840.10045.4.3.4", hashes.SHA512)}


def create_key_pair(alg: str, common_name: str, days: int = 1095, bits: int = 3072,
                    unit: str = "", uri: str = "") -> KeyPair:
    """A decryption key of ``alg`` (KEY_ALGS) and a certificate for it.

    RSA: create_self_signed_key_pair. EC: self-signed with ECDSA, keyUsage digitalSignature and
    keyAgreement (ECDH-ES). ML-KEM (RFC 9935): a KEM key cannot sign, so a one-off ML-DSA-65 key
    named ``CN=<common_name> issuer`` signs the certificate (keyUsage keyEncipherment) and is
    discarded; the certificate is a public-key container. The private key is PKCS#8 with the
    64-octet seed (seed-only form).
    """
    from cryptography.hazmat.primitives.asymmetric import ec, mldsa

    from wsfed_caep.pqkem import MlKemKey

    if alg == "rsa":
        return create_self_signed_key_pair(common_name, days, bits, unit, uri)
    if alg not in KEY_ALGS:
        raise ValueError(f"the key algorithm must be one of {', '.join(KEY_ALGS)}")
    common_name = _clip(common_name)
    unit = _clip(unit or "")
    subject = _name(common_name, unit)
    if alg.startswith("ec-"):
        curve = {"ec-p256": ec.SECP256R1, "ec-p384": ec.SECP384R1, "ec-p521": ec.SECP521R1}[alg]()
        key = ec.generate_private_key(curve)
        spki = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        oid, digest = _ECDSA_SHA[alg]
        sig_alg = _seq(_oid(oid))
        issuer = subject
        usage = bytes([0x03, 0x88])  # digitalSignature, keyAgreement
        sign = lambda tbs: key.sign(tbs, ec.ECDSA(digest()))  # noqa: E731
        private_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()).decode()
    else:
        seed = os.urandom(64)
        raw = MlKemKey(alg.upper(), seed).public
        spki = _seq(_seq(_oid(_MLKEM_OIDS[alg])), _tlv(0x03, bytes([0]) + raw))
        issuer_key = mldsa.MLDSA65PrivateKey.generate()
        sig_alg = _seq(_oid("2.16.840.1.101.3.4.3.18"))
        issuer = _name(_clip(common_name[:57] + " issuer"), unit)
        usage = bytes([0x05, 0x20])  # keyEncipherment
        sign = issuer_key.sign
        private = _seq(_tlv(0x02, bytes([0])), _seq(_oid(_MLKEM_OIDS[alg])), _tlv(0x04, _tlv(0x80, seed)))
        private_pem = f"-----BEGIN PRIVATE KEY-----\n{_b64_lines(private)}\n-----END PRIVATE KEY-----\n"
    serial = bytearray(os.urandom(16))
    serial[0] = (serial[0] & 0x7F) or 1
    not_before = datetime.now(timezone.utc) - timedelta(seconds=60)
    key_id = hashlib.sha1(_subject_public_key_bits(spki)).digest()
    extensions = _tlv(0xA3, _seq(
        _seq(_oid("2.5.29.14"), _tlv(0x04, _tlv(0x04, key_id))),
        _seq(_oid("2.5.29.19"), _tlv(0x01, bytes([0xFF])), _tlv(0x04, _seq())),
        _seq(_oid("2.5.29.15"), _tlv(0x01, bytes([0xFF])), _tlv(0x04, _tlv(0x03, usage))),
        *([_seq(_oid("2.5.29.17"), _tlv(0x04, _seq(_tlv(0x86, uri.encode("ascii")))))] if uri else []),
    ))
    tbs = _seq(_tlv(0xA0, _tlv(0x02, bytes([0x02]))), _tlv(0x02, bytes(serial)), sig_alg, issuer,
               _seq(_time(not_before), _time(not_before + timedelta(days=days))), subject, spki, extensions)
    der = _seq(tbs, sig_alg, _tlv(0x03, bytes([0]) + sign(tbs)))
    certificate_pem = f"-----BEGIN CERTIFICATE-----\n{_b64_lines(der)}\n-----END CERTIFICATE-----\n"
    return KeyPair(private_pem, certificate_pem, x509.load_pem_x509_certificate(certificate_pem.encode()))
