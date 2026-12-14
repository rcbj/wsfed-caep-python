# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""What the relying party decrypts (WS-Federation signs nothing).

* Every iya-sts XML Encryption vector in tests/fixtures/outbound/xmlenc decrypts; a wrong key and
  altered values fail with the one error; bad CBC padding fails with it too.
* ML-KEM-512/768/1024 (HKDF), ECDH-ES (ConcatKDF, kw-aes) and RSA-OAEP (digest and MGF1
  independent) end to end through handle_reply; CBC only with allowCbcEncryption.
* Metadata publishes the certificate with exactly the accepted methods; an EC key is withheld
  (rcbj/iya-sts#2710). generate-keys makes every key type; OpenSSL 3.5's ML-KEM keys are read.
* #61: an RSA privateKey under 2048 bits is refused.
"""

from __future__ import annotations

import base64
import json
import os
import re
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from lxml import etree

from wsfed_caep import RelyingParty, WsFedError
from wsfed_caep.cli import main as cli_main
from wsfed_caep.deckeys import DecryptionKey, load_decryption_key
from wsfed_caep.encryption import DECRYPT_FAILED, decrypt_element
from wsfed_caep.metadata import encryption_methods
from wsfed_caep.pqkem import MlKemKey
from wsfed_caep.x509util import KEY_ALGS, create_key_pair
from cryptography import x509
from stub_idp import REALM, REPLY, idp_metadata, signed_assertion, wresult
import xmlenc_encrypt

VECTORS = Path(__file__).parent / "fixtures" / "outbound" / "xmlenc"
FILES = sorted(VECTORS.glob("*.json"))
OPENSSL = Path(__file__).parent / "fixtures" / "outbound" / "openssl"
_PAIRS: dict = {}


def _pair(alg: str):
    if alg not in _PAIRS:
        _PAIRS[alg] = create_key_pair(alg, "rp.test", 30, 2048, REALM, REALM)
    return _PAIRS[alg]


def _config(alg: str = "rsa", extra: dict | None = None) -> dict:
    pair = _pair(alg)
    out = {"realm": REALM, "replyUrl": REPLY, "privateKey": pair.private_key_pem,
           "certificate": pair.certificate_pem, "idpMetadata": idp_metadata()}
    out.update(extra or {})
    return out


def _post(rp, result):
    return rp.handle_reply({"method": "POST", "url": "/wsfed",
                            "body": {"wa": "wsignin1.0", "wresult": result, "wctx": "id=_r"}}, "_r")


def _parse(xml: str):
    return etree.fromstring(xml.encode())


def _load(path):
    vector = json.loads(path.read_text())
    key = load_decryption_key(vector["recipient_private_key_pem"],
                              x509.load_pem_x509_certificate(vector["recipient_certificate_pem"].encode()))
    return vector, key


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.stem)
def test_every_iya_sts_xmlenc_vector_decrypts(path):
    vector, key = _load(path)
    assert decrypt_element(_parse(vector["encrypted_xml"]), key) == vector["plaintext_xml"]


def _other(key: DecryptionKey) -> DecryptionKey:
    if key.kind == "rsa":
        return DecryptionKey("rsa", rsa.generate_private_key(65537, 2048), None)
    if key.kind == "ec":
        return DecryptionKey("ec", ec.generate_private_key(key.key.curve), None)
    return DecryptionKey(key.kind, MlKemKey(key.kind, os.urandom(64)), None)


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.stem)
def test_a_wrong_key_or_altered_value_fails_with_the_one_error(path):
    vector, key = _load(path)
    with pytest.raises(WsFedError) as caught:
        decrypt_element(_parse(vector["encrypted_xml"]), _other(key))
    assert str(caught.value) == DECRYPT_FAILED
    for value in re.findall(r"<xenc:CipherValue>([^<]+)</xenc:CipherValue>", vector["encrypted_xml"]):
        raw = bytearray(base64.b64decode(value))
        raw[len(raw) // 2] ^= 1
        altered = vector["encrypted_xml"].replace(value, base64.b64encode(bytes(raw)).decode())
        with pytest.raises(WsFedError) as caught:
            decrypt_element(_parse(altered), key)
        assert str(caught.value) == DECRYPT_FAILED


def test_every_key_kind_has_a_vector():
    assert {_load(path)[1].kind for path in FILES} == {"rsa", "ec", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"}


@pytest.mark.parametrize("digest,mgf", [("sha256", "sha1"), ("sha1", "sha256"), ("sha512", "sha256"), ("sha384", "sha384"), ("sha256", None)])
def test_rsa_oaep_digest_and_mgf1_are_independent(digest, mgf):
    pair = _pair("rsa")
    key = load_decryption_key(pair.private_key_pem, pair.certificate)
    for mgf1p in (False, True):
        xml = xmlenc_encrypt.encrypt("<a>1</a>", pair.certificate, oaep_digest=digest, oaep_mgf=mgf, mgf1p=mgf1p)
        assert decrypt_element(_parse(xml), key) == "<a>1</a>"


def test_cbc_is_opt_in_and_its_padding_follows_xml_encryption():
    pair = _pair("rsa")
    key = load_decryption_key(pair.private_key_pem, pair.certificate)
    xml = xmlenc_encrypt.encrypt("<a>1</a>", pair.certificate, cipher="aes256-cbc", pad_octets=b"\x99\x01\x02\x03\x04\x05\x06\x07")
    with pytest.raises(WsFedError, match="refused unless allowCbcEncryption is on"):
        decrypt_element(_parse(xml), key)
    assert decrypt_element(_parse(xml), key, allow_cbc=True) == "<a>1</a>"
    value = re.findall(r"<xenc:CipherValue>([^<]+)</xenc:CipherValue>", xml)[-1]
    raw = bytearray(base64.b64decode(value))
    raw[-17] ^= 0x40  # the last plaintext octet (the pad length) goes out of range
    bad = xml.replace(value, base64.b64encode(bytes(raw)).decode())
    with pytest.raises(WsFedError) as caught:
        decrypt_element(_parse(bad), key, allow_cbc=True)
    assert str(caught.value) == DECRYPT_FAILED


@pytest.mark.parametrize("alg", [a for a in KEY_ALGS])
def test_an_encrypted_assertion_is_read_through_the_reply_url(alg):
    rp = RelyingParty.create(_config(alg, {"wantAssertionsEncrypted": True}))
    assert rp.config.decryption_key.kind in ("rsa", "ec", alg.upper())
    token = xmlenc_encrypt.encrypt(signed_assertion()["xml"], _pair(alg).certificate)
    who = _post(rp, wresult(token=token))
    assert who.name_id == "alice-1234" and who.encrypted is True


def _encryption_descriptor(xml: str):
    root = _parse(xml)
    md = "urn:oasis:names:tc:SAML:2.0:metadata"
    found = root.find(f".//{{{md}}}KeyDescriptor[@use='encryption']")
    if found is None:
        return None
    return [m.get("Algorithm") for m in found.findall(f"{{{md}}}EncryptionMethod")]


@pytest.mark.parametrize("alg", ["rsa", "ml-kem-768", "ec-p256"])
def test_metadata_lists_exactly_what_is_accepted(alg):
    for allow_cbc in (False, True):
        rp = RelyingParty.create(_config(alg, {"allowCbcEncryption": allow_cbc}))
        methods = _encryption_descriptor(rp.metadata())
        if alg == "ec-p256":  # rcbj/iya-sts#2710
            assert methods is None
            continue
        assert methods == encryption_methods(rp.config.decryption_key.kind, allow_cbc)
        assert any("cbc" in m for m in methods) is allow_cbc


def test_an_rsa_key_under_2048_bits_is_refused():
    from wsfed_caep.x509util import create_self_signed_key_pair

    small = create_self_signed_key_pair("rp.test", 30, 1024)
    with pytest.raises(WsFedError, match="1024 bits"):
        RelyingParty.create(_config("rsa", {"privateKey": small.private_key_pem, "certificate": small.certificate_pem}))


def test_an_ml_kem_key_is_not_a_tls_client_key():
    rp = RelyingParty.create(_config("ml-kem-1024"))
    assert rp.config.private_key is None
    assert rp.config.decryption_key.tls_capable is False


def test_generate_keys_and_openssl_keys(tmp_path):
    for alg in KEY_ALGS:
        key, cert = tmp_path / f"{alg}.key", tmp_path / f"{alg}.crt"
        cli_main(["generate-keys", "--key", str(key), "--cert", str(cert), "--alg", alg, "--realm", REALM], out=lambda _t: None)
        assert oct(key.stat().st_mode & 0o777) == "0o600"
        loaded = load_decryption_key(key.read_text(), x509.load_pem_x509_certificate(cert.read_bytes()))
        assert loaded.kind in ("rsa", "ec", alg.upper())
        made = xmlenc_encrypt.encrypt("<a>2</a>", loaded.certificate)
        assert decrypt_element(_parse(made), loaded) == "<a>2</a>"
    with pytest.raises(SystemExit, match="--alg must be one of"):
        cli_main(["generate-keys", "--key", str(tmp_path / "x.key"), "--cert", str(tmp_path / "x.crt"), "--alg", "ml-dsa-65"], out=lambda _t: None)
    # OpenSSL 3.5 (seed-and-expanded PKCS#8; certificate issued by an ML-DSA-65 key). Test keys only.
    loaded = load_decryption_key((OPENSSL / "enc.key").read_text(), x509.load_pem_x509_certificate((OPENSSL / "enc.crt").read_bytes()))
    assert loaded.kind == "ML-KEM-768"
    assert decrypt_element(_parse(xmlenc_encrypt.encrypt("<a>3</a>", loaded.certificate)), loaded) == "<a>3</a>"
