# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The algorithm table (src/wsfed_caep/providers.py) and the two providers behind it.

* Every accepted algorithm has exactly one row, and every row is an accepted algorithm.
* Every ``iya`` row names the library release expected to let it move (the migration checklist),
  and no ``standard`` row has such an entry.
* A ``standard`` row is one its library supports; an ``iya`` row is one it still does not, so this
  test fails the day a pinned library adds it, which is the signal to flip the row.
* The vectors really go through the provider the table names.
* Standard and iya verifications and decryptions, started together on a barrier, all succeed.
"""

from __future__ import annotations

import json
import sys
import threading
from pathlib import Path

import pytest
from cryptography import x509
from lxml import etree

from wsfed_caep import providers, xmldsig
from wsfed_caep.deckeys import load_decryption_key
from wsfed_caep.encryption import CBC_CIPHERS, GCM_CIPHERS, KEY_WRAPS, MLKEM_METHODS, OAEP, OAEP_MGF1P, decrypt_element
from wsfed_caep.sigalgs import JWS_ALGS, XML_SIGNATURE_METHODS
from wsfed_caep.signature import verify_signed
from wsfed_caep.ssf import jose
from wsfed_caep.ssf.jws import verify_compact_jws
from wsfed_caep.xmlutil import parse_xml

FIXTURES = Path(__file__).parent / "fixtures"
SIG = FIXTURES / "sig-interop"
ENC = FIXTURES / "outbound" / "xmlenc"
INDEX = json.loads((SIG / "index.json").read_text())["vectors"]


def _load(name: str) -> dict:
    return json.loads((SIG / name).read_text())


def test_every_accepted_algorithm_has_exactly_one_row():
    assert set(providers.JWS) == set(JWS_ALGS)
    assert set(providers.XML_SIGNATURE) == set(XML_SIGNATURE_METHODS)
    assert set(providers.XML_KEY_MANAGEMENT) == {OAEP, OAEP_MGF1P, *KEY_WRAPS, *MLKEM_METHODS}
    assert set(providers.XML_CONTENT) == {*GCM_CIPHERS, *CBC_CIPHERS}
    for table in providers.TABLES.values():
        assert set(table.values()) <= {providers.STANDARD, providers.IYA}


def test_every_iya_row_names_the_library_release_expected_to_add_it():
    iya = {(name, alg) for name, table in providers.TABLES.items() for alg, who in table.items() if who == providers.IYA}
    assert iya == set(providers.IYA_PENDING), "an iya row without a migration note, or a note for a standard row"
    for row, note in providers.IYA_PENDING.items():
        library = note.split(":", 1)[0]
        assert library in ("joserfc", "signxml", "python-xmlsec"), row
        assert "expected" in note, row


def test_the_standard_libraries_support_their_rows_and_not_yet_the_iya_rows():
    from joserfc.jws import JWSRegistry
    from signxml.algorithms import SignatureMethod

    for alg, who in providers.JWS.items():
        assert (alg in JWSRegistry.algorithms) is (who == providers.STANDARD), f"{alg}: joserfc support changed, flip its row"
    signxml_methods = {method.value for method in SignatureMethod}
    for uri, who in providers.XML_SIGNATURE.items():
        assert (uri in signxml_methods) is (who == providers.STANDARD), f"{uri}: signxml support changed, flip its row"


_JOSERFC_PROBE = """
import json, sys
from joserfc import jws
from joserfc.jwk import RSAKey
from joserfc.jws import JWSRegistry
key = RSAKey.import_key(open(sys.argv[1]).read())
token = jws.serialize_compact({"alg": "RS256"}, b"probe", key)
print(json.dumps({
    "algorithms": sorted(JWSRegistry.algorithms),
    "recommended": sorted(JWSRegistry.recommended),
    "security": JWSRegistry.guess_algorithm(key, JWSRegistry.Strategy.SECURITY).name,
    "recommended_pick": JWSRegistry.guess_algorithm(key, JWSRegistry.Strategy.RECOMMENDED).name,
    "decoded": jws.deserialize_compact(token, key).payload.decode(),
}))
"""


def test_importing_the_library_leaves_joserfc_as_it_is_for_everyone_else(tmp_path):
    """joserfc's class-level tables, guess_algorithm and a plain decode are the same with and without it."""
    import os
    import subprocess

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    pem = tmp_path / "probe.pem"
    pem.write_bytes(rsa.generate_private_key(65537, 2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    alone = subprocess.run([sys.executable, "-c", _JOSERFC_PROBE, str(pem)], capture_output=True, text=True, check=True)
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).parents[1] / "src")}
    with_library = subprocess.run([sys.executable, "-c", "import wsfed_caep.ssf.jws\n" + _JOSERFC_PROBE, str(pem)],
                                  capture_output=True, text=True, check=True, env=env)
    assert json.loads(with_library.stdout) == json.loads(alone.stdout)


def test_the_iya_algorithms_are_built_once_at_import():
    before = dict(jose._IYA_ALGORITHMS)
    vector = _load("jws/ML-DSA-65.json")
    verify_compact_jws(vector["token"], vector["jwks"]["keys"])
    assert all(jose._IYA_ALGORITHMS[name] is model for name, model in before.items())
    assert set(jose._IYA_ALGORITHMS) == {alg for alg, who in providers.JWS.items() if who == providers.IYA}


def test_eddsa_verifies_when_warnings_are_errors():
    import warnings

    with warnings.catch_warnings():  # this test runs on one thread
        warnings.simplefilter("error")
        for name in ("jws/EdDSA-ed25519.json", "jws/EdDSA-ed448.json", "jws/ES256.json", "jws/ML-DSA-44.json"):
            vector = _load(name)
            assert verify_compact_jws(vector["token"], vector["jwks"]["keys"])["payload"] == vector["payload"]


_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def _spare_bit_twin(value: str):
    """The same octets with a spare low bit of the last character set, or None if it has no spare bits."""
    if len(value) % 4 == 0:
        return None
    return value[:-1] + _ALPHABET[_ALPHABET.index(value[-1]) ^ 1]


def test_a_non_canonical_base64url_value_is_refused():
    from wsfed_caep.sigalgs import b64url_strict

    assert b64url_strict("QQ") == b"A"
    for bad in ("QR", "QUF", "Q", "QQ==", "QQ\n", "Q Q"):
        with pytest.raises(ValueError):
            b64url_strict(bad)


@pytest.mark.parametrize("name", ["jws/ES256.json", "jws/ML-DSA-65.json", "jws/SLH-DSA-SHA2-128s.json", "jws/ML-DSA-44-ES256-draft07.json"])
def test_a_set_segment_with_a_spare_bit_set_is_refused(name):
    from wsfed_caep.errors import WsFedError

    vector = _load(name)
    parts = vector["token"].split(".")
    tried = 0
    for index, what in enumerate(("header", "payload", "signature")):
        twin = _spare_bit_twin(parts[index])
        if twin is None:
            continue
        tried += 1
        altered = ".".join(parts[:index] + [twin] + parts[index + 1:])
        with pytest.raises(WsFedError, match=f"the SET's {what} is not base64url"):
            verify_compact_jws(altered, vector["jwks"]["keys"])
    assert tried, "no segment of this vector has spare bits"


@pytest.mark.parametrize("name,member", [("jws/ES256.json", "x"), ("jws/ES256.json", "y"),
                                         ("jws/EdDSA-ed25519.json", "x"), ("jws/ML-DSA-65.json", "pub"),
                                         ("jws/ML-DSA-44.json", "pub"),
                                         ("jws/ML-DSA-44-ES256-draft03.json", "pub")])
def test_a_jwk_member_with_a_spare_bit_set_is_refused(name, member):
    from wsfed_caep.errors import WsFedError

    vector = _load(name)
    keys = [dict(key) for key in vector["jwks"]["keys"]]
    changed = 0
    for key in keys:
        twin = _spare_bit_twin(key.get(member, ""))
        if twin:
            key[member] = twin
            changed += 1
    assert changed, "no key member with spare bits"
    with pytest.raises(WsFedError, match="cannot be read"):
        verify_compact_jws(vector["token"], keys)


@pytest.mark.parametrize("crit", [None, [], ["exp"]])
def test_any_crit_member_is_refused_before_joserfc(crit, monkeypatch):
    import base64

    from wsfed_caep.errors import WsFedError

    seen = _spy(monkeypatch, jose.PROVIDERS, "load")
    vector = _load("jws/RS256.json")
    head, body, sig = vector["token"].split(".")
    header = json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))
    header["crit"] = crit
    head = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=").decode()
    with pytest.raises(WsFedError, match="crit member"):
        verify_compact_jws(f"{head}.{body}.{sig}", vector["jwks"]["keys"])
    assert seen == []


def test_an_oversized_set_is_refused_with_its_own_message():
    from wsfed_caep.errors import WsFedError

    vector = _load("jws/RS256.json")
    head, body, sig = vector["token"].split(".")
    for index, limit in ((0, jose.MAX_HEADER), (1, jose.MAX_PAYLOAD), (2, jose.MAX_SIGNATURE)):
        parts = [head, body, sig]
        parts[index] = "A" * (limit + 4)
        with pytest.raises(WsFedError, match="the SET is larger than this receiver accepts"):
            verify_compact_jws(".".join(parts), vector["jwks"]["keys"])


def test_a_library_exception_is_never_shown_to_the_caller(monkeypatch):
    from wsfed_caep.errors import WsFedError

    def broken(_jwk, _alg):
        raise AttributeError("library internals: secret detail")

    monkeypatch.setattr(jose.PROVIDERS[providers.STANDARD], "load", broken)
    vector = _load("jws/RS256.json")
    with pytest.raises(WsFedError) as caught:
        verify_compact_jws(vector["token"], vector["jwks"]["keys"])
    assert "secret detail" not in str(caught.value) and "cannot be read" in str(caught.value)


def _mldsa_signed_assertion(context: bytes) -> tuple[str, x509.Certificate]:
    import datetime

    from cryptography.hazmat.primitives.asymmetric import mldsa
    from cryptography.x509.oid import NameOID
    from signxml import XMLSigner
    from signxml.algorithms import SignatureMethod

    key = mldsa.MLDSA65PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "context test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1)).sign(key, None))
    assertion = etree.fromstring(b'<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_ctx" '
                                 b'Version="2.0" IssueInstant="2026-12-29T00:00:00Z"><saml:Issuer>https://idp.test</saml:Issuer></saml:Assertion>')
    signer = XMLSigner(signature_algorithm=SignatureMethod.ML_DSA_65, c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#",
                       signature_context=context)
    signed = signer.sign(assertion, key=key, cert=[cert], reference_uri="_ctx")
    return etree.tostring(signed).decode(), cert


def test_ml_dsa_xml_signatures_require_the_empty_context():
    from wsfed_caep.errors import WsFedError

    text, cert = _mldsa_signed_assertion(b"")
    assert verify_signed(text, parse_xml(text), [cert], "the assertion")
    text, cert = _mldsa_signed_assertion(b"other-protocol")
    assert "SignatureContext" in text
    with pytest.raises(WsFedError, match="ML-DSA XML signatures require the empty context"):
        verify_signed(text, parse_xml(text), [cert], "the assertion")
    # Below the structural check, signxml is still held to the empty context.
    root = parse_xml(text)
    sig_el = root.find("{http://www.w3.org/2000/09/xmldsig#}Signature")
    method = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65"
    assert xmldsig.PROVIDERS[providers.STANDARD].verify(root, sig_el, method, [cert]) is None


def _spy(monkeypatch, table: dict, kind: str) -> list:
    seen: list = []
    for who, provider in table.items():
        original = getattr(provider, kind)

        def wrapped(*args, _who=who, _original=original, **kwargs):
            seen.append(_who)
            return _original(*args, **kwargs)

        monkeypatch.setattr(provider, kind, wrapped)
    return seen


@pytest.mark.parametrize("entry", [e for e in INDEX if e["expect"] == "valid" and e["kind"] == "jws" and not e["alg"].startswith("HS")], ids=lambda e: e["file"])
def test_each_jws_vector_is_verified_by_the_provider_the_table_names(entry, monkeypatch):
    seen = _spy(monkeypatch, jose.PROVIDERS, "load")
    vector = _load(entry["file"])
    verify_compact_jws(vector["token"], vector["jwks"]["keys"])
    assert seen and set(seen) == {providers.JWS[vector["alg"]]}


@pytest.mark.parametrize("entry", [e for e in INDEX if e["expect"] == "valid" and e["kind"] == "xml"], ids=lambda e: e["file"])
def test_each_xml_vector_is_verified_by_the_provider_the_table_names(entry, monkeypatch):
    seen = _spy(monkeypatch, xmldsig.PROVIDERS, "verify")
    vector = _load(entry["file"])
    text = vector.get("assertion_xml") or vector["response_xml"]
    cert = x509.load_pem_x509_certificate(vector["certificate_pem"].encode("ascii"))
    assert verify_signed(text, parse_xml(text), [cert], "the assertion")
    assert seen == [providers.XML_SIGNATURE[vector["method_uri"]]]


def test_an_xml_signature_is_never_verified_with_the_key_in_its_own_keyinfo():
    """The signature's KeyInfo names a certificate that is not configured; only the configured one counts."""
    vector = _load("xml/rsa-sha256.json")
    other = _load("xml/rsa-sha256--wrong-cert.json")
    text = vector["assertion_xml"]
    configured = x509.load_pem_x509_certificate(other["certificate_pem"].encode("ascii"))
    with pytest.raises(Exception, match="does not verify"):
        verify_signed(text, parse_xml(text), [configured], "the assertion")


def _decrypt_case(path: Path):
    vector = json.loads(path.read_text())
    key = load_decryption_key(vector["recipient_private_key_pem"],
                              x509.load_pem_x509_certificate(vector["recipient_certificate_pem"].encode()))
    return vector, key


def test_concurrency_standard_and_iya_rows_verify_and_decrypt_together():
    """Barrier-started threads mix joserfc, signxml and python-xmlsec rows with the iya ones."""
    jws_cases = [_load(f"jws/{name}.json") for name in ("RS256", "ES256", "EdDSA-ed448", "ML-DSA-65", "SLH-DSA-SHA2-128s", "ML-DSA-44-ES256-draft07")]
    xml_cases = [_load(f"xml/{name}.json") for name in ("rsa-sha256", "ecdsa-sha384", "ml-dsa-44", "slh-dsa-sha2-128s")]
    enc_cases = [_decrypt_case(ENC / f"{name}.json") for name in
                 ("enc-rsa__aes256-gcm__rsa-oaep", "enc-rsa__aes256-gcm__rsa-oaep-mgf1p", "enc-ec-p256__aes256-gcm", "ml-kem-768__aes256-gcm", "ml-kem-512__aes256-gcm")]
    work = []
    for vector in jws_cases:
        work.append(lambda v=vector: verify_compact_jws(v["token"], v["jwks"]["keys"])["payload"] == v["payload"])
    for vector in xml_cases:
        def xml(v=vector):
            text = v["assertion_xml"]
            cert = x509.load_pem_x509_certificate(v["certificate_pem"].encode("ascii"))
            return bool(verify_signed(text, parse_xml(text), [cert], "the assertion"))
        work.append(xml)
    for vector, key in enc_cases:
        work.append(lambda v=vector, k=key: decrypt_element(etree.fromstring(v["encrypted_xml"].encode()), k) == v["plaintext_xml"])

    threads = 3 * len(work)
    barrier = threading.Barrier(threads)
    results: list = [None] * threads
    errors: list = []

    def run(index: int) -> None:
        barrier.wait()
        try:
            for _ in range(4):
                if not work[index % len(work)]():
                    raise AssertionError(f"case {index % len(work)} gave a wrong answer")
            results[index] = True
        except Exception as error:  # noqa: BLE001 - a test collects every failure
            errors.append(error)

    before = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        workers = [threading.Thread(target=run, args=(i,)) for i in range(threads)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(120)
    finally:
        sys.setswitchinterval(before)
    assert not any(worker.is_alive() for worker in workers), "a raced thread did not finish"
    assert not errors, errors
    assert all(results)


def test_python_xmlsec_and_lxml_share_one_libxml2():
    """python-xmlsec refuses to load beside an lxml built on another libxml2; pyproject pins the pair."""
    from wsfed_caep import xmlenc

    xmlsec = xmlenc._xmlsec()
    assert xmlsec.get_libxml_version() == etree.LIBXML_VERSION
    assert xmlsec.get_libxml_compiled_version() == etree.LIBXML_COMPILED_VERSION


def test_text_after_a_signed_assertion_is_not_part_of_it():
    vector = _load("xml/rsa-sha256.json")
    wrapper = parse_xml("<w>" + vector["assertion_xml"] + "not part of the assertion</w>")
    assertion = wrapper[0]
    assert assertion.tail == "not part of the assertion"
    cert = x509.load_pem_x509_certificate(vector["certificate_pem"].encode("ascii"))
    assert verify_signed("", assertion, [cert], "the assertion")


@pytest.mark.parametrize("name", ["enc-rsa__aes256-gcm__rsa-oaep", "enc-rsa__aes256-gcm__rsa-oaep-mgf1p"])
def test_text_after_the_encrypted_key_or_data_is_not_part_of_them(name):
    vector, key = _decrypt_case(ENC / f"{name}.json")
    root = etree.fromstring(vector["encrypted_xml"].encode())
    xenc = "http://www.w3.org/2001/04/xmlenc#"
    root.find(f".//{{{xenc}}}EncryptedKey").tail = "after the key"
    root.find(f"{{{xenc}}}EncryptedData").tail = "after the data"
    assert decrypt_element(root, key) == vector["plaintext_xml"]


def test_the_iya_route_strips_comments_from_a_same_document_reference():
    """XMLDSig 4.4.3.3, as signxml does: WithComments keeps no comment of a "#id" reference."""
    root = parse_xml('<a ID="_x"><b>one<!-- dropped -->two</b><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/></a>')
    sig = root[1]
    transform = etree.fromstring(b'<ds:Transform xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#WithComments"/>')
    enveloped = etree.fromstring(b'<ds:Transform xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>')
    out = xmldsig._reference_c14n(root, sig, [enveloped, transform])
    assert out == b'<a ID="_x"><b>onetwo</b></a>'
