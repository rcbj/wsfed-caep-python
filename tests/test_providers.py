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
        model = JWSRegistry.algorithms[alg]
        if who == providers.STANDARD:
            assert not isinstance(model, jose._IyaAlgorithm), alg
        else:
            assert isinstance(model, jose._IyaAlgorithm), f"{alg} is registered by joserfc itself now: flip its row"
    signxml_methods = {method.value for method in SignatureMethod}
    for uri, who in providers.XML_SIGNATURE.items():
        assert (uri in signxml_methods) is (who == providers.STANDARD), f"{uri}: signxml support changed, flip its row"


def test_joserfc_iya_algorithms_are_registered_once_at_import():
    from joserfc.jws import JWSRegistry

    before = {name: id(model) for name, model in JWSRegistry.algorithms.items()}
    jose._register_iya_algorithms()
    assert {name: id(model) for name, model in JWSRegistry.algorithms.items()} == before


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
