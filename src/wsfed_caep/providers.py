# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The one algorithm table: which provider verifies or decrypts each algorithm.

``standard`` is a maintained library: joserfc for the Security Event Token JWS, signxml for XML
Signature, python-xmlsec for XML Encryption. ``iya`` is this library's own code, kept for what those
libraries do not support yet (post-quantum, composite, and the classic gaps named in ``IYA_PENDING``).
This is the only place a provider is chosen. Moving an algorithm to its library later is one edit
here: flip the row, delete its ``IYA_PENDING`` entry, and the vectors in tests/fixtures must still
pass (``tests/test_providers.py`` holds both).

The policy above both providers (which algorithms are accepted at all, key sizes, curves, the
anti-wrapping checks, the one decryption error) is in ``ssf/jws.py``, ``signature.py`` and
``encryption.py``, and does not depend on the provider.
"""

from __future__ import annotations

STANDARD = "standard"
IYA = "iya"

_XMLDSIG_MORE = "http://www.w3.org/2001/04/xmldsig-more#"
_PQ = "http://www.w3.org/2026/08/xmldsig-more#"
_XENC = "http://www.w3.org/2001/04/xmlenc#"
_XENC11 = "http://www.w3.org/2009/xmlenc11#"

# JWS alg of a Security Event Token -> provider.
JWS = {
    "RS256": STANDARD, "RS384": STANDARD, "RS512": STANDARD,
    "PS256": STANDARD, "PS384": STANDARD, "PS512": STANDARD,
    "ES256": STANDARD, "ES384": STANDARD, "ES512": STANDARD, "ES256K": STANDARD,
    "EdDSA": STANDARD, "Ed25519": STANDARD,
    "ML-DSA-44": IYA, "ML-DSA-65": IYA, "ML-DSA-87": IYA,
    "SLH-DSA-SHA2-128s": IYA, "SLH-DSA-SHAKE-128s": IYA,
    "ML-DSA-44-ES256": IYA, "ML-DSA-65-ES256": IYA, "ML-DSA-65-ES384": IYA, "ML-DSA-87-ES384": IYA,
    "ML-DSA-44-Ed25519": IYA, "ML-DSA-65-Ed25519": IYA, "ML-DSA-87-Ed448": IYA,
}

# XML Signature SignatureMethod URI -> provider.
XML_SIGNATURE = {
    _XMLDSIG_MORE + "rsa-sha256": STANDARD,
    _XMLDSIG_MORE + "rsa-sha384": STANDARD,
    _XMLDSIG_MORE + "rsa-sha512": STANDARD,
    _XMLDSIG_MORE + "ecdsa-sha256": STANDARD,
    _XMLDSIG_MORE + "ecdsa-sha384": STANDARD,
    _PQ + "ml-dsa-44": STANDARD,
    _PQ + "ml-dsa-65": STANDARD,
    _PQ + "ml-dsa-87": STANDARD,
    _PQ + "slh-dsa-sha2-128s": IYA,
}

# XML Encryption key management (the EncryptedKey's EncryptionMethod) -> provider. The kw-aes URIs
# are reached only through ECDH-ES key agreement: this library unwraps no pre-shared key.
XML_KEY_MANAGEMENT = {
    _XENC11 + "rsa-oaep": STANDARD,
    _XENC + "rsa-oaep-mgf1p": STANDARD,
    _XENC + "kw-aes128": IYA,
    _XENC + "kw-aes192": IYA,
    _XENC + "kw-aes256": IYA,
    _PQ + "ml-kem-512": IYA,
    _PQ + "ml-kem-768": IYA,
    _PQ + "ml-kem-1024": IYA,
}

# XML Encryption content (the EncryptedData's EncryptionMethod) -> provider.
XML_CONTENT = {
    _XENC11 + "aes128-gcm": STANDARD,
    _XENC11 + "aes192-gcm": STANDARD,
    _XENC11 + "aes256-gcm": STANDARD,
    _XENC + "aes128-cbc": STANDARD,
    _XENC + "aes192-cbc": STANDARD,
    _XENC + "aes256-cbc": STANDARD,
}

TABLES = {
    "jws": JWS,
    "xml-signature": XML_SIGNATURE,
    "xml-key-management": XML_KEY_MANAGEMENT,
    "xml-content": XML_CONTENT,
}

_JOSERFC_PQ = ("joserfc: no release supports it (1.8.0 has neither the AKP key type nor any "
               "post-quantum JWS algorithm); expected in the first release that adds RFC 9964")
_JOSERFC_DRAFT = ("joserfc: no release supports it; a draft name (draft-ietf-jose-pq-composite-sigs), "
                  "expected only after the draft is an RFC and joserfc adds it")
_SIGNXML_SLH = ("signxml: no release supports it (5.6.1 has ML-DSA but no SLH-DSA SignatureMethod); "
                "expected in the first release that adds the draft-eastlake slh-dsa URIs")
_XMLSEC_ECDH = ("python-xmlsec: 1.3.18 (xmlsec1 1.3.13) cannot decrypt the iya-sts ECDH-ES vector: it does "
                "not read the originator's ds:KeyValue/dsig11:ECKeyValue and caps EncryptedKey nesting at "
                "one level; expected once a release decrypts tests/fixtures/outbound/xmlenc/enc-ec-p256*")
_XMLSEC_MLKEM = ("python-xmlsec: no release supports ML-KEM (xmlsec1 1.3.13 has no post-quantum key "
                 "transport); expected in the first release whose xmlsec1 adds the draft-eastlake ml-kem URIs")

# Every iya row, and the library release expected to let it move to standard.
IYA_PENDING = {
    ("jws", "ML-DSA-44"): _JOSERFC_PQ,
    ("jws", "ML-DSA-65"): _JOSERFC_PQ,
    ("jws", "ML-DSA-87"): _JOSERFC_PQ,
    ("jws", "SLH-DSA-SHA2-128s"): _JOSERFC_DRAFT,
    ("jws", "SLH-DSA-SHAKE-128s"): _JOSERFC_DRAFT,
    ("jws", "ML-DSA-44-ES256"): _JOSERFC_DRAFT,
    ("jws", "ML-DSA-65-ES256"): _JOSERFC_DRAFT,
    ("jws", "ML-DSA-65-ES384"): _JOSERFC_DRAFT,
    ("jws", "ML-DSA-87-ES384"): _JOSERFC_DRAFT,
    ("jws", "ML-DSA-44-Ed25519"): _JOSERFC_DRAFT,
    ("jws", "ML-DSA-65-Ed25519"): _JOSERFC_DRAFT,
    ("jws", "ML-DSA-87-Ed448"): _JOSERFC_DRAFT,
    ("xml-signature", _PQ + "slh-dsa-sha2-128s"): _SIGNXML_SLH,
    ("xml-key-management", _XENC + "kw-aes128"): _XMLSEC_ECDH,
    ("xml-key-management", _XENC + "kw-aes192"): _XMLSEC_ECDH,
    ("xml-key-management", _XENC + "kw-aes256"): _XMLSEC_ECDH,
    ("xml-key-management", _PQ + "ml-kem-512"): _XMLSEC_MLKEM,
    ("xml-key-management", _PQ + "ml-kem-768"): _XMLSEC_MLKEM,
    ("xml-key-management", _PQ + "ml-kem-1024"): _XMLSEC_MLKEM,
}


def provider(table: str, algorithm: str) -> str | None:
    """The provider of ``algorithm`` in ``table``, or None when the algorithm is not accepted at all."""
    return TABLES[table].get(algorithm)
