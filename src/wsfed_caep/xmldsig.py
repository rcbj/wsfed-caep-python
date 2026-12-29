# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The two XML Signature providers behind ``signature.verify_signed``: signxml (``standard``) and this
library's own code (``iya``, SLH-DSA only). ``providers.XML_SIGNATURE`` says which verifies which
SignatureMethod; the wrapper in ``signature.py`` has already checked the structure (one Reference, to
the element itself, the allowed methods, digests and transforms) and the certificate key policy.

Both return the canonical octets of the referenced element, the bytes the digest covers, and nothing
else is read afterwards. Both verify with the configured identity provider certificates only: the
signature's own ``KeyInfo`` is removed before signxml sees it, so nothing in the token chooses or
supplies the key.
"""

from __future__ import annotations

import base64
import hashlib

from cryptography import x509
from lxml import etree
from signxml import SignatureConfiguration, XMLVerifier
from signxml.algorithms import CanonicalizationMethod, DigestAlgorithm, SignatureMethod

from wsfed_caep import providers
from wsfed_caep.sigalgs import verify_xml_signature
from wsfed_caep.xmlutil import NS, attr, child, children

EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
EXC_C14N_COMMENTS = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
C14N = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
CANONICALIZATIONS = {EXC_C14N, EXC_C14N_COMMENTS, C14N}
ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
DIGESTS = {
    "http://www.w3.org/2001/04/xmlenc#sha256": "sha256",
    "http://www.w3.org/2001/04/xmldsig-more#sha384": "sha384",
    "http://www.w3.org/2001/04/xmlenc#sha512": "sha512",
}
_DIGESTLIB = {"sha256": hashlib.sha256, "sha384": hashlib.sha384, "sha512": hashlib.sha512}


class StandardXmlSignature:
    """signxml. One XMLVerifier per call (it keeps per-call state), never shared between threads."""

    name = providers.STANDARD

    def verify(self, el: etree._Element, sig_el: etree._Element, method: str, certs: list[x509.Certificate]) -> bytes | None:
        """The signed canonical octets when one of ``certs`` verifies the signature, else None."""
        doc = _detached_copy(el)
        signature = child(doc, NS["ds"], "Signature")
        key_info = child(signature, NS["ds"], "KeyInfo") if signature is not None else None
        if key_info is not None:
            signature.remove(key_info)
        for cert in certs:
            config = SignatureConfiguration(
                location="./",
                expect_references=1,
                signature_methods=frozenset({SignatureMethod(method)}),
                digest_algorithms=frozenset(DigestAlgorithm(uri) for uri in DIGESTS),
                # A Reference with no canonicalization Transform is inclusive C14N 1.0 (XMLDSig 4.4.3.2).
                default_reference_c14n_method=CanonicalizationMethod.CANONICAL_XML_1_0,
                # ML-DSA is pure with an empty context.
                signature_context=b"",
                # The certificate is pinned by configuration or metadata, which decides whether it is
                # trusted; its validity period has never been a reason to refuse, and is not now.
                verification_time=cert.not_valid_before_utc,
            )
            try:
                result = XMLVerifier().verify(doc, x509_cert=cert, expect_config=config)
            except Exception:
                continue
            if result.signed_xml is None or attr(result.signed_xml, "ID") != attr(el, "ID"):
                continue
            return result.signed_data
        return None


def _detached_copy(el: etree._Element) -> etree._Element:
    """The element as its own document, with the namespace declarations in scope where it stands."""
    parser = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False)
    # with_tail=False: text after the element is not part of it, and must not reach the parser.
    return etree.fromstring(etree.tostring(el, with_tail=False), parser)


class IyaXmlSignature:
    """This library's own XML Signature code, for the SignatureMethods signxml does not have."""

    name = providers.IYA

    def verify(self, el: etree._Element, sig_el: etree._Element, method: str, certs: list[x509.Certificate]) -> bytes | None:
        signed_info = child(sig_el, NS["ds"], "SignedInfo")
        ref = children(signed_info, NS["ds"], "Reference")[0]
        transforms = child(ref, NS["ds"], "Transforms")
        transform_els = children(transforms, NS["ds"], "Transform") if transforms is not None else []
        ref_c14n = _reference_c14n(el, sig_el, transform_els)
        digest_alg = _algorithm_of(ref, "DigestMethod")
        got = _DIGESTLIB[DIGESTS[digest_alg]](ref_c14n).digest()
        if got != _b64(child(ref, NS["ds"], "DigestValue")):
            return None
        c14n_method = child(signed_info, NS["ds"], "CanonicalizationMethod")
        info_bytes = c14n(signed_info, _algorithm_of(signed_info, "CanonicalizationMethod"), _prefixes(c14n_method))
        signature = _b64(child(sig_el, NS["ds"], "SignatureValue"))
        for cert in certs:
            if verify_xml_signature(cert, method, info_bytes, signature):
                return ref_c14n
        return None


PROVIDERS = {providers.STANDARD: StandardXmlSignature(), providers.IYA: IyaXmlSignature()}


def provider_for(method: str):
    return PROVIDERS[providers.XML_SIGNATURE[method]]


# --- the `iya` canonicalization and digest, unchanged ---------------------------------------


def _algorithm_of(parent: etree._Element, local: str) -> str:
    element = child(parent, NS["ds"], local)
    return (attr(element, "Algorithm") or "") if element is not None else ""


def _prefixes(method: etree._Element | None) -> list[str] | None:
    if method is None:
        return None
    for node in method:
        if not isinstance(node.tag, str):
            continue
        q = etree.QName(node)
        if q.localname == "InclusiveNamespaces":
            raw = node.get("PrefixList") or ""
            return [part for part in raw.split() if part] or []
    return None


def c14n(element: etree._Element, algorithm: str, prefixes: list[str] | None, same_document: bool = False) -> bytes:
    exclusive = algorithm.startswith(EXC_C14N)
    # XMLDSig 4.4.3.3: a same-document reference ("#id") removes comments before any transform,
    # so a WithComments canonicalization of it keeps none (as signxml does).
    comments = algorithm.endswith("WithComments") and not same_document
    kwargs = {}
    if exclusive and prefixes:
        kwargs["inclusive_ns_prefixes"] = prefixes
    return etree.tostring(element, method="c14n", exclusive=exclusive, with_comments=comments, **kwargs)


def _b64(element: etree._Element | None) -> bytes:
    raw = "".join((element.text or "").split()) if element is not None else ""
    return base64.b64decode(raw)


def _reference_c14n(element: etree._Element, signature: etree._Element, transforms: list[etree._Element]) -> bytes:
    # With no canonicalization Transform the node-set is serialized as inclusive C14N 1.0.
    algorithm = C14N
    prefixes: list[str] | None = None
    enveloped = False
    for transform in transforms:
        alg = attr(transform, "Algorithm") or ""
        if alg == ENVELOPED:
            enveloped = True
        elif alg in CANONICALIZATIONS:
            algorithm = alg
            prefixes = _prefixes(transform)
    parent = signature.getparent()
    index = list(parent).index(signature) if parent is not None else None
    if enveloped and parent is not None:
        parent.remove(signature)
    try:
        return c14n(element, algorithm, prefixes, same_document=True)
    finally:
        if enveloped and parent is not None and index is not None and signature.getparent() is None:
            parent.insert(index, signature)
