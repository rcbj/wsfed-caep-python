# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Enveloped XML Signature on a SAML 2.0 assertion. The signed bytes are what is read afterwards.

This is the policy above both providers (``xmldsig.py``; ``providers.XML_SIGNATURE`` says which
verifies which SignatureMethod): exactly one Reference, to the element itself; the accepted
SignatureMethods, digests, transforms and canonicalizations; the configured certificates only, each
fitting the method (``sigalgs.xml_key_fits``). SignatureMethod: rsa-sha256/384/512, ecdsa-sha256/384
(raw r || s) and ml-dsa-44/65/87 are signxml's; slh-dsa-sha2-128s (pure, empty context) is this
library's own. A Reference with no canonicalization Transform is serialized with inclusive Canonical
XML 1.0, as XMLDSig section 4.4.3.2 says.
"""

from __future__ import annotations

from cryptography import x509
from lxml import etree

from wsfed_caep.errors import WsFedError
from wsfed_caep.sigalgs import XML_SIGNATURE_METHODS, xml_key_fits, xml_signature_name
from wsfed_caep.xmldsig import c14n as _c14n  # noqa: F401  (tests/stub_idp.py signs with it)
from wsfed_caep.xmldsig import provider_for
from wsfed_caep.xmlutil import NS, attr, child, children

EXC_C14N = "http://www.w3.org/2001/10/xml-exc-c14n#"
EXC_C14N_COMMENTS = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
C14N = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
EC_NS = "http://www.w3.org/2001/10/xml-exc-c14n#"

# SignatureMethod URI -> short name (rsa-sha256, ecdsa-sha384, ml-dsa-65, slh-dsa-sha2-128s, ...).
SIGNATURE_ALGORITHMS = {uri: xml_signature_name(uri) for uri in XML_SIGNATURE_METHODS}
DIGEST_ALGORITHMS = {
    "http://www.w3.org/2001/04/xmlenc#sha256",
    "http://www.w3.org/2001/04/xmldsig-more#sha384",
    "http://www.w3.org/2001/04/xmlenc#sha512",
}
TRANSFORMS = {ENVELOPED, EXC_C14N, EXC_C14N_COMMENTS, C14N}
CANONICALIZATIONS = {EXC_C14N, EXC_C14N_COMMENTS, C14N}


def is_signed(el: etree._Element) -> bool:
    return len(children(el, NS["ds"], "Signature")) > 0


def _algorithm_of(parent: etree._Element, local: str) -> str:
    element = child(parent, NS["ds"], local)
    return (attr(element, "Algorithm") or "") if element is not None else ""


def verify_signed(xml: str, el: etree._Element, certs: list[x509.Certificate], what: str) -> str | None:
    """Verify the enveloped signature on `el`. Returns the canonical XML that was signed, or None if unsigned."""
    del xml  # the element is read from the parsed document; exclusive c14n does not use the raw text
    sig_el = child(el, NS["ds"], "Signature")
    if sig_el is None:
        return None
    element_id = attr(el, "ID")
    if not element_id:
        raise WsFedError("signature", f"{what} is signed but has no ID for the signature to refer to")
    signed_info = child(sig_el, NS["ds"], "SignedInfo")
    if signed_info is None:
        raise WsFedError("signature", f"{what}'s signature has no SignedInfo")
    c14n_alg = _algorithm_of(signed_info, "CanonicalizationMethod")
    if c14n_alg not in CANONICALIZATIONS:
        raise WsFedError("signature", f"{what}'s signature uses the canonicalization {c14n_alg or '(none)'}, which is refused")
    sig_alg = _algorithm_of(signed_info, "SignatureMethod")
    if sig_alg not in SIGNATURE_ALGORITHMS:
        raise WsFedError("signature", f"{what}'s signature uses {sig_alg or '(none)'}, which is refused (accepted: {', '.join(SIGNATURE_ALGORITHMS.values())}; SHA-1 is not)")
    method_el = child(signed_info, NS["ds"], "SignatureMethod")
    if method_el is not None and any(isinstance(node.tag, str) for node in method_el):
        # A parameter such as an ML-DSA SignatureContext would change what the key signs.
        raise WsFedError("signature", f"{what}'s SignatureMethod carries parameters, which are refused; ML-DSA XML signatures require the empty context")
    refs = children(signed_info, NS["ds"], "Reference")
    if len(refs) != 1:
        raise WsFedError("signature", f"{what}'s signature has {len(refs)} references; exactly one is accepted")
    ref = refs[0]
    if attr(ref, "URI") != f"#{element_id}":
        raise WsFedError("signature", f"{what}'s signature refers to {attr(ref, 'URI') or '(nothing)'}, not to {what} itself (#{element_id})")
    digest_alg = _algorithm_of(ref, "DigestMethod")
    if digest_alg not in DIGEST_ALGORITHMS:
        raise WsFedError("signature", f"{what}'s signature digests with {digest_alg or '(none)'}, which is refused")
    transforms = child(ref, NS["ds"], "Transforms")
    transform_els = children(transforms, NS["ds"], "Transform") if transforms is not None else []
    for transform in transform_els:
        alg = attr(transform, "Algorithm") or ""
        if alg not in TRANSFORMS:
            raise WsFedError("signature", f"{what}'s signature uses the transform {alg or '(none)'}, which is refused")
    if not certs:
        raise WsFedError("signature", f"no signing certificate is known for the identity provider, so {what} cannot be verified")

    usable = [cert for cert in certs if xml_key_fits(cert, sig_alg)]
    signed = provider_for(sig_alg).verify(el, sig_el, sig_alg, usable) if usable else None
    if signed is None:
        raise WsFedError("signature", f"{what}'s signature does not verify against the identity provider's certificate: the signature does not verify")
    return signed.decode("utf-8")
