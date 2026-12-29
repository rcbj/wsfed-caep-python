# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The ``standard`` XML Encryption provider: python-xmlsec (xmlsec1) for RSA-OAEP key transport and the
AES-GCM and AES-CBC content ciphers (``providers.XML_KEY_MANAGEMENT``, ``providers.XML_CONTENT``).

``encryption.py`` has already chosen the one EncryptedKey, checked every algorithm and parameter
against what is accepted, and checked that the key fits. Each step here works on a detached copy
of the element with its ``ds:KeyInfo`` removed, and gives xmlsec the key explicitly: nothing in the
message chooses a key, and no ``RetrievalMethod`` or other reference is followed. The content is
decrypted to octets (the copy carries no ``Type``), so the plaintext is exactly what was encrypted.

python-xmlsec is imported on first use, not when this library is imported: a relying party that
never receives an encrypted token keeps working where python-xmlsec cannot be loaded (for example,
when its libxml2 differs from lxml's), and one that does gets ``Unavailable`` saying why.
"""

from __future__ import annotations

import logging
import threading

from cryptography.hazmat.primitives import serialization
from lxml import etree

from wsfed_caep.xmlutil import NS, child

XENC11 = "http://www.w3.org/2009/xmlenc11#"

_log = logging.getLogger("wsfed_caep")
_lock = threading.Lock()
_module = None


class Unavailable(Exception):
    """python-xmlsec cannot be imported here."""


def _xmlsec():
    global _module
    if _module is None:
        with _lock:
            if _module is None:
                try:
                    import xmlsec
                except Exception as err:  # ImportError, or xmlsec.Error on a libxml2 mismatch
                    _log.debug("python-xmlsec cannot be imported: %s: %s", type(err).__name__, err)
                    raise Unavailable("decrypting XML Encryption needs python-xmlsec, which cannot be loaded here") from None
                _module = xmlsec
    return _module


def _detached(el: etree._Element) -> etree._Element:
    parser = etree.XMLParser(resolve_entities=False, no_network=True, huge_tree=False)
    # with_tail=False: text after the element is not part of it, and must not reach the parser.
    copy = etree.fromstring(etree.tostring(el, with_tail=False), parser)
    key_info = child(copy, NS["ds"], "KeyInfo")
    if key_info is not None:
        copy.remove(key_info)
    return copy


def unwrap_rsa_oaep(encrypted_key: etree._Element, private_key, mgf1p: bool) -> bytes:
    """The content key in an RSA-OAEP EncryptedKey. ``rsa-oaep-mgf1p`` always uses MGF1 with SHA-1."""
    xmlsec = _xmlsec()
    copy = _detached(encrypted_key)
    if mgf1p:
        method = child(copy, NS["xenc"], "EncryptionMethod")
        mgf = child(method, XENC11, "MGF") if method is not None else None
        if mgf is not None:
            method.remove(mgf)
    pem = private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
    ctx = xmlsec.EncryptionContext()
    ctx.key = xmlsec.Key.from_memory(pem, xmlsec.constants.KeyDataFormatPem)
    out = ctx.decrypt(copy)
    if not isinstance(out, bytes):
        raise ValueError("the EncryptedKey did not decrypt to a key")
    return out


def decrypt_content(encrypted_data: etree._Element, content_key: bytes) -> bytes:
    """The plaintext octets of an EncryptedData under the content key."""
    xmlsec = _xmlsec()
    copy = _detached(encrypted_data)
    if "Type" in copy.attrib:
        del copy.attrib["Type"]
    ctx = xmlsec.EncryptionContext()
    ctx.key = xmlsec.Key.from_binary_data(xmlsec.constants.KeyDataAes, content_key)
    out = ctx.decrypt(copy)
    if not isinstance(out, bytes):
        raise ValueError("the EncryptedData did not decrypt to octets")
    return out
