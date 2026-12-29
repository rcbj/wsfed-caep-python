# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The two JWS providers behind ``verify_compact_jws``: joserfc (``standard``) and this library's own
post-quantum code (``iya``), registered with joserfc as JWS algorithms.

joserfc parses the compact serialization, checks the header and applies the per-call allow-list
(a ``JWSRegistry`` that admits exactly the one algorithm the wrapper chose) for both. The ``iya``
algorithms are registered ONCE, here at import, in joserfc's class-level registry; nothing registers
or changes an algorithm per call, so concurrent verifications share an unchanging table. joserfc has
no AKP key type and its key lookup accepts only its own key classes, so an ``iya`` key is read by
``sigalgs.jws_key`` and handed straight to the registered algorithm.

Which provider verifies which ``alg`` is ``providers.JWS``. Key selection and the key policy stay in
the wrapper (``ssf/jws.py``) above both.
"""

from __future__ import annotations

import warnings

from joserfc import jws as _jws
from joserfc.errors import JoseError, SecurityWarning
from joserfc.jwk import JWKRegistry
from joserfc.jws import JWSAlgModel, JWSRegistry
from joserfc.util import urlsafe_b64decode

from wsfed_caep import providers
from wsfed_caep.sigalgs import JwsKey, jws_key

# joserfc warns on every use of the RFC 8037 name EdDSA (RFC 9864 deprecates it). The receiver
# still accepts it, as iya-sts signs with it; the warning is silenced for joserfc's module only.
warnings.filterwarnings("ignore", message="EdDSA is deprecated", category=SecurityWarning, module=r"joserfc\.")

# joserfc's default size limits are tighter than what the receiver has always accepted (an 8192-bit
# RSA signature, an SLH-DSA signature of 7856 octets, a header carrying x5c). Raised on the per-call
# registry instance only.
_MAX_HEADER = 16 * 1024
_MAX_PAYLOAD = 1024 * 1024
_MAX_SIGNATURE = 16 * 1024


class _IyaAlgorithm(JWSAlgModel):
    """One ``iya`` JWS algorithm as joserfc sees it. Verification only: this library signs no JWS."""

    key_type = "AKP"

    def __init__(self, name: str):
        self.name = name
        self.description = f"{name} (this library's own code)"

    def sign(self, msg: bytes, key) -> bytes:
        raise NotImplementedError("this library verifies Security Event Tokens; it signs none")

    def verify(self, msg: bytes, sig: bytes, key) -> bool:
        return isinstance(key, JwsKey) and key.alg == self.name and key.verify(msg, sig)


def _register_iya_algorithms() -> None:
    for name, provider in providers.JWS.items():
        if provider == providers.IYA and name not in JWSRegistry.algorithms:
            JWSRegistry.register(_IyaAlgorithm(name))


_register_iya_algorithms()


def _registry(alg: str) -> JWSRegistry:
    registry = JWSRegistry(algorithms=[alg], strict_check_header=False)
    registry.max_header_length = _MAX_HEADER
    registry.max_payload_length = _MAX_PAYLOAD
    registry.max_signature_length = _MAX_SIGNATURE
    return registry


class StandardJose:
    """joserfc: imports the JWK and verifies the whole compact JWS."""

    name = providers.STANDARD

    def load(self, jwk: dict, alg: str):
        key = JWKRegistry.import_key(dict(jwk))

        def verify(token: str) -> bool:
            try:
                _jws.deserialize_compact(token, key, registry=_registry(alg))
                return True
            except (JoseError, ValueError, TypeError):
                return False

        return verify


class IyaJose:
    """This library's post-quantum verifiers, run through joserfc's parsing and registry."""

    name = providers.IYA

    def load(self, jwk: dict, alg: str):
        key = jws_key(jwk, alg)

        def verify(token: str) -> bool:
            try:
                registry = _registry(alg)
                obj = _jws.extract_compact(token.encode("ascii"), registry=registry)
                registry.check_header(obj.headers())
                model = registry.get_alg(obj.headers()["alg"])
                signing_input = obj.segments["header"] + b"." + obj.segments["payload"]
                signature = urlsafe_b64decode(obj.segments["signature"])
                return model.verify(signing_input, signature, key)
            except (JoseError, ValueError, TypeError, UnicodeError):
                return False

        return verify


PROVIDERS = {providers.STANDARD: StandardJose(), providers.IYA: IyaJose()}


def load_verifier(jwk: dict, alg: str):
    """A verifier for ``alg`` with this JWK, from the provider ``providers.JWS`` names. ValueError when
    the key cannot be read."""
    return PROVIDERS[providers.JWS[alg]].load(jwk, alg)
