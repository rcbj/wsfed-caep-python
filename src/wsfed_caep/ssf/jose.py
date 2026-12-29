# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The two JWS providers behind ``verify_compact_jws``: joserfc (``standard``) and this library's own
post-quantum code (``iya``), registered with joserfc as JWS algorithms.

joserfc parses the compact serialization, checks the header and applies the per-call allow-list
(a registry that admits exactly the one algorithm the wrapper chose) for both. The ``iya``
algorithms are joserfc ``JWSAlgModel``s held in a private table built once at import
(``_IYA_ALGORITHMS``); joserfc's own class-level table is never changed, so no other joserfc user
in the process sees them, and nothing is registered or changed per call. joserfc has no AKP key type
and its key lookup accepts only its own key classes, so an ``iya`` key is read by
``sigalgs.jws_key`` and handed straight to the model.

Which provider verifies which ``alg`` is ``providers.JWS``. Key selection and the key policy stay in
the wrapper (``ssf/jws.py``) above both.
"""

from __future__ import annotations

import logging

from joserfc import jws as _jws
from joserfc.errors import UnsupportedAlgorithmError
from joserfc.jwk import JWKRegistry
from joserfc.jws import JWSAlgModel, JWSRegistry

from wsfed_caep import providers
from wsfed_caep.sigalgs import JwsKey, b64url_strict, jws_key

# The size limits, in characters of each ENCODED segment. ssf/jws.py refuses a larger SET with its
# own message before any provider runs; the per-call registry carries the same limits, so joserfc
# never refuses first. joserfc's defaults (512, 128000, 1024) are too small for what the receiver
# must accept: an x5c chain of ML-DSA-87 certificates (about 10 KiB encoded each), an 8192-bit RSA
# signature, an SLH-DSA-SHA2-128s signature (7856 octets, 10475 characters).
MAX_HEADER = 64 * 1024
MAX_PAYLOAD = 1024 * 1024
MAX_SIGNATURE = 16 * 1024

_log = logging.getLogger("wsfed_caep")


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


def _iya_algorithms() -> dict[str, _IyaAlgorithm]:
    return {name: _IyaAlgorithm(name) for name, who in providers.JWS.items() if who == providers.IYA}


# Built once at import, never changed afterwards; read-only from every thread.
_IYA_ALGORITHMS = _iya_algorithms()


class _Registry(JWSRegistry):
    """A per-call registry admitting exactly one algorithm.

    ``get_alg`` applies that allow-list and returns the model without joserfc's SecurityWarning,
    which it raises for the RFC 8037 name EdDSA (iya-sts signs with it, and RFC 9864 only
    deprecates it): a caller running with warnings as errors must still be able to verify it.
    Silencing it with ``warnings.catch_warnings`` would not be thread-safe.
    """

    def __init__(self, alg: str):
        super().__init__(algorithms=[alg], strict_check_header=False)
        self.only = alg
        self.max_header_length = MAX_HEADER
        self.max_payload_length = MAX_PAYLOAD
        self.max_signature_length = MAX_SIGNATURE

    def get_alg(self, name: str) -> JWSAlgModel:
        if name != self.only:
            raise UnsupportedAlgorithmError(f"Algorithm of '{name}' is not allowed")
        model = _IYA_ALGORITHMS.get(name) or self.algorithms.get(name)
        if model is None:
            raise UnsupportedAlgorithmError(f"Algorithm of '{name}' is not supported")
        return model


class StandardJose:
    """joserfc: imports the JWK and verifies the whole compact JWS."""

    name = providers.STANDARD

    def load(self, jwk: dict, alg: str):
        key = JWKRegistry.import_key(dict(jwk))

        def verify(token: str) -> bool:
            try:
                _jws.deserialize_compact(token, key, registry=_Registry(alg))
                return True
            except Exception as err:  # noqa: BLE001 - any library failure is "does not verify"
                _log.debug("joserfc refused a SET: %s: %s", type(err).__name__, err)
                return False

        return verify


class IyaJose:
    """This library's post-quantum verifiers, run through joserfc's parsing and registry."""

    name = providers.IYA

    def load(self, jwk: dict, alg: str):
        key = jws_key(jwk, alg)

        def verify(token: str) -> bool:
            try:
                registry = _Registry(alg)
                obj = _jws.extract_compact(token.encode("ascii"), registry=registry)
                registry.check_header(obj.headers())
                model = registry.get_alg(obj.headers()["alg"])
                signing_input = obj.segments["header"] + b"." + obj.segments["payload"]
                signature = b64url_strict(obj.segments["signature"].decode("ascii"))
                return model.verify(signing_input, signature, key)
            except Exception as err:  # noqa: BLE001 - any failure is "does not verify"
                _log.debug("a SET failed the iya verifier: %s: %s", type(err).__name__, err)
                return False

        return verify


PROVIDERS = {providers.STANDARD: StandardJose(), providers.IYA: IyaJose()}


def load_verifier(jwk: dict, alg: str):
    """A verifier for ``alg`` with this JWK, from the provider ``providers.JWS`` names. ValueError when
    the key cannot be read."""
    return PROVIDERS[providers.JWS[alg]].load(jwk, alg)
