# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Verify a Security Event Token (compact JWS) against the transmitter's JWKS. none and HMAC are refused.

This is the policy above both providers (``ssf/jose.py``; ``providers.JWS`` says which verifies
which alg): the accepted list, the crit refusal, the key chosen by kid from the JWKS only, and the key
policy (``sigalgs.check_jwk``: kty, crv, AKP alg, RSA size and exponent). RSA, ECDSA (with ES256K)
and EdDSA on Ed25519 and Ed448 are joserfc's; ML-DSA, SLH-DSA and composite ML-DSA are this
library's own, registered with joserfc.
"""

from __future__ import annotations

import json
import logging

from wsfed_caep.errors import WsFedError
from wsfed_caep.sigalgs import JWS_ALGS, b64url_strict, check_jwk, key_fits
from wsfed_caep.ssf.jose import MAX_HEADER, MAX_PAYLOAD, MAX_SIGNATURE, load_verifier

_log = logging.getLogger("wsfed_caep")

ALGS = {alg: {"kty": kty} for alg, kty in JWS_ALGS.items()}
SUPPORTED_JWS_ALGS = list(ALGS)
def _b64url(value: str, what: str) -> bytes:
    # Strict: only the canonical encoding (no spare low bits in the last character) is read.
    try:
        return b64url_strict(value or "")
    except ValueError:
        raise WsFedError("signature", f"the SET's {what} is not base64url") from None


def verify_compact_jws(token: str, keys: list[dict]) -> dict:
    parts = token.split(".")
    if len(parts) != 3:
        raise WsFedError("signature", "the SET is not a compact JWS")
    header_b, payload_b, sig_b = parts
    if len(header_b) > MAX_HEADER or len(payload_b) > MAX_PAYLOAD or len(sig_b) > MAX_SIGNATURE:
        raise WsFedError("signature", "the SET is larger than this receiver accepts")
    try:
        header = json.loads(_b64url(header_b, "header").decode("utf-8"))
        payload = json.loads(_b64url(payload_b, "payload").decode("utf-8"))
    except WsFedError:
        raise
    except Exception as err:
        raise WsFedError("signature", "the SET's header or payload is not JSON", err) from err
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise WsFedError("signature", "the SET's header or payload is not a JSON object")
    alg = str(header.get("alg") or "")
    spec = ALGS.get(alg)
    if not spec:
        raise WsFedError("signature", f"the SET is signed with {alg or '(no alg)'}, which this receiver does not verify ({', '.join(SUPPORTED_JWS_ALGS)})")
    # Any crit member, even crit: null, is refused here, before joserfc sees the header.
    if "crit" in header:
        raise WsFedError("signature", "the SET's header has a crit member this receiver does not understand")
    kid = header["kid"] if isinstance(header.get("kid"), str) else None
    kty = spec["kty"]
    candidates = [
        key for key in keys
        if (kid is None or key.get("kid") == kid) and key.get("kty") == kty
        and (not key.get("use") or key.get("use") == "sig") and (not key.get("alg") or key.get("alg") == alg)
        and key_fits(key, alg)
    ]
    if not candidates:
        which = f" with kid {kid}" if kid else ""
        raise WsFedError("signature", f"the transmitter publishes no {kty} signing key{which} for {alg}")
    _b64url(sig_b, "signature")
    for jwk in candidates:
        try:
            check_jwk(jwk, alg)
        except ValueError as err:  # this library's own key-policy text
            raise WsFedError("signature", f"the transmitter's key {jwk.get('kid') or ''} cannot be read: {err}") from err
        except Exception as err:  # noqa: BLE001
            _log.debug("the transmitter's key %s cannot be read: %s: %s", jwk.get("kid"), type(err).__name__, err)
            raise WsFedError("signature", f"the transmitter's key {jwk.get('kid') or ''} cannot be read") from None
        try:
            verify = load_verifier(jwk, alg)
        except Exception as err:  # noqa: BLE001 - library text never reaches the caller
            _log.debug("the transmitter's key %s cannot be read: %s: %s", jwk.get("kid"), type(err).__name__, err)
            raise WsFedError("signature", f"the transmitter's key {jwk.get('kid') or ''} cannot be read") from None
        if verify(token):
            return {"header": header, "payload": payload}
    raise WsFedError("signature", "the SET's signature does not verify against the transmitter's keys")
