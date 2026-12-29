# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Remembers accepted assertion ids so a bearer assertion is one-time (SAML Profiles 4.1.4.5)."""

from __future__ import annotations

import threading
from datetime import datetime, timezone

from wsfed_caep.token_cache import slot_key


def replay_key(issuer: str, assertion_id: str) -> str:
    """What a replay cache records for an assertion: base64url(SHA-256(issuer, space, id)).

    Stable across processes, so a shared replay cache still sees a second presentation.
    """
    return slot_key(None, f"{issuer} {assertion_id}")


def legacy_replay_key(issuer: str, assertion_id: str) -> str:
    """What releases before 0.2.0 recorded: the issuer, a space and the ID, unhashed."""
    return f"{issuer} {assertion_id}"


def check_and_record(cache, issuer: str, assertion_id: str, expires_at, legacy_replay_keys: bool = True) -> bool:
    """Whether the assertion was accepted before; records it (by replay_key) when it was not.

    With legacy_replay_keys (the default in this release), the key an earlier release recorded
    is checked too, so during a rolling upgrade over a shared replay cache an assertion an older
    node accepted is not accepted again by a newer one. The legacy key is read with the cache's
    seen(key) when it has one, and is then never written; a cache without seen() is asked with
    check_and_record, which records the legacy key as well. A later release turns the default
    off once no older node can be running.
    """
    if legacy_replay_keys:
        legacy = legacy_replay_key(issuer, assertion_id)
        seen = getattr(cache, "seen", None)
        if callable(seen):
            if seen(legacy):
                return True
        elif cache.check_and_record(legacy, expires_at):
            return True
    return bool(cache.check_and_record(replay_key(issuer, assertion_id), expires_at))


class MemoryReplayCache:
    """One process's memory. A full cache of still-live assertions refuses the next one.

    Thread-safe: the check and the record are one step under a lock, so of
    several threads presenting one assertion exactly one is told it is new.
    A replacement cache must make the same promise.
    """

    def __init__(self, max_entries: int = 10_000):
        self._entries: dict[str, int] = {}
        self._max = max_entries
        self._lock = threading.Lock()

    def seen(self, key: str) -> bool:
        """Whether key is recorded and live. Records nothing."""
        now = int(datetime.now(timezone.utc).timestamp() * 1000)
        with self._lock:
            until = self._entries.get(key)
            return until is not None and until > now

    def check_and_record(self, assertion_id: str, expires_at: datetime) -> bool:
        with self._lock:
            return self._check_and_record(assertion_id, expires_at)

    def _check_and_record(self, assertion_id: str, expires_at: datetime) -> bool:
        now = int(datetime.now(timezone.utc).timestamp() * 1000)
        until = self._entries.get(assertion_id)
        if until is not None and until > now:
            return True
        if len(self._entries) >= self._max:
            for key, value in list(self._entries.items()):
                if value <= now:
                    del self._entries[key]
            if len(self._entries) >= self._max:
                raise RuntimeError(f"the replay cache holds {self._max} live assertions and cannot record another")
        expires_ms = int(expires_at.timestamp() * 1000)
        self._entries[assertion_id] = expires_ms
        return False

    def __repr__(self) -> str:
        with self._lock:
            return f"MemoryReplayCache({len(self._entries)} entries)"

    __str__ = __repr__
