"""Unit tests for the ADR-0029 capability announcement helpers.

The announcement is peer-controlled data riding on manifest-exchange
payloads, so the tests here pin down the two properties that make it safe:
a valid announcement always takes effect, and a malformed one never breaks
the exchange it arrived on (and never silently *disables* compression that
a valid earlier announcement enabled).
"""

from __future__ import annotations

from typing import Any

from securesync.infrastructure.networking.compression import (
    COMPRESSION_ZLIB,
    SUPPORTED_COMPRESSION_ALGORITHMS,
    apply_announced_capabilities,
    capability_payload,
)
from securesync.infrastructure.networking.replay_protection import ROLE_INITIATOR
from securesync.infrastructure.networking.session_store import PeerSession


def _session() -> PeerSession:
    return PeerSession(
        peer_id="peer-1",
        session_id=b"\x01" * 8,
        role=ROLE_INITIATOR,
        send_key=b"\x02" * 32,
        receive_key=b"\x03" * 32,
        transfer_port=0,
        manifest_port=0,
        confirmed=True,
    )


class TestCapabilityPayload:
    def test_enabled_announces_the_supported_algorithm_list(self) -> None:
        assert capability_payload(enabled=True) == {"compression": [COMPRESSION_ZLIB]}
        assert SUPPORTED_COMPRESSION_ALGORITHMS == (COMPRESSION_ZLIB,)

    def test_disabled_announces_nothing(self) -> None:
        """Byte-for-byte the pre-0029 wire format: no key at all."""
        assert capability_payload(enabled=False) == {}


class TestApplyAnnouncedCapabilities:
    def test_valid_announcement_enables_compression_on_the_session(self) -> None:
        session = _session()
        apply_announced_capabilities(session, {"compression": ["zlib"]})
        assert session.peer_compression is True

    def test_announcement_without_a_known_algorithm_does_not_enable(self) -> None:
        session = _session()
        apply_announced_capabilities(session, {"compression": ["br", "snappy"]})
        assert session.peer_compression is False

    def test_latest_valid_announcement_wins(self) -> None:
        session = _session()
        apply_announced_capabilities(session, {"compression": ["zlib"]})
        assert session.peer_compression is True
        apply_announced_capabilities(session, {"compression": ["br"]})
        assert session.peer_compression is False
        apply_announced_capabilities(session, {"compression": ["br", "zlib"]})
        assert session.peer_compression is True

    def test_missing_key_leaves_the_session_untouched(self) -> None:
        """A v1.8.0 peer's payload has no `compression` key — and must not
        be able to influence the session through its absence."""
        session = _session()
        apply_announced_capabilities(session, {"relative_path": "x.txt"})
        assert session.peer_compression is False

    def test_non_list_values_are_ignored(self) -> None:
        """A hostile or buggy peer sending junk must not raise and must not
        enable compression it cannot actually deliver."""
        junk: dict[str, Any]
        for value in ("zlib", {"zlib": True}, 17, None, True):
            session = _session()
            junk = {"compression": value}
            apply_announced_capabilities(session, junk)
            assert session.peer_compression is False, f"value {value!r} enabled compression"

    def test_malformed_announcement_does_not_disable_an_earlier_valid_one(self) -> None:
        session = _session()
        apply_announced_capabilities(session, {"compression": ["zlib"]})
        apply_announced_capabilities(session, {"relative_path": "x.txt"})
        assert session.peer_compression is True

    def test_mutates_the_session_object_both_transports_share(self) -> None:
        """The gate read by SecureChannel.seal is the session's field — the
        same object the store hands to every transport of this device."""
        session = _session()
        apply_announced_capabilities(session, {"compression": ["zlib"]})
        assert session.peer_compression is True
