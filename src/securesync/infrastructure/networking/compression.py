"""Compression capability announcement and parsing (ADR-0029).

The wire gains two things in ADR-0029: a *self-describing* compressed-packet
flag (``protocol.PACKET_FLAG_COMPRESSED``, interpreted by ``Packet.decode``)
and a way for peers to tell each other "I can decompress those". Only the
second lives here.

The negotiation is deliberately not a handshake change and not its own
message type. The handshake's messages are fixed-layout binary with
trailing-byte rejection, so any extension breaks v1.8.0 peers outright, and
a dedicated capability message would need every transport to gain a
connection lifecycle it does not have (the transfer port handles exactly
one frame per connection). Instead, every manifest-exchange request and
response payload carries an optional ``"compression"`` key listing the
algorithms the *sender of that payload* can decompress. msgpack dicts
ignore keys they do not know, so a v1.8.0 peer processes the request
normally, omits the key from its answer, and the newer side concludes:
no announcement, no compression. Both directions are enabled by the first
single exchange, and nothing needs a version bump.

The compression itself never waits for or depends on this state:

* receiving is flag-driven — ``Packet.decode`` decompresses exactly when a
  frame's own header says so, so there is no ordering race even though the
  two ports' connections are independent;
* sending is gated on ``PeerSession.peer_compression`` — a sender only
  attempts compression after the peer announced it can handle it, which is
  what protects a v1.8.0 peer (whose decoder ignores ``flags``) from ever
  receiving a frame it cannot read.

An announcement is data from a peer, so the parser is defensive: a missing
key, a non-list value, or unknown algorithm names all mean "no usable
capability" rather than an error. The transport that owns the session
applies announcements through :func:`apply_announced_capabilities`; nothing
else mutates the session.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from securesync.infrastructure.networking.session_store import PeerSession

#: The one compression algorithm this build can decompress. A list wire-side
#: (``{"compression": ["zlib"]}``) so future algorithms negotiate without
#: another format change: a peer supporting several announces all of them,
#: and each side picks from what both lists contain.
COMPRESSION_ZLIB: Final = "zlib"

#: Algorithms this build announces, in preference order (most preferred
#: first — today there is exactly one, so the order is aspirational).
SUPPORTED_COMPRESSION_ALGORITHMS: Final = (COMPRESSION_ZLIB,)


def capability_payload(*, enabled: bool) -> dict[str, Any]:
    """Build the payload fragment announcing what this device can decompress.

    Args:
        enabled: Whether compression is enabled in this device's
            configuration. ``False`` produces an empty fragment: the
            request or response carries no ``"compression"`` key at all,
            which is byte-for-byte the v1.8.0 wire format — a device with
            compression disabled participates in no negotiation and
            behaves, on the wire, exactly like a pre-0029 peer.

    Returns:
        A dict to splat into a manifest-exchange payload.
    """
    if not enabled:
        return {}
    return {"compression": list(SUPPORTED_COMPRESSION_ALGORITHMS)}


def apply_announced_capabilities(session: PeerSession, payload: Mapping[str, Any]) -> None:
    """Record what the peer just announced, onto the session both ports share.

    Called on both sides of the exchange, for the same reason: whichever
    payload arrives — a request's announcement tells the responder it may
    compress toward the requester, a response's announcement tells the
    requester the same about the responder — the semantics are identical,
    "the device that sent this payload can decompress what I send it", so
    one function covers both.

    Defensive by design: the announcement is peer-controlled data. A
    missing key, a non-list value, or a list without a known algorithm
    leaves the session untouched rather than raising — a malformed
    announcement must never break the manifest exchange it hitched a ride
    on. A *well-formed* announcement always wins, whichever direction it
    came from: the latest valid statement of the peer's capability is
    what the session records.

    Args:
        session: The authenticated session the payload arrived under.
        payload: The received request or response payload.
    """
    announced = payload.get("compression")
    if not isinstance(announced, (list, tuple)):
        return
    session.peer_compression = COMPRESSION_ZLIB in announced
