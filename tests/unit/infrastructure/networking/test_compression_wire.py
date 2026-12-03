"""ADR-0029 over real AEAD frames: compression end to end on the wire.

These tests pin down the three claims that make the feature safe in
production:

1. a negotiated session's frames compress and still authenticate and open
   cleanly through the real AEAD path — the flag rides inside the
   encrypted inner header, so it is authenticated with the payload;
2. the adaptive rule holds through `seal`: an incompressible payload
   travels raw with the flag cleared, compressed only when it shrinks;
3. the negotiation recorded by the *manifest* transport reaches the
   *transfer* transport through the shared session store — chunk pushes,
   where the bandwidth actually is, compress without any per-connection
   handshake.
"""

from __future__ import annotations

import random
from pathlib import Path
from typing import Any

import pytest

from securesync.core.protocol import PACKET_FLAG_COMPRESSED, PacketType
from securesync.domain.chunk import Chunk, ChunkAlgorithm, ChunkHash, ChunkMetadata
from securesync.domain.networking import Peer, PeerAddress, PeerCapabilities, PeerIdentity
from securesync.infrastructure.chunking.file_chunk_repository import FileChunkRepository
from securesync.infrastructure.crypto.pyca_crypto import AesGcmCipher
from securesync.infrastructure.networking.compression import apply_announced_capabilities
from securesync.infrastructure.networking.replay_protection import ReplayProtectionError
from securesync.infrastructure.networking.secure_channel import SecureChannel
from securesync.infrastructure.networking.session_store import SessionStore
from securesync.infrastructure.networking.tcp_manifest_exchange import (
    TcpManifestExchangeTransport,
)
from securesync.infrastructure.networking.tcp_transport import TcpTransferTransport
from tests.support.sessions import paired_sessions, stores_with_pair

CIPHER = AesGcmCipher()


def _peer(device_id: str, port: int) -> Peer:
    return Peer(
        identity=PeerIdentity(device_id, f"host-{device_id}", f"fp-{device_id}"),
        address=PeerAddress("127.0.0.1", port),
        capabilities=PeerCapabilities("1.0"),
    )


def _chunk_payload() -> dict[str, Any]:
    return {"data": b"the quick brown fox\n" * 4096, "index": 1}


class TestSecureChannelCompressedFrames:
    """`seal`/`open` through the real AEAD path, with the flag on and off."""

    def _channels(self) -> tuple[SecureChannel, SecureChannel, SessionStore]:
        session_a, session_b = paired_sessions()
        store_a, store_b = SessionStore(), SessionStore()
        store_a.put(session_a)
        store_b.put(session_b)
        return (
            SecureChannel("dev-a", CIPHER, store_a),
            SecureChannel("dev-b", CIPHER, store_b),
            store_a,
        )

    def test_negotiated_frame_compresses_and_opens(self) -> None:
        channel_a, channel_b, store_a = self._channels()
        session = store_a.all_sessions()[0]
        apply_announced_capabilities(session, {"compression": ["zlib"]})
        payload = _chunk_payload()

        frame = channel_a.seal(session, PacketType.CHUNK_DATA, payload)
        packet, _ = channel_b.open(frame)

        assert packet.payload == payload
        assert packet.header.flags & PACKET_FLAG_COMPRESSED

    def test_unnegotiated_session_stays_raw(self) -> None:
        channel_a, channel_b, store_a = self._channels()
        session = store_a.all_sessions()[0]
        payload = _chunk_payload()

        frame = channel_a.seal(session, PacketType.CHUNK_DATA, payload)
        packet, _ = channel_b.open(frame)

        assert packet.payload == payload
        assert not packet.header.flags & PACKET_FLAG_COMPRESSED

    def test_incompressible_payload_falls_back_to_raw_inside_seal(self) -> None:
        """Adaptive per frame: random bytes would only grow under zlib, so
        `Packet.encode` clears the flag and sends the raw msgpack bytes —
        and the receiver, keying off the frame itself, reads them fine."""
        channel_a, channel_b, store_a = self._channels()
        session = store_a.all_sessions()[0]
        session.peer_compression = True
        rng = random.Random(42)
        payload: dict[str, Any] = {"blob": bytes(rng.getrandbits(8) for _ in range(4096))}

        frame = channel_a.seal(session, PacketType.CHUNK_DATA, payload)  # type: ignore[arg-type]
        packet, _ = channel_b.open(frame)

        assert packet.payload == payload
        assert not packet.header.flags & PACKET_FLAG_COMPRESSED

    def test_compressible_frame_is_smaller_than_the_raw_one(self) -> None:
        channel_a, _, store_a = self._channels()
        session = store_a.all_sessions()[0]
        payload = _chunk_payload()

        raw_frame = channel_a.seal(session, PacketType.CHUNK_DATA, payload)
        session.peer_compression = True
        compressed_frame = channel_a.seal(session, PacketType.CHUNK_DATA, payload)

        assert len(compressed_frame) < len(raw_frame) / 2

    def test_tampered_compressed_frame_fails_authentication(self) -> None:
        """The flag lives inside the AEAD boundary — flipping ciphertext
        bytes is rejected by authentication, never mis-decoded."""
        channel_a, channel_b, store_a = self._channels()
        session = store_a.all_sessions()[0]
        session.peer_compression = True

        frame = bytearray(
            channel_a.seal(
                session,
                PacketType.CHUNK_DATA,
                {"data": b"x" * 2048},
            )
        )
        frame[-1] ^= 0xFF

        with pytest.raises(ReplayProtectionError):
            channel_b.open(bytes(frame))


class TestCrossPortCompression:
    """Negotiation on the manifest port, compression on the transfer port.

    This is the integration claim the whole design rests on: the two ports
    share one session store, so a capability recorded while serving a
    manifest request changes how chunk pushes are sealed — with no extra
    round trip and no per-connection state.
    """

    async def test_negotiated_manifest_enables_compressed_chunk_push(self, tmp_path: Path) -> None:
        root_b = tmp_path / "root-b"
        root_b.mkdir()
        store_a, store_b = stores_with_pair(
            initiator_transfer_port=0,
            initiator_manifest_port=19430,
            responder_transfer_port=19429,
            responder_manifest_port=19431,
        )
        transport_a_manifest = TcpManifestExchangeTransport(
            "dev-a",
            "127.0.0.1",
            19430,
            CIPHER,
            store_a,
            FileChunkRepository(storage_dir=tmp_path / "manifests-a"),
            tmp_path / "root-a",
        )
        transport_b_manifest = TcpManifestExchangeTransport(
            "dev-b",
            "127.0.0.1",
            19431,
            CIPHER,
            store_b,
            FileChunkRepository(storage_dir=tmp_path / "manifests-b"),
            root_b,
        )
        transport_b_transfer = TcpTransferTransport("dev-b", "127.0.0.1", 19429, CIPHER, store_b)
        transport_a_transfer = TcpTransferTransport("dev-a", "127.0.0.1", 0, CIPHER, store_a)

        await transport_a_manifest.start()
        await transport_b_manifest.start()
        await transport_b_transfer.start()
        try:
            # One ordinary manifest exchange negotiates both directions.
            assert (
                await transport_a_manifest.request_manifest(_peer("dev-b", 19431), "x.txt") is None
            )
            session_a = store_a.all_sessions()[0]
            assert session_a.peer_compression is True

            text = b"line of log output that repeats and repeats\n" * 4096
            chunk = Chunk(
                metadata=ChunkMetadata(
                    chunk_id="c-1",
                    index=0,
                    size=len(text),
                    offset=0,
                    chunk_hash=ChunkHash(ChunkAlgorithm.SHA256, "a" * 64),
                ),
                data=text,
            )
            await transport_a_transfer.send_chunk(
                _peer("dev-b", 19429), chunk, relative_path="big.log", total_chunks=1
            )

            received = [
                c async for c in transport_b_transfer.request_chunks(_peer("dev-a", 0), ["a" * 64])
            ]
            assert len(received) == 1
            assert received[0].data == text
        finally:
            await transport_a_transfer.stop()
            await transport_b_transfer.stop()
            await transport_a_manifest.stop()
            await transport_b_manifest.stop()
