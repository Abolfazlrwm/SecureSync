"""Unit tests for the wire protocol."""

import random
import time
import zlib
from dataclasses import replace

import msgpack  # type: ignore[import-untyped]
import pytest

from securesync.core import protocol as protocol_module
from securesync.core.protocol import (
    CURRENT_VERSION,
    PACKET_FLAG_COMPRESSED,
    ZLIB_COMPRESSION_LEVEL,
    InvalidHeaderError,
    Packet,
    PacketHeader,
    PacketType,
    PayloadDecompressionError,
    PayloadIntegrityError,
    make_header,
)


def test_packet_header_packing_unpacking() -> None:
    header = PacketHeader(
        version=1,
        packet_type=PacketType.HELLO,
        flags=0x01,
        message_id=12345,
        payload_length=100,
        timestamp=1600000000,
        crc32=0xDEADBEEF,
    )

    packed = header.pack()
    assert len(packed) == 32

    unpacked = PacketHeader.unpack(packed)
    assert unpacked == header


def test_unpack_invalid_magic() -> None:
    bad_data = bytearray(32)
    # Leave magic as 0
    with pytest.raises(InvalidHeaderError, match="Invalid magic number"):
        PacketHeader.unpack(bytes(bad_data))


def test_unpack_invalid_size() -> None:
    with pytest.raises(InvalidHeaderError, match="Invalid header size"):
        PacketHeader.unpack(b"too short")


class TestPacketEncodeDecode:
    """Tests for `Packet.encode`/`Packet.decode` round-tripping and integrity."""

    def test_round_trip_preserves_payload_and_type(self) -> None:
        header = make_header(PacketType.CHUNK_DATA, message_id=7)
        packet = Packet(header=header, payload={"chunk_id": "abc123", "index": 4})

        decoded = Packet.decode(packet.encode())

        assert decoded.payload == packet.payload
        assert decoded.header.packet_type == PacketType.CHUNK_DATA
        assert decoded.header.message_id == 7

    def test_encode_computes_real_payload_length_and_crc(self) -> None:
        """`encode` fills in `payload_length`/`crc32` even if the header had 0."""
        header = make_header(PacketType.HELLO, message_id=1)
        assert header.payload_length == 0
        assert header.crc32 == 0

        encoded = Packet(header=header, payload={"a": 1}).encode()

        decoded_header = PacketHeader.unpack(encoded[:32])
        assert decoded_header.payload_length > 0
        assert decoded_header.crc32 != 0

    def test_decode_rejects_tampered_payload(self) -> None:
        """A single flipped byte in the payload fails CRC verification."""
        encoded = bytearray(
            Packet(header=make_header(PacketType.HELLO, message_id=1), payload={"a": 1}).encode()
        )
        encoded[-1] ^= 0xFF

        with pytest.raises(PayloadIntegrityError):
            Packet.decode(bytes(encoded))

    def test_decode_rejects_truncated_payload(self) -> None:
        """A payload shorter than `header.payload_length` claims is rejected."""
        encoded = Packet(
            header=make_header(PacketType.HELLO, message_id=1), payload={"a": 1}
        ).encode()

        with pytest.raises(PayloadIntegrityError):
            Packet.decode(encoded[:-1])


class TestPacketCompression:
    """ADR-0029: the self-describing compressed-payload flag.

    The flag lives in the (authenticated) inner header, the CRC covers the
    bytes as transmitted, and decompression is bounded — every one of those
    choices is load-bearing and tested here against real bytes.
    """

    @staticmethod
    def _compressible_payload() -> dict[str, object]:
        # Roughly what a manifest or a text-chunk push carries: repetitive,
        # structured, and therefore what zlib wins on.
        return {"lines": ["the quick brown fox\n" * 64], "index": 3}

    def test_compressible_payload_round_trips_with_flag_set(self) -> None:
        header = make_header(PacketType.CHUNK_DATA, message_id=9, flags=PACKET_FLAG_COMPRESSED)
        payload = self._compressible_payload()

        encoded = Packet(header=header, payload=payload).encode()  # type: ignore[arg-type]
        decoded = Packet.decode(encoded)

        assert decoded.payload == payload
        assert decoded.header.flags & PACKET_FLAG_COMPRESSED

    def test_compressed_frame_is_smaller_than_the_raw_msgpack(self) -> None:
        payload = self._compressible_payload()
        raw = len(msgpack.packb(payload))

        compressed_encoded = Packet(
            header=make_header(PacketType.CHUNK_DATA, message_id=9, flags=PACKET_FLAG_COMPRESSED),
            payload=payload,  # type: ignore[arg-type]
        ).encode()

        wire_payload_len = PacketHeader.unpack(compressed_encoded[:32]).payload_length
        assert wire_payload_len < raw

    def test_incompressible_payload_travels_raw_with_flag_cleared(self) -> None:
        """Adaptive rule: when zlib does not shrink the payload, the flag is
        cleared and the raw msgpack bytes go out — the frame never says
        "compressed" while carrying bytes that are not."""
        rng = random.Random(20261203)
        payload = {"blob": bytes(rng.getrandbits(8) for _ in range(2048))}

        encoded = Packet(
            header=make_header(PacketType.CHUNK_DATA, message_id=1, flags=PACKET_FLAG_COMPRESSED),
            payload=payload,  # type: ignore[arg-type]
        ).encode()

        wire_header = PacketHeader.unpack(encoded[:32])
        assert not wire_header.flags & PACKET_FLAG_COMPRESSED
        decoded = Packet.decode(encoded)
        assert decoded.payload == payload

    def test_no_flag_means_no_compression_attempt(self) -> None:
        """A header built without the flag produces the exact pre-0029 bytes."""
        payload = self._compressible_payload()
        legacy = Packet(header=make_header(PacketType.HELLO, message_id=2), payload=payload)  # type: ignore[arg-type]
        assert PacketHeader.unpack(legacy.encode()[:32]).flags == 0

    def test_tampered_compressed_payload_fails_crc_before_decompression(self) -> None:
        """CRC protects the compressed bytes as transmitted — a flip is
        caught by the integrity check, never fed to zlib."""
        header = make_header(PacketType.CHUNK_DATA, message_id=5, flags=PACKET_FLAG_COMPRESSED)
        encoded = bytearray(
            Packet(header=header, payload=self._compressible_payload()).encode()  # type: ignore[arg-type]
        )
        encoded[-1] ^= 0xFF

        with pytest.raises(PayloadIntegrityError):
            Packet.decode(bytes(encoded))

    def test_invalid_zlib_with_valid_crc_is_a_decompression_error(self) -> None:
        """Corrupt-but-CRC-consistent bytes (a buggy peer) fail cleanly
        instead of surfacing as an opaque msgpack error."""
        garbage = b"definitely-not-a-zlib-stream"
        header = PacketHeader(
            version=CURRENT_VERSION,
            packet_type=PacketType.CHUNK_DATA,
            flags=PACKET_FLAG_COMPRESSED,
            message_id=11,
            payload_length=len(garbage),
            timestamp=int(time.time() * 1000),
            crc32=zlib.crc32(garbage),
        )

        with pytest.raises(PayloadDecompressionError):
            Packet.decode(header.pack() + garbage)

    def test_decompression_bomb_is_refused_at_the_ceiling(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A small frame that expands past the ceiling is rejected, so the
        4-byte length prefix can no longer drive unbounded allocation."""
        bomb_payload = b"\x00" * (64 * 1024)  # compresses to a few hundred bytes
        header = PacketHeader(
            version=CURRENT_VERSION,
            packet_type=PacketType.CHUNK_DATA,
            flags=PACKET_FLAG_COMPRESSED,
            message_id=13,
            payload_length=0,  # filled below with the real compressed length
            timestamp=int(time.time() * 1000),
            crc32=0,
        )
        compressed = zlib.compress(bomb_payload, ZLIB_COMPRESSION_LEVEL)
        header = replace(header, payload_length=len(compressed), crc32=zlib.crc32(compressed))

        monkeypatch.setattr(protocol_module, "MAX_DECOMPRESSED_PAYLOAD", 1024)
        with pytest.raises(PayloadDecompressionError, match="ceiling"):
            Packet.decode(header.pack() + compressed)

    def test_truncated_zlib_stream_is_refused(self) -> None:
        """A stream that never terminates inside the ceiling (bomb or
        truncation) is refused — msgpack must never see partial output."""
        payload = b"A" * 4096
        compressed = zlib.compress(payload, ZLIB_COMPRESSION_LEVEL)
        truncated = compressed[:-4]
        header = PacketHeader(
            version=CURRENT_VERSION,
            packet_type=PacketType.CHUNK_DATA,
            flags=PACKET_FLAG_COMPRESSED,
            message_id=15,
            payload_length=len(truncated),
            timestamp=int(time.time() * 1000),
            crc32=zlib.crc32(truncated),
        )

        with pytest.raises(PayloadDecompressionError):
            Packet.decode(header.pack() + truncated)

    def test_trailing_bytes_after_the_zlib_stream_are_refused(self) -> None:
        compressed = zlib.compress(b"compact" * 128, ZLIB_COMPRESSION_LEVEL)
        trailing = compressed + b"junk"
        header = PacketHeader(
            version=CURRENT_VERSION,
            packet_type=PacketType.CHUNK_DATA,
            flags=PACKET_FLAG_COMPRESSED,
            message_id=17,
            payload_length=len(trailing),
            timestamp=int(time.time() * 1000),
            crc32=zlib.crc32(trailing),
        )

        with pytest.raises(PayloadDecompressionError, match="trailing"):
            Packet.decode(header.pack() + trailing)

    def test_realistic_chunk_push_round_trips(self) -> None:
        """A 1 MiB text chunk under the real wire path: flag in, payload
        intact out, and the wire actually got smaller."""
        text = (b"def handler(event):\n    return event.get('path', None)\n" * 19000)[: 1024 * 1024]
        payload = {
            "chunk_id": "c-42",
            "index": 2,
            "size": len(text),
            "offset": 2 * 1024 * 1024,
            "data": text,
        }
        raw = len(msgpack.packb(payload))

        encoded = Packet(
            header=make_header(PacketType.CHUNK_DATA, message_id=19, flags=PACKET_FLAG_COMPRESSED),
            payload=payload,  # type: ignore[arg-type]
        ).encode()
        decoded = Packet.decode(encoded)

        assert decoded.payload["data"] == text
        wire_payload_len = PacketHeader.unpack(encoded[:32]).payload_length
        assert wire_payload_len < raw / 2  # text this repetitive compresses far below half
