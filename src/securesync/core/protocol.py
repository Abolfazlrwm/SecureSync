"""Binary wire protocol for SecureSync.

Defines the header layout, packet types, and serialization logic for
peer-to-peer communication.
"""

from __future__ import annotations

import struct
import time
import zlib
from dataclasses import dataclass, replace
from enum import IntEnum, unique
from typing import Any, Final

import msgpack  # type: ignore[import-untyped]

MAGIC: Final = 0x53594E43  # "SYNC"
HEADER_SIZE: Final = 32
#: Wire-protocol version. Bumped 1 -> 2 in Step 1d for the replay-protection
#: frame (plaintext session_id, deterministic nonce, AAD-bound metadata).
#: v1 and v2 peers cannot interoperate; see docs/protocol.md.
CURRENT_VERSION: Final = 2

#: Header ``flags`` bit: the payload following the header is zlib-compressed
#: msgpack rather than raw msgpack (ADR-0029). The flag lives inside the AEAD-
#: encrypted inner header, so an attacker cannot flip it without breaking
#: authentication, and it is *self-describing*: the receiver decides whether to
#: decompress from the frame itself, never from session state, which makes the
#: feature immune to cross-connection ordering races.
PACKET_FLAG_COMPRESSED: Final = 0x01
#: zlib level used when a frame is compressed (ADR-0029). Level 1 over level 6:
#: at 4 MiB chunk sizes the CPU cost of higher levels starts competing with
#: the LAN itself (~300+ MB/s for level 1 versus ~30-100 MB/s for level 6),
#: while the size difference on real payloads is small. Measured, not guessed:
#: see ``benchmarks/bench_compression.py``.
ZLIB_COMPRESSION_LEVEL: Final = 1
#: Ceiling on the *decompressed* size of one packet payload. Compression turns
#: a length-checked wire message (``message_io.MAX_MESSAGE_SIZE``) into an
#: amplification vector: a small frame can announce honest wire bytes and still
#: expand to gigabytes — a zlib bomb. ``Packet.decode`` refuses any payload
#: that claims more than this many decompressed bytes, which also keeps the
#: memory ceiling of the pre-compression protocol unchanged. Duplicated as a
#: plain literal rather than imported from ``message_io`` to keep the import
#: direction one-way (message_io imports protocol for its error types).
MAX_DECOMPRESSED_PAYLOAD: Final = 128 * 1024 * 1024


@unique
class PacketType(IntEnum):
    """Supported packet types for the wire protocol."""

    HELLO = 0x01
    KEY_EXCHANGE = 0x02
    AUTH = 0x03
    FILE_MANIFEST = 0x10
    CHUNK_REQUEST = 0x11
    CHUNK_DATA = 0x12
    FILE_DELETE = 0x13
    HEARTBEAT = 0x20
    PEER_LIST = 0x21
    ERROR = 0xF0
    CLOSE = 0xFF


class ProtocolError(Exception):
    """Base class for all wire-protocol errors."""


class InvalidHeaderError(ProtocolError):
    """Raised when a header is the wrong size or has a bad magic number."""


class PayloadIntegrityError(ProtocolError):
    """Raised when a decoded payload's CRC32 doesn't match its header."""


class PayloadDecompressionError(ProtocolError):
    """Raised when a compressed payload cannot be decompressed.

    Two distinct causes share this error: genuinely corrupt bytes (a peer
    bug — CRC can't catch a compressor/decompressor mismatch) and a
    decompression-bomb attempt (a frame that expands past
    :data:`MAX_DECOMPRESSED_PAYLOAD`). Either way the packet is not
    decoded; callers treat it exactly like any other malformed wire
    message.
    """


@dataclass(frozen=True, slots=True)
class PacketHeader:
    """The fixed-size 32-byte binary header.

    Attributes:
        version: Protocol version.
        packet_type: The type of packet.
        flags: Bitfield for compression, encryption, etc.
        message_id: Unique ID for request/response correlation.
        payload_length: Length of the following payload.
        timestamp: Sender's Unix timestamp in ms.
        crc32: CRC32 of the payload.
    """

    version: int
    packet_type: PacketType
    flags: int
    message_id: int
    payload_length: int
    timestamp: int
    crc32: int

    def pack(self) -> bytes:
        """Serialize the header to 32 bytes."""
        return struct.pack(
            ">IBBHQIQI",
            MAGIC,
            self.version,
            self.packet_type.value,
            self.flags,
            self.message_id,
            self.payload_length,
            self.timestamp,
            self.crc32,
        )

    @classmethod
    def unpack(cls, data: bytes) -> PacketHeader:
        """Deserialize a 32-byte header.

        Raises:
            InvalidHeaderError: If ``data`` isn't 32 bytes, or its
                magic number doesn't match :data:`MAGIC`.
        """
        if len(data) != HEADER_SIZE:
            raise InvalidHeaderError(f"Invalid header size: {len(data)}")

        magic, version, p_type, flags, msg_id, p_len, ts, crc = struct.unpack(">IBBHQIQI", data)

        if magic != MAGIC:
            raise InvalidHeaderError(f"Invalid magic number: {hex(magic)}")

        return cls(
            version=version,
            packet_type=PacketType(p_type),
            flags=flags,
            message_id=msg_id,
            payload_length=p_len,
            timestamp=ts,
            crc32=crc,
        )


@dataclass(frozen=True, slots=True)
class Packet:
    """A complete SecureSync packet (header + payload)."""

    header: PacketHeader
    payload: dict[str, Any]

    def encode(self) -> bytes:
        """Encode the packet to binary.

        ``header.payload_length`` and ``header.crc32`` are recomputed
        from the actual serialized payload before encoding — a header
        built with stale or placeholder values (e.g. ``payload_length=0``)
        is corrected automatically, so callers never need to compute
        either field themselves.

        When the header carries :data:`PACKET_FLAG_COMPRESSED`, the
        msgpack payload is zlib-compressed *before* the CRC is computed —
        the CRC protects the bytes as they travel, and the receiver
        inflates only after that check passes (ADR-0029). The compression
        is adaptive per frame: if compressing does not actually shrink
        the payload (random bytes grow slightly under zlib), the flag is
        cleared and the raw msgpack bytes are sent instead, so an
        incompressible payload costs nothing but the failed attempt.
        Whether to *try* at all is the sender's policy decision —
        ``SecureChannel.seal`` sets the flag only on sessions whose peer
        announced it can decompress, which is what keeps v1.8.0 peers
        (whose ``Packet.decode`` ignores ``flags``) out of trouble.

        Returns:
            The encoded header (32 bytes) followed by the payload —
            compressed when the flag survived, raw msgpack otherwise.
        """
        msgpack_bytes: bytes = msgpack.packb(self.payload)
        flags = self.header.flags
        compressed: bytes | None = None
        if flags & PACKET_FLAG_COMPRESSED:
            candidate = zlib.compress(msgpack_bytes, ZLIB_COMPRESSION_LEVEL)
            if len(candidate) < len(msgpack_bytes):
                compressed = candidate
            else:
                # Not worth the wire bytes — send raw and clear the flag so
                # the frame stays self-describing (no flag without
                # compressed bytes, no compressed bytes without the flag).
                flags &= ~PACKET_FLAG_COMPRESSED
        payload_bytes: bytes = compressed if compressed is not None else msgpack_bytes
        header = replace(
            self.header,
            flags=flags,
            payload_length=len(payload_bytes),
            crc32=zlib.crc32(payload_bytes),
        )
        return header.pack() + payload_bytes

    @classmethod
    def decode(cls, data: bytes) -> Packet:
        """Decode a complete packet (header + payload) from binary.

        Args:
            data: The full packet bytes, as produced by :meth:`encode`.

        Returns:
            The decoded :class:`Packet`.

        Raises:
            InvalidHeaderError: If the header is malformed.
            PayloadIntegrityError: If the payload's CRC32 doesn't
                match the header, or its length doesn't match
                ``header.payload_length``.
            PayloadDecompressionError: If the payload claims to be
                compressed but is not valid zlib, or decompresses past
                :data:`MAX_DECOMPRESSED_PAYLOAD` (a zlib bomb).
        """
        header = PacketHeader.unpack(data[:HEADER_SIZE])
        payload_bytes = data[HEADER_SIZE : HEADER_SIZE + header.payload_length]

        if len(payload_bytes) != header.payload_length:
            raise PayloadIntegrityError(
                f"expected {header.payload_length} payload bytes, got {len(payload_bytes)}"
            )
        if zlib.crc32(payload_bytes) != header.crc32:
            raise PayloadIntegrityError("payload CRC32 does not match header")

        if header.flags & PACKET_FLAG_COMPRESSED:
            payload_bytes = _inflate_bounded(payload_bytes)

        payload: dict[str, Any] = msgpack.unpackb(payload_bytes, raw=False)
        return cls(header=header, payload=payload)


def _inflate_bounded(payload_bytes: bytes) -> bytes:
    """Decompress one compressed payload, refusing to inflate a bomb.

    zlib offers no output-size bound up front, so the decompression is
    streamed with ``decompressobj`` and cut off at
    :data:`MAX_DECOMPRESSED_PAYLOAD`: the moment the expanded output
    would exceed the ceiling — or the stream fails to terminate cleanly
    within it — the packet is rejected. A 4-byte length prefix can
    honestly describe 128 MiB of wire bytes that expand to terabytes;
    this bound is what keeps that from becoming a memory-exhaustion
    vector (ADR-0029).

    Raises:
        PayloadDecompressionError: On malformed zlib data, on trailing
            bytes after the stream ends, or when the decompressed size
            exceeds the ceiling.
    """
    inflater = zlib.decompressobj()
    try:
        expanded = inflater.decompress(payload_bytes, MAX_DECOMPRESSED_PAYLOAD)
    except zlib.error as exc:
        raise PayloadDecompressionError(f"payload is not valid zlib data: {exc}") from exc

    if len(expanded) > MAX_DECOMPRESSED_PAYLOAD:
        raise PayloadDecompressionError(
            f"decompressed payload exceeds {MAX_DECOMPRESSED_PAYLOAD} bytes — refused"
        )
    if not inflater.eof:
        # Either the ceiling cut the stream short (a bomb, or a payload
        # larger than we are ever willing to hold) or the peer truncated
        # the stream. Both are refusal-worthy: a legitimate sender never
        # needs a payload past the ceiling, and accepting a truncated one
        # would hand msgpack garbage that fails far less diagnosably.
        raise PayloadDecompressionError(
            "compressed payload did not decompress within the size ceiling"
        )
    if inflater.unused_data:
        raise PayloadDecompressionError("trailing bytes after the zlib stream")
    return expanded


def make_header(packet_type: PacketType, message_id: int, *, flags: int = 0) -> PacketHeader:
    """Build a header with a real timestamp and placeholder length/CRC.

    ``payload_length`` and ``crc32`` are filled in by :meth:`Packet.encode`
    from the actual payload, so callers pass ``0`` for both here.

    Args:
        packet_type: The type of packet this header describes.
        message_id: Unique ID for request/response correlation.
        flags: Optional bitfield (compression, encryption, etc.).

    Returns:
        A :class:`PacketHeader` ready to pair with a payload in a :class:`Packet`.
    """
    return PacketHeader(
        version=CURRENT_VERSION,
        packet_type=packet_type,
        flags=flags,
        message_id=message_id,
        payload_length=0,
        timestamp=int(time.time() * 1000),
        crc32=0,
    )
