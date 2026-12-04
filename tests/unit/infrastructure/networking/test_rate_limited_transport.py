"""Unit tests for the bandwidth-limited transport decorator (ADR-0031).

The decorator is pinned on its *delegation and accounting*, not on its
speed: every chunk send spends its payload size from the upload
bucket, every pulled chunk spends its size from the download bucket,
pushes arriving from peers pass through untouched (the sender's
limiter already paced them), and the lifecycle methods reach the
inner transport. Speed itself is the token bucket's job and is tested
in ``tests/unit/shared/test_rate_limit.py``.
"""

from __future__ import annotations

from securesync.domain.chunk import Chunk, ChunkHash, ChunkMetadata
from securesync.domain.conflict import VersionVector
from securesync.domain.networking import (
    Peer,
    PeerAddress,
    PeerCapabilities,
    PeerIdentity,
)
from securesync.domain.transfer import IncomingPush
from securesync.infrastructure.networking.rate_limited_transport import (
    RateLimitedTransferTransport,
)
from tests.doubles import FakeTransferTransport


def _peer(device_id: str = "device-b") -> Peer:
    return Peer(
        identity=PeerIdentity(device_id, f"host-{device_id}", f"fp-{device_id}"),
        address=PeerAddress("127.0.0.1", 9000),
        capabilities=PeerCapabilities("1.0"),
    )


def _chunk(chunk_id: str, size: int) -> Chunk:
    return Chunk(
        metadata=ChunkMetadata(
            chunk_id=chunk_id,
            index=0,
            size=size,
            offset=0,
        ),
        data=b"x" * size,
    )


class RecordingLimiter:
    """Duck-typed stand-in for the token bucket: records acquire sizes."""

    def __init__(self) -> None:
        """Start with an empty record."""
        self.acquired: list[int] = []

    async def acquire(self, n_bytes: int) -> None:
        """Record the requested size; never wait."""
        self.acquired.append(n_bytes)


def _transport() -> (
    tuple[RateLimitedTransferTransport, FakeTransferTransport, RecordingLimiter, RecordingLimiter]
):
    inner = FakeTransferTransport()
    upload = RecordingLimiter()
    download = RecordingLimiter()
    return RateLimitedTransferTransport(inner, upload, download), inner, upload, download


async def test_send_chunk_acquires_the_chunk_size_then_delegates() -> None:
    wrapped, inner, upload, _ = _transport()
    chunk = _chunk("c1", 4096)

    await wrapped.send_chunk(_peer(), chunk, relative_path="a.txt", total_chunks=1)

    assert upload.acquired == [4096]
    assert [device for device, _, _, _ in inner.sent] == ["device-b"]


async def test_send_chunk_forwards_all_arguments() -> None:
    wrapped, inner, _, _ = _transport()
    chunk = _chunk("c1", 10)

    await wrapped.send_chunk(
        _peer(),
        chunk,
        relative_path="docs/report.md",
        total_chunks=7,
        version_vector=VersionVector({"device-a": 3}),
        # ADR-0032: the resume keys must reach the inner transport too.
        manifest_fingerprint="deadbeef",
        push_id="attempt-1",
    )

    _, sent_chunk, path, total = inner.sent[0]
    assert sent_chunk is chunk
    assert path == "docs/report.md"
    assert total == 7
    assert inner.last_resume_keys == {
        "manifest_fingerprint": "deadbeef",
        "push_id": "attempt-1",
    }


async def test_request_chunks_acquires_each_yielded_chunk() -> None:
    wrapped, inner, _, download = _transport()
    inner.inbox["device-b"] = [
        _chunk("c1", 100).with_hash(ChunkHash("sha256", "a" * 64)),
        _chunk("c2", 200).with_hash(ChunkHash("sha256", "b" * 64)),
    ]

    received = [chunk async for chunk in wrapped.request_chunks(_peer(), ["a" * 64, "b" * 64])]

    assert [c.metadata.chunk_id for c in received] == ["c1", "c2"]
    assert download.acquired == [100, 200]


async def test_receive_pushes_passes_through_without_acquiring() -> None:
    """Inbound pushes are paced by the *sender's* limiter, not ours."""
    wrapped, inner, upload, download = _transport()
    inner.pushes = [
        IncomingPush(
            relative_path="a.txt",
            total_chunks=1,
            chunk=_chunk("c1", 500),
            version_vector=None,
        )
    ]

    received = [push async for push in wrapped.receive_pushes()]

    assert [push.chunk.metadata.chunk_id for push in received] == ["c1"]
    assert upload.acquired == []
    assert download.acquired == []


async def test_start_and_stop_delegate_to_the_inner_transport() -> None:
    wrapped, inner, _, _ = _transport()

    class Lifecycle:
        def __init__(self) -> None:
            self.started = False
            self.stopped = False

        async def start(self) -> None:
            self.started = True

        async def stop(self) -> None:
            self.stopped = True

    inner_lifecycle = Lifecycle()
    limited = RateLimitedTransferTransport(
        inner_lifecycle,  # type: ignore[arg-type]
        RecordingLimiter(),
        RecordingLimiter(),
    )

    await limited.start()
    await limited.stop()

    assert inner_lifecycle.started is True
    assert inner_lifecycle.stopped is True
    # The fake transport's own lifecycle was never touched.
    assert inner.sent == []


async def test_submits_are_ordered_after_the_acquire() -> None:
    """The acquire must complete before the bytes leave the process."""
    order: list[str] = []

    class OrderRecordingLimiter:
        async def acquire(self, n_bytes: int) -> None:
            order.append(f"acquire:{n_bytes}")

    class OrderRecordingInner(FakeTransferTransport):
        async def send_chunk(
            self,
            peer: Peer,
            chunk: Chunk,
            *,
            relative_path: str,
            total_chunks: int,
            version_vector: VersionVector | None = None,
            manifest_fingerprint: str | None = None,
            push_id: str | None = None,
        ) -> None:
            order.append("send")
            await super().send_chunk(
                peer,
                chunk,
                relative_path=relative_path,
                total_chunks=total_chunks,
                version_vector=version_vector,
                manifest_fingerprint=manifest_fingerprint,
                push_id=push_id,
            )

    wrapped = RateLimitedTransferTransport(
        OrderRecordingInner(),
        OrderRecordingLimiter(),  # type: ignore[arg-type]
        RecordingLimiter(),
    )

    await wrapped.send_chunk(_peer(), _chunk("c1", 64), relative_path="a.txt", total_chunks=1)

    assert order == ["acquire:64", "send"]
