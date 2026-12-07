"""A bandwidth-limited wrapper around any TransferTransport (ADR-0031).

The limiter lives at the port seam, not inside the TCP adapter, for
the same reason every other cross-cutting concern here does: the port
already defines the unit of work (a chunk send, a chunk received), so
wrapping it costs nothing for new transports and keeps the TCP code
free of policy. ``TcpTransferTransport`` stays byte-plumbing; this
decorator is the single place the "how fast may I go" decision is
made.

Two directions, two buckets, one configured limit each:

* **Upload** — every ``send_chunk`` acquires the chunk's payload size
  before the frame goes out. This caps pushes (ADR-0023/0024) and the
  send half of pulls.
* **Download** — ``request_chunks`` acquires each chunk's size as it
  is yielded. This caps the receive half of pulls. Unsolicited
  *pushes* are deliberately not limited here: the sending peer's own
  limiter already paces them, and throttling after the bytes are on
  the wire would only buffer delay into a receiver that cannot speed
  the sender up.

With ``bandwidth_limit_mib_s: 0`` (the default) bootstrap does not
wrap the transport at all — no limiter object exists on the hot path,
and the decorator is not even constructed.
"""

from __future__ import annotations

from collections.abc import AsyncIterator

import structlog

from securesync.domain.chunk import Chunk
from securesync.domain.config import Configuration
from securesync.domain.conflict import VersionVector
from securesync.domain.networking import Peer
from securesync.domain.transfer import IncomingPush, TransferTransport
from securesync.shared.rate_limit import TokenBucketRateLimiter

logger = structlog.get_logger()


class RateLimitedTransferTransport(TransferTransport):
    """Decorates a transport, pacing sends and pull-receives (ADR-0031).

    Args:
        inner: The real transport (today the TCP one; anything else
            implementing the port slots in unchanged).
        upload: The bucket for outgoing chunk bytes.
        download: The bucket for incoming chunk bytes on pulls.
    """

    def __init__(
        self,
        inner: TransferTransport,
        upload: TokenBucketRateLimiter,
        download: TokenBucketRateLimiter,
    ) -> None:
        """Initialize with the transport to pace and the two buckets."""
        self._inner = inner
        self._upload = upload
        self._download = download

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
        """See :meth:`TransferTransport.send_chunk`; paced by the upload bucket."""
        await self._upload.acquire(chunk.metadata.size)
        await self._inner.send_chunk(
            peer,
            chunk,
            relative_path=relative_path,
            total_chunks=total_chunks,
            version_vector=version_vector,
            manifest_fingerprint=manifest_fingerprint,
            push_id=push_id,
        )

    async def request_chunks(self, peer: Peer, chunk_hashes: list[str]) -> AsyncIterator[Chunk]:
        """See :meth:`TransferTransport.request_chunks`; paced by the download bucket."""
        async for chunk in self._inner.request_chunks(peer, chunk_hashes):
            await self._download.acquire(chunk.metadata.size)
            yield chunk

    async def receive_pushes(self) -> AsyncIterator[IncomingPush]:
        """See :meth:`TransferTransport.receive_pushes`; deliberately unpaced."""
        async for push in self._inner.receive_pushes():
            yield push

    async def start(self) -> None:
        """See the concrete transport's ``start``; the wrapper adds no listeners."""
        await self._inner.start()  # type: ignore[attr-defined]

    async def stop(self) -> None:
        """See the concrete transport's ``stop``."""
        await self._inner.stop()  # type: ignore[attr-defined]


def configure_transfer(
    inner: TransferTransport, config: Configuration
) -> tuple[TransferTransport, TokenBucketRateLimiter | None]:
    """Build process-local upload/download buckets for daemon or one-shot sync."""
    limit = config.network.bandwidth_limit_mib_s
    if limit == 0:
        return inner, None
    rate = limit * 1024 * 1024
    storage = config.storage
    # A CDC chunk may be four times its target mean. The fixed-size
    # setting has no bearing on that maximum.
    burst = (
        4 * storage.cdc_avg_chunk_size
        if storage.chunking_strategy == "content-defined"
        else 2 * storage.chunk_size
    )
    download = TokenBucketRateLimiter(rate, burst)
    logger.info("bandwidth_limit_enabled", mib_per_second=limit, burst_bytes=burst)
    return (
        RateLimitedTransferTransport(inner, TokenBucketRateLimiter(rate, burst), download),
        download,
    )
