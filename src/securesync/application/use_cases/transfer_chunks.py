"""Use cases for transferring chunks between peers."""

from __future__ import annotations

from collections.abc import AsyncIterator, Sequence

import structlog

from securesync.domain.chunk import Chunk
from securesync.domain.conflict import VersionVector
from securesync.domain.networking import Peer
from securesync.domain.transfer import TransferTransport

logger = structlog.get_logger()


class DownloadChunksUseCase:
    """Orchestrates downloading chunks from a peer."""

    def __init__(self, transport: TransferTransport) -> None:
        self._transport = transport

    async def execute(self, peer: Peer, chunk_hashes: Sequence[str]) -> AsyncIterator[Chunk]:
        """Download multiple chunks from a peer.

        Args:
            peer: The peer to download from.
            chunk_hashes: Hashes of the chunks to request.

        Yields:
            The downloaded chunks.
        """
        logger.info("download_started", peer_id=peer.device_id, chunk_count=len(chunk_hashes))

        async for chunk in self._transport.request_chunks(peer, list(chunk_hashes)):
            yield chunk

        logger.info("download_finished", peer_id=peer.device_id)


class UploadChunksUseCase:
    """Orchestrates uploading chunks to a peer."""

    def __init__(self, transport: TransferTransport) -> None:
        self._transport = transport

    async def execute(
        self,
        peer: Peer,
        chunks: AsyncIterator[Chunk],
        *,
        relative_path: str,
        total_chunks: int,
        version_vector: VersionVector | None = None,
        manifest_fingerprint: str | None = None,
        push_id: str | None = None,
    ) -> None:
        """Upload chunks to a peer.

        Args:
            peer: The peer to upload to.
            chunks: An iterator of chunks to send. All chunks in one
                call must belong to the same file.
            relative_path: The file these chunks belong to, relative
                to the sync root — the receiving side needs this to
                know where to reconstruct the file (see
                `IncomingPush` and ADR-0026).
            total_chunks: How many chunks this attempt declares — for
                a resumable sender (ADR-0032) the count actually being
                sent after filtering against the peer's parked
                partial, not the file's full chunk count.
            version_vector: This device's version vector for the
                file, if known, so the receiving side's
                `ReceivePushedFilesUseCase` can merge it instead of
                inventing one from scratch. `None` for legacy/no-version
                callers, matching ADR-0024's existing fallback pattern.
            manifest_fingerprint: Fingerprint of the file's complete
                manifest, or ``None`` for legacy senders. Sent with
                every chunk so a receiver holding a parked partial of
                the same layout can resume it (ADR-0032).
            push_id: This attempt's identifier, or ``None`` for legacy
                senders. The receiver counts arrivals per attempt to
                decide when the declared set is complete (ADR-0032).
        """
        logger.info("upload_started", peer_id=peer.device_id)

        count = 0
        async for chunk in chunks:
            await self._transport.send_chunk(
                peer,
                chunk,
                relative_path=relative_path,
                total_chunks=total_chunks,
                version_vector=version_vector,
                manifest_fingerprint=manifest_fingerprint,
                push_id=push_id,
            )
            count += 1

        logger.info("upload_finished", peer_id=peer.device_id, chunks_sent=count)
