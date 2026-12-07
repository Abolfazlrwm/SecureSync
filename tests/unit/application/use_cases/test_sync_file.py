"""Unit tests for SyncFileUseCase."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from securesync.application.use_cases.calculate_chunk_hashes import CalculateChunkHashesUseCase
from securesync.application.use_cases.chunk_file import ChunkFileUseCase
from securesync.application.use_cases.sync_file import LocalVersionProvider, SyncFileUseCase
from securesync.application.use_cases.transfer_chunks import UploadChunksUseCase
from securesync.domain.chunk import (
    Chunk,
    ChunkAlgorithm,
    ChunkCollection,
    ChunkHash,
    ChunkMetadata,
    collection_fingerprint,
)
from securesync.domain.chunk_exceptions import ChunkSourceAccessError
from securesync.domain.conflict import VersionVector
from securesync.domain.manifest_exchange import PartialInventory
from securesync.domain.networking import Peer, PeerAddress, PeerCapabilities, PeerIdentity
from securesync.infrastructure.chunking.local_file_reconstructor import LocalFileReconstructor
from securesync.infrastructure.chunking.sha256_hash_provider import SHA256HashProvider
from securesync.infrastructure.chunking.streaming_chunk_reader import (
    FixedSizeChunkingStrategy,
    StreamingChunkReader,
)
from tests.doubles import FakeChunkRepository, FakeManifestExchangeTransport, FakeTransferTransport


def _peer(device_id: str) -> Peer:
    return Peer(
        identity=PeerIdentity(device_id, f"host-{device_id}", f"fp-{device_id}"),
        address=PeerAddress("127.0.0.1", 9000),
        capabilities=PeerCapabilities("1.0"),
    )


def _use_case(
    manifest_exchange: FakeManifestExchangeTransport,
    transport: FakeTransferTransport,
    chunk_repository: FakeChunkRepository,
    local_version_provider: LocalVersionProvider | None = None,
) -> SyncFileUseCase:
    reader, hasher = StreamingChunkReader(), SHA256HashProvider()
    return SyncFileUseCase(
        manifest_exchange,
        ChunkFileUseCase(reader, hasher),
        CalculateChunkHashesUseCase(reader, hasher),
        UploadChunksUseCase(transport),
        chunk_repository,
        LocalFileReconstructor(),
        hasher,
        local_version_provider=local_version_provider,
    )


class TestPush:
    """Tests for SyncFileUseCase.push."""

    async def test_uploads_everything_when_peer_has_nothing(self, tmp_path: Path) -> None:
        sync_root = tmp_path / "root"
        sync_root.mkdir()
        (sync_root / "f.txt").write_bytes(b"hello world!")
        transport = FakeTransferTransport()
        use_case = _use_case(FakeManifestExchangeTransport(), transport, FakeChunkRepository())

        strategy = FixedSizeChunkingStrategy(chunk_size=4)
        result = await use_case.push(_peer("dev-b"), sync_root, "f.txt", strategy, chunk_size=4)

        assert result.transferred_count == len(transport.sent)
        assert result.transferred_count > 0

    async def test_uploads_nothing_when_peer_already_has_everything(self, tmp_path: Path) -> None:
        sync_root = tmp_path / "root"
        sync_root.mkdir()
        source_path = sync_root / "f.txt"
        source_path.write_bytes(b"hello world!")
        strategy = FixedSizeChunkingStrategy(chunk_size=4)

        # Build the real manifest for this file, then seed it as what the peer already has.
        calc = CalculateChunkHashesUseCase(StreamingChunkReader(), SHA256HashProvider())
        current = await calc.build_manifest(source_path, strategy, chunk_size=4)
        manifest_exchange = FakeManifestExchangeTransport()
        manifest_exchange.manifests[("dev-b", "f.txt")] = current
        transport = FakeTransferTransport()
        use_case = _use_case(manifest_exchange, transport, FakeChunkRepository())

        result = await use_case.push(_peer("dev-b"), sync_root, "f.txt", strategy, chunk_size=4)

        assert result.transferred_count == 0
        assert transport.sent == []

    async def test_saves_the_local_manifest_as_the_new_baseline(self, tmp_path: Path) -> None:
        sync_root = tmp_path / "root"
        sync_root.mkdir()
        (sync_root / "f.txt").write_bytes(b"hello world!")
        chunk_repository = FakeChunkRepository()
        use_case = _use_case(
            FakeManifestExchangeTransport(), FakeTransferTransport(), chunk_repository
        )

        strategy = FixedSizeChunkingStrategy(chunk_size=4)
        await use_case.push(_peer("dev-b"), sync_root, "f.txt", strategy, chunk_size=4)

        assert chunk_repository.save_calls == 1


class TestPull:
    """Tests for SyncFileUseCase.pull."""

    async def test_returns_zero_when_peer_has_no_manifest(self, tmp_path: Path) -> None:
        sync_root = tmp_path / "root"
        sync_root.mkdir()
        use_case = _use_case(
            FakeManifestExchangeTransport(), FakeTransferTransport(), FakeChunkRepository()
        )

        strategy = FixedSizeChunkingStrategy(chunk_size=4)
        result = await use_case.pull(_peer("dev-b"), sync_root, "f.txt", strategy, chunk_size=4)

        assert result.transferred_count == 0

    async def test_downloads_and_writes_missing_content(self, tmp_path: Path) -> None:
        sync_root = tmp_path / "root"
        sync_root.mkdir()
        destination = sync_root / "f.txt"  # does not exist locally yet
        chunk_hash = ChunkHash(
            algorithm=ChunkAlgorithm.SHA256,
            digest="3a6eb0790f39ac87c94f3856b2dd2c5d110e6811602261a9a923d3bb23adc8b7",  # noqa: E501  (sha256 of b"data")
        )
        metadata = ChunkMetadata("c1", 0, 4, 0, chunk_hash)
        peer_collection = ChunkCollection(
            source_path=Path("irrelevant"), chunk_size=4, total_size=4, chunks=(metadata,)
        )
        manifest_exchange = FakeManifestExchangeTransport()
        manifest_exchange.manifests[("dev-b", "f.txt")] = peer_collection
        manifest_exchange.chunks[("dev-b", "f.txt")] = [Chunk(metadata=metadata, data=b"data")]
        use_case = _use_case(manifest_exchange, FakeTransferTransport(), FakeChunkRepository())

        strategy = FixedSizeChunkingStrategy(chunk_size=4)
        result = await use_case.pull(_peer("dev-b"), sync_root, "f.txt", strategy, chunk_size=4)

        assert result.transferred_count == 1
        assert destination.read_bytes() == b"data"

    async def test_never_uploads_anything(self, tmp_path: Path) -> None:
        """pull() must not touch the transport at all — it only receives."""
        sync_root = tmp_path / "root"
        sync_root.mkdir()
        chunk_hash = ChunkHash(
            algorithm=ChunkAlgorithm.SHA256,
            digest="3a6eb0790f39ac87c94f3856b2dd2c5d110e6811602261a9a923d3bb23adc8b7",  # noqa: E501  (sha256 of b"data")
        )
        metadata = ChunkMetadata("c1", 0, 4, 0, chunk_hash)
        peer_collection = ChunkCollection(
            source_path=Path("irrelevant"), chunk_size=4, total_size=4, chunks=(metadata,)
        )
        manifest_exchange = FakeManifestExchangeTransport()
        manifest_exchange.manifests[("dev-b", "f.txt")] = peer_collection
        manifest_exchange.chunks[("dev-b", "f.txt")] = [Chunk(metadata=metadata, data=b"data")]
        transport = FakeTransferTransport()
        use_case = _use_case(manifest_exchange, transport, FakeChunkRepository())

        strategy = FixedSizeChunkingStrategy(chunk_size=4)
        await use_case.pull(_peer("dev-b"), sync_root, "f.txt", strategy, chunk_size=4)

        assert transport.sent == []


class TestResumablePush:
    """A push declares its layout and skips what the peer parks (ADR-0032)."""

    async def _manifest_for(self, path: Path, chunk_size: int = 4) -> tuple[ChunkCollection, str]:
        calc = CalculateChunkHashesUseCase(StreamingChunkReader(), SHA256HashProvider())
        collection = await calc.build_manifest(
            path, FixedSizeChunkingStrategy(chunk_size=chunk_size), chunk_size=chunk_size
        )
        return collection, collection_fingerprint(collection)

    async def test_push_declares_fingerprint_and_a_fresh_attempt(self, tmp_path: Path) -> None:
        sync_root = tmp_path / "root"
        sync_root.mkdir()
        (sync_root / "f.txt").write_bytes(b"hello world!")
        transport = FakeTransferTransport()
        use_case = _use_case(FakeManifestExchangeTransport(), transport, FakeChunkRepository())

        await use_case.push(
            _peer("dev-b"),
            sync_root,
            "f.txt",
            FixedSizeChunkingStrategy(chunk_size=4),
            chunk_size=4,
        )

        assert transport.last_resume_keys["manifest_fingerprint"] is not None
        assert transport.last_resume_keys["push_id"] is not None

    async def test_push_skips_chunks_the_parked_partial_already_holds(self, tmp_path: Path) -> None:
        """The whole point: the retry carries only the missing bytes."""
        sync_root = tmp_path / "root"
        sync_root.mkdir()
        (sync_root / "f.txt").write_bytes(b"hello world!")  # 3 chunks of 4 bytes
        collection, fingerprint = await self._manifest_for(sync_root / "f.txt")

        manifest_exchange = FakeManifestExchangeTransport()
        manifest_exchange.partials[("dev-b", "f.txt")] = PartialInventory(
            fingerprint=fingerprint, indices=frozenset({0, 1})
        )
        transport = FakeTransferTransport()
        use_case = _use_case(manifest_exchange, transport, FakeChunkRepository())

        result = await use_case.push(
            _peer("dev-b"),
            sync_root,
            "f.txt",
            FixedSizeChunkingStrategy(chunk_size=4),
            chunk_size=4,
        )

        assert result.transferred_count == 1
        assert [chunk.metadata.index for _, chunk, _, _ in transport.sent] == [2]
        assert transport.last_resume_keys["manifest_fingerprint"] == fingerprint

    async def test_push_ignores_an_inventory_from_a_different_layout(self, tmp_path: Path) -> None:
        """Bytes parked under another fingerprint are somebody else's progress."""
        sync_root = tmp_path / "root"
        sync_root.mkdir()
        (sync_root / "f.txt").write_bytes(b"hello world!")
        manifest_exchange = FakeManifestExchangeTransport()
        manifest_exchange.partials[("dev-b", "f.txt")] = PartialInventory(
            fingerprint="ee" * 32,  # not this file's fingerprint
            indices=frozenset({0, 1}),
        )
        transport = FakeTransferTransport()
        use_case = _use_case(manifest_exchange, transport, FakeChunkRepository())

        result = await use_case.push(
            _peer("dev-b"),
            sync_root,
            "f.txt",
            FixedSizeChunkingStrategy(chunk_size=4),
            chunk_size=4,
        )

        assert result.transferred_count == 3
        assert len(transport.sent) == 3

    async def test_push_falls_back_to_unfiltered_when_inventory_covers_all(
        self, tmp_path: Path
    ) -> None:
        """A stale or hostile inventory covering everything sends nothing — so it is ignored."""
        sync_root = tmp_path / "root"
        sync_root.mkdir()
        (sync_root / "f.txt").write_bytes(b"hello world!")
        collection, fingerprint = await self._manifest_for(sync_root / "f.txt")

        manifest_exchange = FakeManifestExchangeTransport()
        manifest_exchange.partials[("dev-b", "f.txt")] = PartialInventory(
            fingerprint=fingerprint,
            indices=frozenset(range(collection.chunk_count)),
        )
        transport = FakeTransferTransport()
        use_case = _use_case(manifest_exchange, transport, FakeChunkRepository())

        result = await use_case.push(
            _peer("dev-b"),
            sync_root,
            "f.txt",
            FixedSizeChunkingStrategy(chunk_size=4),
            chunk_size=4,
        )

        assert result.transferred_count == 3
        assert len(transport.sent) == 3


class TestLayoutAnnouncement:
    """The push announces its layout and filters by the peer's answer (ADR-0034).

    Hash-only reuse omits chunks whose digest the peer holds anywhere;
    that omission is only safe when the peer acknowledged the layout
    announcement, because only then can it place held content at the
    positions the pushed layout assigns. Without the acknowledgement the
    sender must fall back to same-offset filtering, where "bytes already
    present" and "bytes in the right place" are the same statement.
    """

    def _manifests(self) -> tuple[ChunkCollection, ChunkCollection]:
        """A sender file and a peer baseline whose chunks swapped positions.

        Both digests are known to both sides; every chunk's digest is
        held by the peer, but at the *other* offset. Hash-only matching
        reuses both; same-offset matching transfers both.
        """
        import hashlib

        def _meta(index: int, offset: int, data: bytes) -> ChunkMetadata:
            return ChunkMetadata(
                chunk_id=f"chunk-{index}",
                index=index,
                size=len(data),
                offset=offset,
                chunk_hash=ChunkHash(
                    algorithm=ChunkAlgorithm.SHA256,
                    digest=hashlib.sha256(data).hexdigest(),
                ),
            )

        current = ChunkCollection(
            source_path=Path("f.txt"),
            chunk_size=4,
            total_size=8,
            chunks=(_meta(0, 0, b"AAAA"), _meta(1, 4, b"BBBB")),
        )
        swapped = ChunkCollection(
            source_path=Path("f.txt"),
            chunk_size=4,
            total_size=8,
            chunks=(_meta(0, 0, b"BBBB"), _meta(1, 4, b"AAAA")),
        )
        return current, swapped

    async def test_push_announces_the_layout_it_will_send(self, tmp_path: Path) -> None:
        sync_root = tmp_path / "root"
        sync_root.mkdir()
        (sync_root / "f.txt").write_bytes(b"AAAABBBB")
        current, swapped = self._manifests()
        manifest_exchange = FakeManifestExchangeTransport()
        manifest_exchange.manifests[("dev-b", "f.txt")] = swapped
        use_case = _use_case(manifest_exchange, FakeTransferTransport(), FakeChunkRepository())
        strategy = FixedSizeChunkingStrategy(chunk_size=4)

        await use_case.push(_peer("dev-b"), sync_root, "f.txt", strategy, chunk_size=4)

        assert len(manifest_exchange.announced) == 1
        announced_path, announced = manifest_exchange.announced[0]
        assert announced_path == "f.txt"
        assert announced.fingerprint == collection_fingerprint(current)
        assert announced.collection.chunk_count == 2

    async def test_acknowledged_layout_enables_hash_only_filtering(self, tmp_path: Path) -> None:
        sync_root = tmp_path / "root"
        sync_root.mkdir()
        (sync_root / "f.txt").write_bytes(b"AAAABBBB")
        _, swapped = self._manifests()
        manifest_exchange = FakeManifestExchangeTransport(acknowledge_layouts=True)
        manifest_exchange.manifests[("dev-b", "f.txt")] = swapped
        transport = FakeTransferTransport()
        use_case = _use_case(manifest_exchange, transport, FakeChunkRepository())
        strategy = FixedSizeChunkingStrategy(chunk_size=4)

        result = await use_case.push(_peer("dev-b"), sync_root, "f.txt", strategy, chunk_size=4)

        # Merely announcing a layout does not commit it. One frame starts
        # reconstruction; the other position reuses held content.
        assert result.transferred_count == 1
        assert [(chunk.data, total) for _, chunk, _, total in transport.sent] == [(b"AAAA", 1)]

    async def test_unacknowledged_peer_gets_conservative_filtering(self, tmp_path: Path) -> None:
        """A pre-0034 peer cannot place held content: shifted chunks re-send."""
        sync_root = tmp_path / "root"
        sync_root.mkdir()
        (sync_root / "f.txt").write_bytes(b"AAAABBBB")
        _, swapped = self._manifests()
        manifest_exchange = FakeManifestExchangeTransport(acknowledge_layouts=False)
        manifest_exchange.manifests[("dev-b", "f.txt")] = swapped
        transport = FakeTransferTransport()
        use_case = _use_case(manifest_exchange, transport, FakeChunkRepository())
        strategy = FixedSizeChunkingStrategy(chunk_size=4)

        result = await use_case.push(_peer("dev-b"), sync_root, "f.txt", strategy, chunk_size=4)

        # Same digests, different offsets: without the acknowledgement
        # the sender must not assume the peer can reposition them.
        assert result.transferred_count == 2
        assert len(transport.sent) == 2


async def test_push_counts_positions_not_distinct_hashes(tmp_path: Path) -> None:
    (tmp_path / "repeat.bin").write_bytes(b"abcdabcdabcd")
    transport = FakeTransferTransport()
    use_case = _use_case(FakeManifestExchangeTransport(), transport, FakeChunkRepository())
    result = await use_case.push(
        _peer("b"), tmp_path, "repeat.bin", FixedSizeChunkingStrategy(4), chunk_size=4
    )
    assert [(chunk.metadata.index, total) for _, chunk, _, total in transport.sent] == [
        (0, 3),
        (1, 3),
        (2, 3),
    ]
    assert result.transferred_count == len(transport.sent)


@pytest.mark.parametrize("previous", [None, b"old contents"])
async def test_pull_committed_empty_file(tmp_path: Path, previous: bytes | None) -> None:
    destination = tmp_path / "empty"
    if previous is not None:
        destination.write_bytes(previous)
    exchange = FakeManifestExchangeTransport()
    exchange.manifests[("b", "empty")] = ChunkCollection(Path("peer"), 4, 0, ())
    use_case = _use_case(exchange, FakeTransferTransport(), FakeChunkRepository())
    result = await use_case.pull(
        _peer("b"), tmp_path, "empty", FixedSizeChunkingStrategy(4), chunk_size=4
    )
    assert result.transferred_count == 0
    assert destination.read_bytes() == b""


@pytest.mark.parametrize("interrupt", ["edit", "cancel", "disconnect"])
async def test_pull_preserves_live_file_and_removes_scratch_on_interruption(
    tmp_path: Path, interrupt: str
) -> None:
    destination = tmp_path / "report"
    destination.write_bytes(b"old")
    started, resume = asyncio.Event(), asyncio.Event()
    data = b"new"
    meta = ChunkMetadata("chunk", 0, len(data), 0, SHA256HashProvider().hash(data))

    class PausingExchange(FakeManifestExchangeTransport):
        async def request_chunks(self, peer, relative_path, chunk_hashes):
            started.set()
            await resume.wait()
            if interrupt == "disconnect":
                raise EOFError("peer disconnected")
            yield Chunk(meta, data)

    exchange = PausingExchange()
    exchange.manifests[("b", "report")] = ChunkCollection(Path("remote"), 4, len(data), (meta,))
    use_case = _use_case(exchange, FakeTransferTransport(), FakeChunkRepository())
    task = asyncio.create_task(
        use_case.pull(_peer("b"), tmp_path, "report", FixedSizeChunkingStrategy(4), chunk_size=4)
    )
    await asyncio.wait_for(started.wait(), timeout=5)
    if interrupt == "edit":
        destination.write_bytes(b"local user edit")
        resume.set()
        with pytest.raises(ChunkSourceAccessError, match="changed"):
            await task
        assert destination.read_bytes() == b"local user edit"
    elif interrupt == "cancel":
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert destination.read_bytes() == b"old"
    else:
        resume.set()
        with pytest.raises(EOFError):
            await task
        assert destination.read_bytes() == b"old"
    assert await asyncio.to_thread(lambda: list(tmp_path.iterdir())) == [destination]


@pytest.mark.parametrize("peer_counter", ["a", "b"])
async def test_automatic_sync_preserves_both_copies_on_uncertain_lineage(
    tmp_path: Path, peer_counter: str
) -> None:
    # Same hashes at different positions. Neither equal nor concurrent
    # counters can establish that either byte order is the later edit.
    local = tmp_path / "report"
    local.write_bytes(b"AAAABBBB")
    remote = tmp_path / "other"
    remote.write_bytes(b"BBBBAAAA")
    exchange = FakeManifestExchangeTransport()
    strategy = FixedSizeChunkingStrategy(4)
    exchange.manifests[("b", "report")] = await CalculateChunkHashesUseCase(
        StreamingChunkReader(), SHA256HashProvider()
    ).build_manifest(remote, strategy, chunk_size=4)
    exchange.versions[("b", "report")] = VersionVector({peer_counter: 1})

    async def local_version(_path: str) -> VersionVector:
        return VersionVector({"a": 1})

    transport = FakeTransferTransport()
    use_case = _use_case(exchange, transport, FakeChunkRepository(), local_version)
    result = await use_case.sync(_peer("b"), tmp_path, "report", strategy, chunk_size=4)
    assert result.direction == "conflict"
    assert result.transferred_count == 0 and not transport.sent
    assert local.read_bytes() == b"AAAABBBB"
    assert remote.read_bytes() == b"BBBBAAAA"
