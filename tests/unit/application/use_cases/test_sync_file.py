"""Unit tests for SyncFileUseCase."""

from __future__ import annotations

from pathlib import Path

from securesync.application.use_cases.calculate_chunk_hashes import CalculateChunkHashesUseCase
from securesync.application.use_cases.chunk_file import ChunkFileUseCase
from securesync.application.use_cases.sync_file import SyncFileUseCase
from securesync.application.use_cases.transfer_chunks import UploadChunksUseCase
from securesync.domain.chunk import (
    Chunk,
    ChunkAlgorithm,
    ChunkCollection,
    ChunkHash,
    ChunkMetadata,
    collection_fingerprint,
)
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
) -> SyncFileUseCase:
    reader, hasher = StreamingChunkReader(), SHA256HashProvider()
    return SyncFileUseCase(
        manifest_exchange,
        ChunkFileUseCase(reader, hasher),
        CalculateChunkHashesUseCase(reader, hasher),
        UploadChunksUseCase(transport),
        chunk_repository,
        LocalFileReconstructor(),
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
        chunk_hash = ChunkHash(algorithm=ChunkAlgorithm.SHA256, digest="a" * 64)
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
        chunk_hash = ChunkHash(algorithm=ChunkAlgorithm.SHA256, digest="a" * 64)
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
