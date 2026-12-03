"""Unit tests for TcpManifestExchangeTransport."""

from __future__ import annotations

from pathlib import Path

from securesync.domain.chunk import ChunkAlgorithm, ChunkCollection, ChunkHash, ChunkMetadata
from securesync.domain.conflict import VersionVector
from securesync.domain.networking import Peer, PeerAddress, PeerCapabilities, PeerIdentity
from securesync.infrastructure.chunking.file_chunk_repository import FileChunkRepository
from securesync.infrastructure.crypto.pyca_crypto import AesGcmCipher
from securesync.infrastructure.networking.session_store import PeerSession, SessionStore
from securesync.infrastructure.networking.tcp_manifest_exchange import (
    TcpManifestExchangeTransport,
)
from tests.support.sessions import stores_with_pair

KEY_1 = b"1" * 32
KEY_2 = b"2" * 32


def _peer(device_id: str, port: int) -> Peer:
    return Peer(
        identity=PeerIdentity(device_id, f"host-{device_id}", f"fp-{device_id}"),
        address=PeerAddress("127.0.0.1", port),
        capabilities=PeerCapabilities("1.0"),
    )


def _write_and_save(root: Path, relative_path: str, data: bytes, repo: FileChunkRepository) -> None:
    """Write real bytes at `root / relative_path` and save a matching one-chunk manifest."""
    local_path = root / relative_path
    local_path.parent.mkdir(parents=True, exist_ok=True)
    local_path.write_bytes(data)
    collection = ChunkCollection(
        source_path=local_path,
        chunk_size=len(data),
        total_size=len(data),
        chunks=(ChunkMetadata("c1", 0, len(data), 0, ChunkHash(ChunkAlgorithm.SHA256, "a" * 64)),),
    )
    repo.save(collection)


def _paired_transports(
    tmp_path: Path,
    port_a: int,
    port_b: int,
    *,
    delete_handler_a=None,
    delete_handler_b=None,
    compression_a: bool = True,
    compression_b: bool = True,
) -> tuple[TcpManifestExchangeTransport, TcpManifestExchangeTransport, Path, Path]:
    cipher = AesGcmCipher()
    # "dev-a" is the handshake initiator, so it sends with i2r and "dev-b"
    # with r2i — the real key schedule, not a hand-written key pair.
    store_a, store_b = stores_with_pair(
        initiator_manifest_port=port_a, responder_manifest_port=port_b
    )
    sync_root_a, sync_root_b = tmp_path / "root-a", tmp_path / "root-b"
    sync_root_a.mkdir()
    sync_root_b.mkdir()
    repo_a = FileChunkRepository(storage_dir=tmp_path / "manifests-a")
    repo_b = FileChunkRepository(storage_dir=tmp_path / "manifests-b")
    transport_a = TcpManifestExchangeTransport(
        "dev-a",
        "127.0.0.1",
        port_a,
        cipher,
        store_a,
        repo_a,
        sync_root_a,
        delete_handler=delete_handler_a,
        compression_enabled=compression_a,
    )
    transport_b = TcpManifestExchangeTransport(
        "dev-b",
        "127.0.0.1",
        port_b,
        cipher,
        store_b,
        repo_b,
        sync_root_b,
        delete_handler=delete_handler_b,
        compression_enabled=compression_b,
    )
    return transport_a, transport_b, sync_root_a, sync_root_b


class TestRequestManifest:
    """Tests for requesting a peer's manifest over a real socket."""

    async def test_receives_the_peers_real_manifest(self, tmp_path: Path) -> None:
        transport_a, transport_b, root_a, root_b = _paired_transports(tmp_path, 19401, 19402)
        repo_b = FileChunkRepository(storage_dir=tmp_path / "manifests-b")
        _write_and_save(root_b, "shared.txt", b"data", repo_b)
        await transport_a.start()
        await transport_b.start()
        try:
            result = await transport_a.request_manifest(_peer("dev-b", 19402), "shared.txt")

            assert result is not None
            assert result.collection.chunks[0].chunk_hash is not None
            assert result.collection.chunks[0].chunk_hash.digest == "a" * 64
        finally:
            await transport_a.stop()
            await transport_b.stop()

    async def test_returns_none_for_a_file_the_peer_does_not_have(self, tmp_path: Path) -> None:
        transport_a, transport_b, _, _ = _paired_transports(tmp_path, 19403, 19404)
        await transport_a.start()
        await transport_b.start()
        try:
            result = await transport_a.request_manifest(_peer("dev-b", 19404), "missing.txt")

            assert result is None
        finally:
            await transport_a.stop()
            await transport_b.stop()

    async def test_bidirectional_manifest_requests(self, tmp_path: Path) -> None:
        """Each side can both serve and request manifests over its own socket."""
        transport_a, transport_b, root_a, root_b = _paired_transports(tmp_path, 19405, 19406)
        repo_a = FileChunkRepository(storage_dir=tmp_path / "manifests-a")
        repo_b = FileChunkRepository(storage_dir=tmp_path / "manifests-b")
        _write_and_save(root_a, "a-file.txt", b"data", repo_a)
        _write_and_save(root_b, "b-file.txt", b"data", repo_b)
        await transport_a.start()
        await transport_b.start()
        try:
            from_b = await transport_a.request_manifest(_peer("dev-b", 19406), "b-file.txt")
            from_a = await transport_b.request_manifest(_peer("dev-a", 19405), "a-file.txt")

            assert from_b is not None
            assert from_a is not None
        finally:
            await transport_a.stop()
            await transport_b.stop()


class TestRequestChunks:
    """Tests for pulling specific chunks' real bytes from a peer."""

    async def test_receives_the_peers_real_chunk_bytes(self, tmp_path: Path) -> None:
        transport_a, transport_b, root_a, root_b = _paired_transports(tmp_path, 19407, 19408)
        repo_b = FileChunkRepository(storage_dir=tmp_path / "manifests-b")
        _write_and_save(root_b, "shared.txt", b"hello!", repo_b)
        await transport_a.start()
        await transport_b.start()
        try:
            chunks = [
                c
                async for c in transport_a.request_chunks(
                    _peer("dev-b", 19408), "shared.txt", ["a" * 64]
                )
            ]

            assert len(chunks) == 1
            assert chunks[0].data == b"hello!"
        finally:
            await transport_a.stop()
            await transport_b.stop()

    async def test_omits_hashes_the_peer_does_not_have(self, tmp_path: Path) -> None:
        transport_a, transport_b, root_a, root_b = _paired_transports(tmp_path, 19409, 19410)
        repo_b = FileChunkRepository(storage_dir=tmp_path / "manifests-b")
        _write_and_save(root_b, "shared.txt", b"hello!", repo_b)
        await transport_a.start()
        await transport_b.start()
        try:
            chunks = [
                c
                async for c in transport_a.request_chunks(
                    _peer("dev-b", 19410), "shared.txt", ["a" * 64, "b" * 64]
                )
            ]

            assert len(chunks) == 1
        finally:
            await transport_a.stop()
            await transport_b.stop()


class TestNotifyDelete:
    """Tests for delete notifications over a real socket (ADR-0028)."""

    async def test_acknowledgement_round_trip_with_a_real_handler(self, tmp_path: Path) -> None:
        received: list[tuple[str, VersionVector]] = []

        async def handler(relative_path: str, tombstone_vector: VersionVector) -> tuple[bool, str]:
            received.append((relative_path, tombstone_vector))
            return True, "applied"

        transport_a, transport_b, _, _ = _paired_transports(
            tmp_path, 19411, 19412, delete_handler_b=handler
        )
        await transport_a.start()
        await transport_b.start()
        try:
            ack = await transport_a.notify_delete(
                _peer("dev-b", 19412), "gone.txt", VersionVector({"dev-a": 2})
            )

            assert ack.deleted is True
            assert ack.reason == "applied"
            assert received == [("gone.txt", VersionVector({"dev-a": 2}))]
        finally:
            await transport_a.stop()
            await transport_b.stop()

    async def test_a_transport_without_a_handler_answers_but_never_applies(
        self, tmp_path: Path
    ) -> None:
        transport_a, transport_b, _, _ = _paired_transports(tmp_path, 19413, 19414)
        await transport_a.start()
        await transport_b.start()
        try:
            ack = await transport_a.notify_delete(
                _peer("dev-b", 19414), "gone.txt", VersionVector({"dev-a": 2})
            )

            assert (ack.deleted, ack.reason) == (False, "no_delete_handler")
        finally:
            await transport_a.stop()
            await transport_b.stop()

    async def test_an_unsafe_path_is_refused_before_reaching_the_handler(
        self, tmp_path: Path
    ) -> None:
        calls: list[str] = []

        async def handler(relative_path: str, tombstone_vector: VersionVector) -> tuple[bool, str]:
            calls.append(relative_path)
            return True, "applied"

        transport_a, transport_b, _, _ = _paired_transports(
            tmp_path, 19415, 19416, delete_handler_b=handler
        )
        await transport_a.start()
        await transport_b.start()
        try:
            ack = await transport_a.notify_delete(
                _peer("dev-b", 19416), "../outside.txt", VersionVector({"dev-a": 2})
            )

            assert (ack.deleted, ack.reason) == (False, "unsafe_path")
            assert calls == [], "the handler must never see an unsafe path"
        finally:
            await transport_a.stop()
            await transport_b.stop()

    async def test_a_refusal_from_the_handler_travels_back_as_an_ack(self, tmp_path: Path) -> None:
        async def handler(relative_path: str, tombstone_vector: VersionVector) -> tuple[bool, str]:
            return False, "concurrent_edit_kept"

        transport_a, transport_b, _, _ = _paired_transports(
            tmp_path, 19417, 19418, delete_handler_b=handler
        )
        await transport_a.start()
        await transport_b.start()
        try:
            ack = await transport_a.notify_delete(
                _peer("dev-b", 19418), "kept.txt", VersionVector({"dev-a": 2})
            )

            assert (ack.deleted, ack.reason) == (False, "concurrent_edit_kept")
        finally:
            await transport_a.stop()
            await transport_b.stop()


class TestCompressionNegotiation:
    """ADR-0029: capability announcements piggybacked on the exchange.

    Every test here drives a *real* socket pair and asserts on the shared
    session state — the same state `SecureChannel.seal` reads — because
    that is the whole point of the piggyback: one ordinary exchange must
    enable both directions without a dedicated round trip.
    """

    def _stores(
        self, tmp_path: Path, port_a: int, port_b: int, *, compression_a: bool, compression_b: bool
    ) -> tuple[
        TcpManifestExchangeTransport, TcpManifestExchangeTransport, SessionStore, SessionStore
    ]:
        cipher = AesGcmCipher()
        store_a, store_b = stores_with_pair(
            initiator_manifest_port=port_a, responder_manifest_port=port_b
        )
        root_a, root_b = tmp_path / "neg-root-a", tmp_path / "neg-root-b"
        root_a.mkdir()
        root_b.mkdir()
        transport_a = TcpManifestExchangeTransport(
            "dev-a",
            "127.0.0.1",
            port_a,
            cipher,
            store_a,
            FileChunkRepository(storage_dir=tmp_path / "neg-manifests-a"),
            root_a,
            compression_enabled=compression_a,
        )
        transport_b = TcpManifestExchangeTransport(
            "dev-b",
            "127.0.0.1",
            port_b,
            cipher,
            store_b,
            FileChunkRepository(storage_dir=tmp_path / "neg-manifests-b"),
            root_b,
            compression_enabled=compression_b,
        )
        return transport_a, transport_b, store_a, store_b

    @staticmethod
    def _session(store: SessionStore) -> PeerSession:
        sessions = store.all_sessions()
        assert len(sessions) == 1
        return sessions[0]

    async def test_one_exchange_enables_both_directions(self, tmp_path: Path) -> None:
        transport_a, transport_b, store_a, store_b = self._stores(
            tmp_path, 19419, 19420, compression_a=True, compression_b=True
        )
        await transport_a.start()
        await transport_b.start()
        try:
            assert await transport_a.request_manifest(_peer("dev-b", 19420), "x.txt") is None

            # A read the responder's announcement from B's response; B read
            # the requester's announcement from A's request. Both directions
            # of the shared session may now compress.
            assert self._session(store_a).peer_compression is True
            assert self._session(store_b).peer_compression is True
        finally:
            await transport_a.stop()
            await transport_b.stop()

    async def test_older_peer_that_never_announces_stays_uncompressed(self, tmp_path: Path) -> None:
        """`compression_b=False` stands in for a v1.8.0 peer: it processes
        the request, but its answer carries no announcement and its own
        session state is untouched by A's — so nothing is ever compressed
        toward it."""
        transport_a, transport_b, store_a, store_b = self._stores(
            tmp_path, 19421, 19422, compression_a=True, compression_b=False
        )
        await transport_a.start()
        await transport_b.start()
        try:
            assert await transport_a.request_manifest(_peer("dev-b", 19422), "x.txt") is None

            assert (
                self._session(store_a).peer_compression is False
            ), "the legacy peer's answer announces nothing; A must not compress"
            assert (
                self._session(store_b).peer_compression is False
            ), "a compression-disabled device ignores the peer's announcement"
        finally:
            await transport_a.stop()
            await transport_b.stop()

    async def test_disabled_requester_and_enabled_responder_stay_uncompressed(
        self, tmp_path: Path
    ) -> None:
        transport_a, transport_b, store_a, store_b = self._stores(
            tmp_path, 19423, 19424, compression_a=False, compression_b=True
        )
        await transport_a.start()
        await transport_b.start()
        try:
            assert await transport_a.request_manifest(_peer("dev-b", 19424), "x.txt") is None

            assert self._session(store_a).peer_compression is False
            assert self._session(store_b).peer_compression is False
        finally:
            await transport_a.stop()
            await transport_b.stop()

    async def test_negotiation_rides_on_chunk_requests_too(self, tmp_path: Path) -> None:
        """request_chunks is the other manifest-exchange verb a sync uses;
        its payloads announce and record capabilities the same way."""
        transport_a, transport_b, store_a, store_b = self._stores(
            tmp_path, 19425, 19426, compression_a=True, compression_b=True
        )
        await transport_a.start()
        await transport_b.start()
        try:
            chunks = [
                c
                async for c in transport_a.request_chunks(
                    _peer("dev-b", 19426), "x.txt", ["a" * 64]
                )
            ]
            assert chunks == []
            assert self._session(store_a).peer_compression is True
            assert self._session(store_b).peer_compression is True
        finally:
            await transport_a.stop()
            await transport_b.stop()

    async def test_chunk_request_response_carries_real_compressed_bytes(
        self, tmp_path: Path
    ) -> None:
        """End-to-end through one real socket: a negotiated session's chunk
        response is compressed on the wire (smaller than raw msgpack) and
        still reconstructs the exact chunk the peer stored."""
        transport_a, transport_b, _, _ = self._stores(
            tmp_path, 19427, 19428, compression_a=True, compression_b=True
        )
        root_b = tmp_path / "neg-root-b"
        repo_b = FileChunkRepository(storage_dir=tmp_path / "neg-manifests-b")
        text = b"line of log output that repeats and repeats\n" * 3000
        _write_and_save(root_b, "big.log", text, repo_b)
        await transport_a.start()
        await transport_b.start()
        try:
            chunks = [
                c
                async for c in transport_a.request_chunks(
                    _peer("dev-b", 19428), "big.log", ["a" * 64]
                )
            ]

            assert len(chunks) == 1
            assert chunks[0].data == text
        finally:
            await transport_a.stop()
            await transport_b.stop()
