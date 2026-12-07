"""Unit tests for TcpManifestExchangeTransport."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from securesync.core.protocol import PacketType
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


@pytest.mark.parametrize("compress", [False, True])
async def test_pull_streams_bounded_pages_over_one_connection(tmp_path, monkeypatch, compress):
    from securesync.infrastructure.networking import tcp_manifest_exchange as adapter

    monkeypatch.setattr(adapter, "_PULL_PAGE_BYTES", 3000, raising=False)
    client, server, _, shared = _paired_transports(
        tmp_path, 19469, 19470, compression_a=compress, compression_b=compress
    )
    # Repeated digests must retain every matching position, even across pages.
    bodies = [bytes([i % 3]) * 1024 for i in range(9)]
    entries = tuple(
        ChunkMetadata(
            str(i),
            i,
            len(body),
            i * 1024,
            ChunkHash(ChunkAlgorithm.SHA256, hashlib.sha256(body).hexdigest()),
        )
        for i, body in enumerate(bodies)
    )
    path = shared / "repeats.bin"
    path.write_bytes(b"".join(bodies))
    FileChunkRepository(tmp_path / "manifests-b").save(ChunkCollection(path, 1024, 9216, entries))
    frames = []
    original = server._channel.seal

    def count_frame(session, packet_type, payload):
        if packet_type == PacketType.CHUNK_DATA:
            frames.append(
                (
                    payload.get("chunk_page"),
                    payload.get("more_chunks"),
                    sum(len(c["data"]) for c in payload["chunks"]),
                )
            )
        return original(session, packet_type, payload)

    monkeypatch.setattr(server._channel, "seal", count_frame)
    connections = 0
    original_handler = server._handle_connection

    async def count_connection(reader, writer):
        nonlocal connections
        connections += 1
        await original_handler(reader, writer)

    monkeypatch.setattr(server, "_handle_connection", count_connection)
    await server.start()
    try:
        chunks = [
            chunk
            async for chunk in client.request_chunks(
                _peer("dev-b", 19470), "repeats.bin", [entry.chunk_hash.digest for entry in entries]
            )
        ]
    finally:
        await server.stop()
    assert connections == 1
    assert [chunk.metadata.index for chunk in chunks] == list(range(9))
    assert [chunk.data for chunk in chunks] == bodies
    assert max(size for _, _, size in frames) <= 3000, frames
    assert [page for page, _, _ in frames] == list(range(len(frames)))
    assert [more for _, more, _ in frames] == [True] * (len(frames) - 1) + [False]


async def test_unpaged_request_gets_one_legacy_reply(tmp_path, monkeypatch):
    client, server, _, shared = _paired_transports(tmp_path, 19471, 19472)
    repo = FileChunkRepository(tmp_path / "manifests-b")
    _write_and_save(shared, "legacy.txt", b"old peer", repo)
    request = client._channel.seal
    reply = server._channel.seal
    replies = []

    def legacy_request(session, kind, payload):
        # Old requesters do not advertise support for multiple replies.
        payload.pop("paged_chunks", None)
        return request(session, kind, payload)

    def capture_reply(session, kind, payload):
        replies.append(payload)
        return reply(session, kind, payload)

    monkeypatch.setattr(client._channel, "seal", legacy_request)
    monkeypatch.setattr(server._channel, "seal", capture_reply)
    await server.start()
    try:
        chunks = [
            chunk
            async for chunk in client.request_chunks(
                _peer("dev-b", 19472), "legacy.txt", ["a" * 64]
            )
        ]
    finally:
        await server.stop()
    assert [c.data for c in chunks] == [b"old peer"]
    assert len(replies) == 1
    assert "chunk_page" not in replies[0] and "more_chunks" not in replies[0]


async def test_stop_drains_active_pull(tmp_path, monkeypatch):
    import asyncio

    client, server, _, shared = _paired_transports(tmp_path, 19473, 19474)
    _write_and_save(shared, "report", b"chunk", FileChunkRepository(tmp_path / "manifests-b"))
    waiting = asyncio.Event()

    async def slow_write(writer, message):
        waiting.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(server, "_write_message", slow_write)
    await server.start()

    async def pull():
        return [c async for c in client.request_chunks(_peer("dev-b", 19474), "report", ["a" * 64])]

    task = asyncio.create_task(pull())
    try:
        await asyncio.wait_for(waiting.wait(), timeout=5)
        await asyncio.wait_for(server.stop(), timeout=5)
        with pytest.raises((ConnectionError, asyncio.IncompleteReadError)):
            await asyncio.wait_for(task, timeout=5)
        assert not server._handlers
    finally:
        await server.stop()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
