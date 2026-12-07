"""Real TCP implementation of the ManifestExchangeTransport port.

Unlike :class:`~securesync.infrastructure.networking.tcp_transport.TcpTransferTransport`
(fire-and-forget: push a chunk, addressee reads it whenever), this is
a true request/response exchange over one connection: the requester
sends an encrypted request and waits on the same connection for an
encrypted response, since a manifest lookup needs an answer, not just
delivery. Reuses the already-negotiated
:class:`~securesync.infrastructure.networking.session_store.PeerSession`
keys from the same handshake `TcpTransferTransport` uses — no separate
key exchange for this port.

The response includes the file's `VersionVector` alongside its
`ChunkCollection`, so the caller can decide
push/pull/conflict/noop without re-querying. The version comes from a
`MetadataRepository` (SQLite-backed in production); if none is
configured the returned version is `None` and the caller falls back
to content-hash-only diffing. See
``docs/adr/0024-version-aware-sync-direction.md``.
"""

from __future__ import annotations

import asyncio
import contextlib
import struct
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any, Protocol

import msgpack  # type: ignore[import-untyped]
import structlog

from securesync.core.protocol import PacketType, ProtocolError
from securesync.domain.chunk import (
    Chunk,
    ChunkAlgorithm,
    ChunkCollection,
    ChunkHash,
    ChunkMetadata,
    collection_fingerprint,
)
from securesync.domain.chunking import ChunkRepository
from securesync.domain.conflict import VersionVector
from securesync.domain.crypto import AeadCipher
from securesync.domain.manifest_exchange import (
    AnnouncedLayout,
    AnnouncedLayoutStore,
    DeleteAcknowledgement,
    ManifestExchangeTransport,
    ManifestWithVersion,
    PartialInventory,
)
from securesync.domain.networking import Peer
from securesync.infrastructure.chunking.file_chunk_repository import (
    collection_from_dict,
    collection_to_dict,
)
from securesync.infrastructure.networking.compression import (
    apply_announced_capabilities,
    capability_payload,
)
from securesync.infrastructure.networking.message_io import (
    _LENGTH_PREFIX_FORMAT,
    MAX_CONCURRENT_CONNECTIONS,
    MAX_MESSAGE_SIZE,
    MESSAGE_READ_TIMEOUT,
    read_length_prefixed,
)
from securesync.infrastructure.networking.replay_protection import ReplayProtectionError
from securesync.infrastructure.networking.secure_channel import SecureChannel
from securesync.infrastructure.networking.session_store import (
    NoSessionError,
    PeerSession,
    SessionStore,
)
from securesync.shared.exceptions import ChunkEngineError
from securesync.shared.safe_path import UnsafePathError, resolve_within

logger = structlog.get_logger(__name__)

#: Largest layout a peer may announce, in chunk entries. Mirrors the
#: push receiver's ``PushLimits.max_total_chunks`` — a layout larger
#: than that could never be pushed chunk-by-chunk within the receiver's
#: bookkeeping bounds, so announcing it is either hostile or useless.
_MAX_ANNOUNCED_CHUNKS = 100_000

#: Per-entry byte ceiling for an announced layout, mirroring the push
#: receiver's ``PushLimits.max_chunk_size``: no legitimate chunk is
#: larger, so no legitimate layout entry is either.
_MAX_ANNOUNCED_CHUNK_BYTES = 64 * 1024 * 1024

#: Whole-layout byte ceiling, mirroring ``PushLimits.max_file_size``:
#: an announced layout may not describe a file the receiver would
#: refuse to assemble anyway.
_MAX_ANNOUNCED_FILE_BYTES = 64 * 1024 * 1024 * 1024


# Target uncompressed response size. One legal chunk larger than the target
# travels alone; the transport's hard frame limit never changes.
_PULL_PAGE_BYTES = 8 * 1024 * 1024
_PULL_PAGE_CHUNKS = 128
# Room for the packet header, AEAD envelope, outer map and capabilities.
_FRAME_HEADROOM = 4096


class _MetadataLookup(Protocol):
    """Minimum MetadataRepository surface the manifest exchange needs.

    Kept narrow so callers can pass any object that exposes
    `get_file_metadata(relative_path) -> FileMetadata | None`. The
    full `MetadataRepository` ABC satisfies this naturally; defining
    it locally keeps this module's import surface independent of the
    metadata infrastructure layout.
    """

    async def get_file_metadata(self, file_path: str) -> Any:  # returns FileMetadata | None
        ...


class _DeleteHandler(Protocol):
    """Applies a peer's delete notification to the local device (ADR-0028).

    Structural (a :class:`~typing.Protocol`), so the application-layer
    `RemoteDeleteApplier` satisfies it without this infrastructure
    module importing the application layer. The whole deletion policy
    lives behind this callable; the transport's job is only to
    authenticate (via the session-bound frame), path-check, and relay.
    """

    async def __call__(
        self, relative_path: str, tombstone_vector: VersionVector
    ) -> tuple[bool, str]:
        """Apply or refuse the deletion; return (applied, reason token)."""
        ...


class _PartialInventoryProvider(Protocol):
    """Reports the partial transfer this device holds for a file (ADR-0032).

    Structural, like the other callables this transport takes. The
    provider is the push receiver's partial-transfer registry; it
    answers "which chunks of this file am I mid-way through
    assembling?" so a pushing peer can skip the chunks it already
    delivered. Returning ``None`` means no partial is held — the
    pre-0032 answer.
    """

    def __call__(self, relative_path: str) -> PartialInventory | None: ...


class TcpManifestExchangeTransport(ManifestExchangeTransport):
    """Serves local chunk manifests to peers, and requests theirs, over real TCP."""

    def __init__(
        self,
        own_device_id: str,
        listen_host: str,
        listen_port: int,
        cipher: AeadCipher,
        sessions: SessionStore,
        chunk_repository: ChunkRepository,
        sync_root: Path,
        metadata_lookup: _MetadataLookup | None = None,
        delete_handler: _DeleteHandler | None = None,
        compression_enabled: bool = True,
        partial_inventory_provider: _PartialInventoryProvider | None = None,
        announced_layouts: AnnouncedLayoutStore | None = None,
    ) -> None:
        """Initialize the transport.

        Args:
            own_device_id: This device's ID.
            listen_host: Host/interface to accept inbound requests on.
            listen_port: Port to accept inbound requests on.
            cipher: The AEAD cipher used to encrypt and decrypt every message.
            sessions: Negotiated sessions, shared with whatever
                `TcpTransferTransport` negotiated them.
            chunk_repository: Local store manifests are served from
                when a peer requests one — the same port
                `ComputeDeltaUseCase` reads baselines from.
            sync_root: This device's local sync directory. Requests
                identify a file by a path *relative* to each side's
                own sync root (see
                ``docs/adr/0022-file-synchronization-use-case.md`` for
                why an absolute path can't be the shared identifier
                across two machines with different filesystem
                layouts) — `sync_root` is what turns that relative
                path back into this device's own absolute path before
                looking it up in `chunk_repository`.
            metadata_lookup: Optional metadata repository for resolving
                a file's `VersionVector`. When provided, manifest
                responses include the peer-side version vector so
                `SyncDirectionResolver` can decide push/pull/conflict
                without a second round trip. When ``None`` (legacy
                setups, tests) the version is reported as ``None``
                and the caller falls back to content-hash-only
                direction decisions.
            delete_handler: Optional callable applying a peer's delete
                notification (ADR-0028). When ``None``, inbound delete
                notifications are answered with ``"no_delete_handler"``
                and never touch the filesystem — the pre-propagation
                behavior for peers that can't apply deletes.
            compression_enabled: Whether this device participates in
                wire compression (ADR-0029). Enabled, every request this
                transport sends and every response it builds carries a
                capability announcement, and announcements from the peer
                enable adaptive zlib compression on subsequent frames of
                the shared session — including the transfer port's chunk
                pushes, which is where the bandwidth actually is.
                Disabled, the transport sends the exact v1.8.0 wire
                format: no announcement, no reading of the peer's, no
                compressed frames in either direction.
            partial_inventory_provider: Optional callable reporting the
                partial transfer this device holds for a file
                (ADR-0032). When provided, manifest responses carry the
                parked partial's fingerprint and received indices, so a
                peer whose push was interrupted re-sends only the
                missing chunks. ``None`` — the answer of devices
                without resumable transfers — leaves responses exactly
                as they were.
            announced_layouts: Optional store for the chunk layouts
                peers announce they are about to push (ADR-0034).
                When provided, a request that announces a layout has it
                validated, stored, and acknowledged in the response —
                which is what lets that peer's delta push omit chunks
                whose digests this device already holds at *different*
                offsets. ``None`` restores the pre-0034 behavior:
                announcements are ignored (never acknowledged), and
                the requesting peer falls back to conservative
                same-offset filtering.
        """
        self._own_device_id = own_device_id
        self._listen_host = listen_host
        self._listen_port = listen_port
        self._cipher = cipher
        self._sessions = sessions
        self._channel = SecureChannel(own_device_id, cipher, sessions)
        self._chunk_repository = chunk_repository
        self._sync_root = sync_root
        self._metadata_lookup = metadata_lookup
        self._delete_handler = delete_handler
        self._compression_enabled = compression_enabled
        self._partial_inventory_provider = partial_inventory_provider
        self._announced_layouts = announced_layouts
        self._handlers: set[asyncio.Task[None]] = set()
        self._stopping = False
        self._server: asyncio.Server | None = None

    async def start(self) -> None:
        """Start accepting inbound manifest requests.

        Raises:
            OSError: If `listen_port` can't be bound.
        """
        self._stopping = False
        self._server = await asyncio.start_server(
            self._handle_connection, self._listen_host, self._listen_port
        )
        logger.info("manifest_exchange_started", host=self._listen_host, port=self._listen_port)

    async def stop(self) -> None:
        """Close the listener and drain active requests before state stores shut down."""
        if self._server is not None:
            self._stopping = True
            self._server.close()
            handlers = list(self._handlers)
            for task in handlers:
                task.cancel()
            if handlers:
                await asyncio.gather(*handlers, return_exceptions=True)
            await self._server.wait_closed()
            self._server = None
            logger.info("manifest_exchange_stopped")

    async def request_manifest(
        self,
        peer: Peer,
        relative_path: str,
        *,
        announced_layout: AnnouncedLayout | None = None,
    ) -> ManifestWithVersion | None:
        """Request `peer`'s manifest + version for `relative_path`.

        Args:
            peer: The peer to request the manifest from.
            relative_path: The file to request a manifest for, as a
                path relative to each side's own sync root — never an
                absolute path, since the two peers' sync directories
                generally live at different absolute locations.
            announced_layout: This device's own layout for the file,
                when the caller is about to push it (ADR-0034).
                Announcing lets the peer store the layout and
                acknowledge it, which is what makes hash-only delta
                filtering safe when content-defined chunking has
                shifted every offset behind an edit.

        Returns:
            A `ManifestWithVersion` carrying the peer's
            `ChunkCollection` and its `VersionVector`, with
            ``layout_acknowledged`` set when the peer accepted the
            announcement, or `None` if the peer doesn't have that
            file.

        Raises:
            NoSessionError: If the peer has no confirmed session.
            OSError: If `peer` can't be reached.
        """
        session = self._sessions.get_send_session(peer.device_id)
        if session is None:
            raise NoSessionError(
                f"no confirmed session for {peer.device_id!r} — a handshake must complete first"
            )
        payload: dict[str, Any] = {
            "relative_path": relative_path,
            **capability_payload(enabled=self._compression_enabled),
        }
        # ADR-0034: announce the layout we are about to push. The
        # announcement replaces the collection's local source path with
        # the relative path — the peer has no use for (and must not
        # learn) this machine's absolute paths.
        if announced_layout is not None:
            announcement = collection_to_dict(announced_layout.collection)
            announcement["source_path"] = relative_path
            payload["announced_fingerprint"] = announced_layout.fingerprint
            payload["announced_layout"] = announcement

        frame = self._channel.seal(session, PacketType.FILE_MANIFEST, payload)
        reader, writer = await asyncio.open_connection(
            peer.address.ip_address, session.manifest_port
        )
        try:
            await self._write_message(writer, {"envelope": frame})
            response = await self._read_message(reader)
        finally:
            writer.close()
            with contextlib.suppress(ConnectionError):
                await writer.wait_closed()

        response_packet, response_session = self._channel.open(response["envelope"])
        if self._compression_enabled:
            apply_announced_capabilities(response_session, response_packet.payload)
        layout_acknowledged = bool(response_packet.payload.get("layout_ack", False))
        empty_push_accepted = (
            layout_acknowledged and response_packet.payload.get("empty_push") is True
        )
        if not response_packet.payload["found"]:
            # The peer has no committed manifest for this file — but it
            # may be mid-way through assembling one from an interrupted
            # push (ADR-0032). When it reports a partial, hand the
            # caller a synthetic empty manifest rather than ``None``:
            # an empty baseline makes the delta plan "transfer
            # everything", which the caller then filters by the
            # partial's indices — the resume path. ``None`` would
            # discard the inventory and restart the transfer from
            # zero. An empty collection carries no chunks, so its
            # nominal chunk_size (validated positive) is cosmetic.
            partial = self._partial_from_response(response_packet.payload)
            if partial is not None or layout_acknowledged:
                return ManifestWithVersion(
                    collection=ChunkCollection(
                        source_path=Path(relative_path), chunk_size=1, total_size=0, chunks=()
                    ),
                    version=None,
                    partial=partial,
                    committed=False,
                    empty_push_accepted=empty_push_accepted,
                    layout_acknowledged=layout_acknowledged,
                )
            return None

        collection = collection_from_dict(response_packet.payload["collection"])
        # Peer reports its VersionVector as a counters dict (or None).
        version_payload = response_packet.payload.get("version")
        version = VersionVector(dict(version_payload["counters"])) if version_payload else None
        return ManifestWithVersion(
            collection=collection,
            version=version,
            partial=self._partial_from_response(response_packet.payload),
            empty_push_accepted=empty_push_accepted,
            layout_acknowledged=layout_acknowledged,
        )

    @staticmethod
    def _partial_from_response(payload: dict[str, Any]) -> PartialInventory | None:
        """Extract the peer's partial-transfer inventory, if it reported one.

        Peers without resumable-transfer support send neither key; a
        peer that sends only one is treated as reporting nothing —
        the two keys are written together or not at all.
        """
        fingerprint = payload.get("partial_fingerprint")
        indices = payload.get("partial_indices")
        if fingerprint is None or indices is None:
            return None
        return PartialInventory(
            fingerprint=str(fingerprint),
            indices=frozenset(int(index) for index in indices),
        )

    async def request_chunks(
        self, peer: Peer, relative_path: str, chunk_hashes: list[str]
    ) -> AsyncIterator[Chunk]:
        """Request specific chunks' bytes for `relative_path` from `peer`, by hash.

        Args:
            peer: The peer to request chunks from.
            relative_path: The file the requested chunks belong to.
            chunk_hashes: The hex digests of the chunks to request.

        Yields:
            Each requested chunk the peer actually has, with real data.

        Raises:
            NoSessionError: If the peer has no confirmed session.
            OSError: If `peer` can't be reached.
        """
        session = self._sessions.get_send_session(peer.device_id)
        if session is None:
            raise NoSessionError(
                f"no confirmed session for {peer.device_id!r} — a handshake must complete first"
            )
        payload = {
            "relative_path": relative_path,
            "chunk_hashes": list(dict.fromkeys(chunk_hashes)),
            "paged_chunks": True,
            **capability_payload(enabled=self._compression_enabled),
        }
        frame = self._channel.seal(session, PacketType.CHUNK_REQUEST, payload)

        reader, writer = await asyncio.open_connection(
            peer.address.ip_address, session.manifest_port
        )
        try:
            await self._write_message(writer, {"envelope": frame})
            expected_page = 0
            while True:
                response = await self._read_message(reader)
                packet, response_session = self._channel.open(response["envelope"])
                if (
                    packet.header.packet_type is not PacketType.CHUNK_DATA
                    or response_session.session_id != session.session_id
                ):
                    raise ProtocolError("Unexpected chunk response type or session")
                if self._compression_enabled:
                    apply_announced_capabilities(response_session, packet.payload)
                chunks = packet.payload.get("chunks")
                if not isinstance(chunks, list):
                    raise ProtocolError("Invalid chunk response")
                if "chunk_page" in packet.payload or "more_chunks" in packet.payload:
                    page = packet.payload.get("chunk_page")
                    more = packet.payload.get("more_chunks")
                    if type(page) is not int or page != expected_page or type(more) is not bool:
                        raise ProtocolError("Invalid chunk page sequence")
                    if more and not chunks:
                        raise ProtocolError("Chunk stream made no progress")
                elif expected_page == 0:
                    more = False  # old peer: one complete CHUNK_DATA response
                else:
                    raise ProtocolError("Missing final chunk page")
                for chunk_payload in chunks:
                    yield self._chunk_from_payload(chunk_payload)
                if not more:
                    break
                expected_page += 1
        finally:
            writer.close()
            with contextlib.suppress(ConnectionError):
                await writer.wait_closed()

    async def notify_delete(
        self, peer: Peer, relative_path: str, tombstone_vector: VersionVector
    ) -> DeleteAcknowledgement:
        """Notify `peer` that `relative_path` was deleted here (ADR-0028).

        Args:
            peer: The peer to notify.
            relative_path: The deleted file, as a path relative to each
                side's own sync root.
            tombstone_vector: This device's tombstone version vector for
                the file — the receiver compares it against its own
                lineage before applying anything.

        Returns:
            The peer's :class:`DeleteAcknowledgement`. A peer that
            cannot apply deletions (no handler configured) answers
            ``deleted=False`` with reason ``"no_delete_handler"``.

        Raises:
            NoSessionError: If the peer has no confirmed session.
            OSError: If `peer` can't be reached.
            ProtocolError: If the peer's answer is malformed.
        """
        session = self._sessions.get_send_session(peer.device_id)
        if session is None:
            raise NoSessionError(
                f"no confirmed session for {peer.device_id!r} — a handshake must complete first"
            )
        payload = {
            "relative_path": relative_path,
            "version": {"counters": dict(tombstone_vector.counters)},
            **capability_payload(enabled=self._compression_enabled),
        }
        frame = self._channel.seal(session, PacketType.FILE_DELETE, payload)

        reader, writer = await asyncio.open_connection(
            peer.address.ip_address, session.manifest_port
        )
        try:
            await self._write_message(writer, {"envelope": frame})
            response = await self._read_message(reader)
        finally:
            writer.close()
            with contextlib.suppress(ConnectionError):
                await writer.wait_closed()

        response_packet, response_session = self._channel.open(response["envelope"])
        if self._compression_enabled:
            apply_announced_capabilities(response_session, response_packet.payload)
        if response_packet.header.packet_type is not PacketType.FILE_DELETE:
            raise ProtocolError(
                f"expected FILE_DELETE acknowledgement, got {response_packet.header.packet_type}"
            )
        return DeleteAcknowledgement(
            deleted=bool(response_packet.payload["deleted"]),
            reason=str(response_packet.payload["reason"]),
        )

    async def _handle_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """Answer one inbound manifest or chunk-data request on its own connection."""
        if self._stopping or len(self._handlers) >= MAX_CONCURRENT_CONNECTIONS:
            logger.warning("manifest_connection_refused", active=len(self._handlers))
            writer.close()
            with contextlib.suppress(ConnectionError):
                await writer.wait_closed()
            return

        handler = asyncio.current_task()
        assert handler is not None
        self._handlers.add(handler)
        try:
            request = await self._read_message(reader)
            # The session comes from the frame's authenticated session_id, not
            # from any device_id the requester claims.
            request_packet, session = self._channel.open(request["envelope"])
            # The requester's announcement rides on the request payload
            # (ADR-0029): from here on this device may compress frames it
            # sends over this session — the response below included. A
            # v1.8.0 requester sends no announcement, so nothing changes
            # for it.
            if self._compression_enabled:
                apply_announced_capabilities(session, request_packet.payload)

            if request_packet.header.packet_type == PacketType.CHUNK_REQUEST:
                await self._send_chunk_response(writer, session, request_packet.payload)
                return
            elif request_packet.header.packet_type == PacketType.FILE_DELETE:
                response_payload = await self._build_delete_response(request_packet.payload)
                response_type = PacketType.FILE_DELETE
            else:
                response_payload = await self._build_manifest_response(request_packet.payload)
                response_type = PacketType.FILE_MANIFEST

            response_frame = self._channel.seal(
                session,
                response_type,
                {
                    **response_payload,
                    # Announce this device's own decompression capability so
                    # the requester may compress toward us (ADR-0029). A
                    # v1.8.0 requester ignores the unknown msgpack key.
                    **capability_payload(enabled=self._compression_enabled),
                },
            )
            await self._write_message(writer, {"envelope": response_frame})
        except asyncio.CancelledError:
            # An interrupted page is never committed by the pull use case. Do
            # not wait for a stalled peer to drain the send buffer on shutdown.
            writer.transport.abort()
            raise
        except (
            asyncio.IncompleteReadError,
            OSError,
            ChunkEngineError,
            KeyError,
            ProtocolError,
            ReplayProtectionError,
        ) as e:
            writer.transport.abort()
            logger.warning("manifest_exchange_request_failed", error=str(e))
        except UnsafePathError as e:
            # A peer asked for a path outside our sync root. Dropping
            # the connection (rather than answering) is the whole point:
            # the request never reaches the chunk repository.
            logger.warning("manifest_exchange_path_rejected", error=str(e))
        finally:
            self._handlers.discard(handler)
            writer.close()
            with contextlib.suppress(ConnectionError):
                await writer.wait_closed()

    async def _build_manifest_response(self, request_payload: dict[str, Any]) -> dict[str, Any]:
        """Look up the requested file's manifest + version and build a response payload."""
        relative_path = request_payload["relative_path"]
        resolved = self._safe_resolve(relative_path)
        collection = self._chunk_repository.load(resolved)
        version = await self._resolve_version(relative_path)
        response: dict[str, Any] = {
            "found": collection is not None,
            "collection": collection_to_dict(collection) if collection is not None else None,
            # Version is included even when the chunk collection isn't found
            # — a peer may know the file's lineage without a manifest cached
            # yet, though in practice both are written together.
            "version": {"counters": version.counters} if version is not None else None,
        }
        # ADR-0034: a peer about to push this file announces the chunk
        # layout it will use. Validating and storing it — and saying so
        # — is what lets that peer's delta push omit chunks whose
        # digests this device holds at positions the new layout has
        # moved. Every failure mode (missing, malformed, oversized,
        # fingerprint-inconsistent) answers the same way: no
        # acknowledgement, and the requesting peer falls back to
        # conservative same-offset filtering.
        if self._announced_layouts is not None:
            # A hostile announcement must never break the manifest
            # exchange the file's legitimate traffic depends on: any
            # unexpected failure in validation or storage degrades to
            # "no acknowledgement", and the requesting peer falls back
            # to conservative filtering.
            try:
                layout = self._validated_announcement(request_payload, relative_path)
                if layout is not None and self._announced_layouts.record(relative_path, layout):
                    response["layout_ack"] = True
                    if layout.collection.total_size == 0 and layout.collection.chunk_count == 0:
                        response["empty_push"] = True
            except Exception as exc:  # noqa: BLE001 - peer-input guard
                logger.warning(
                    "announced_layout_rejected",
                    relative_path=relative_path,
                    error=str(exc),
                    error_type=type(exc).__name__,
                )
        # ADR-0032: describe any partial transfer this device is
        # mid-way through assembling, committed or not — the resume
        # case is precisely a first push that never finished, where
        # `found` is False. The provider is local state keyed by the
        # (already path-checked) relative path, so a lookup for a path
        # this device never received simply misses.
        if self._partial_inventory_provider is not None:
            inventory = self._partial_inventory_provider(relative_path)
            if inventory is not None:
                response["partial_fingerprint"] = inventory.fingerprint
                response["partial_indices"] = sorted(inventory.indices)
        return response

    def _validated_announcement(
        self, request_payload: dict[str, Any], relative_path: str
    ) -> AnnouncedLayout | None:
        """Parse and bound-check a peer's layout announcement, if one was sent.

        Everything here is peer-supplied and hostile until proven
        otherwise. The checks mirror what the push receiver will
        enforce on arrival: entries bounded (count, per-chunk bytes,
        whole-file bytes), chunks contiguous from offset 0 with
        ascending indices, every entry carrying a SHA-256 digest, and
        the declared fingerprint matching the layout it claims to
        describe — the same binding the arriving push must satisfy
        before the layout is consulted. Any failure returns ``None``
        (no acknowledgement, no store write); nothing raises, because
        a hostile announcement must never break the manifest exchange
        the file's legitimate traffic depends on.
        """
        fingerprint = request_payload.get("announced_fingerprint")
        announcement = request_payload.get("announced_layout")
        if not isinstance(fingerprint, str) or not fingerprint or len(fingerprint) > 128:
            return None
        if not isinstance(announcement, dict):
            return None
        try:
            collection = collection_from_dict(announcement)
        except (KeyError, TypeError, ValueError):
            logger.warning("announced_layout_malformed", relative_path=relative_path)
            return None
        if collection.chunk_count > _MAX_ANNOUNCED_CHUNKS:
            return None
        if collection.total_size > _MAX_ANNOUNCED_FILE_BYTES:
            return None
        expected_offset = 0
        for index, chunk in enumerate(collection.chunks):
            chunk_hash = chunk.chunk_hash
            if (
                chunk.index != index
                or chunk.offset != expected_offset
                or chunk.size <= 0
                or chunk.size > _MAX_ANNOUNCED_CHUNK_BYTES
                or chunk_hash is None
                or chunk_hash.algorithm is not ChunkAlgorithm.SHA256
                or len(chunk_hash.digest) != 64
            ):
                logger.warning(
                    "announced_layout_invalid_entry",
                    relative_path=relative_path,
                    index=index,
                )
                return None
            expected_offset += chunk.size
        if expected_offset != collection.total_size:
            return None
        if collection_fingerprint(collection) != fingerprint:
            logger.warning("announced_layout_fingerprint_mismatch", relative_path=relative_path)
            return None
        return AnnouncedLayout(fingerprint=fingerprint, collection=collection)

    async def _build_delete_response(self, request_payload: dict[str, Any]) -> dict[str, Any]:
        """Path-check a peer's delete notification and delegate to the handler (ADR-0028).

        The path is resolved through the same guard the manifest and
        chunk requests use — an unsafe path is refused before the
        handler ever sees it. With no handler configured, the
        notification is answered but never applied.
        """
        relative_path = request_payload["relative_path"]
        if self._delete_handler is None:
            return {"deleted": False, "reason": "no_delete_handler"}
        try:
            self._safe_resolve(relative_path)
        except UnsafePathError:
            return {"deleted": False, "reason": "unsafe_path"}
        version_payload = request_payload.get("version") or {}
        counters = version_payload.get("counters") or {}
        tombstone_vector = VersionVector({str(k): int(v) for k, v in counters.items()})
        deleted, reason = await self._delete_handler(relative_path, tombstone_vector)
        return {"deleted": bool(deleted), "reason": str(reason)}

    async def _resolve_version(self, relative_path: str) -> VersionVector | None:
        """Look up the local VersionVector for `relative_path`.

        Returns None if no metadata lookup is configured, or if the
        metadata repository has no record for this file (e.g. a file
        that exists on disk but hasn't been seen by the orchestrator
        yet, or a peer that doesn't persist versions).
        """
        if self._metadata_lookup is None:
            return None
        meta = await self._metadata_lookup.get_file_metadata(relative_path)
        if meta is None:
            return None
        return getattr(meta, "version_vector", None)

    async def _send_chunk_response(
        self, writer: asyncio.StreamWriter, session: PeerSession, request: dict[str, Any]
    ) -> None:
        """Send one snapshot's requested ranges; never buffer file-sized streamed responses."""
        path = self._safe_resolve(request["relative_path"])
        requested = set(request["chunk_hashes"])
        paged = request.get("paged_chunks") is True
        collection = await asyncio.to_thread(self._chunk_repository.load, path)
        entries = collection.chunks if collection is not None else ()
        for number, (page, more) in enumerate(self._chunk_pages(entries, requested, paged)):
            chunks = await asyncio.to_thread(self._read_page, path, page) if page else []
            payload: dict[str, Any] = {
                "chunks": chunks,
                **capability_payload(enabled=self._compression_enabled),
            }
            if paged:
                payload.update(chunk_page=number, more_chunks=more)
            frame = self._channel.seal(session, PacketType.CHUNK_DATA, payload)
            # Wait for backpressure before reading the next page from disk.
            await asyncio.wait_for(
                self._write_message(writer, {"envelope": frame}), timeout=MESSAGE_READ_TIMEOUT
            )

    @staticmethod
    def _chunk_pages(
        entries: tuple[ChunkMetadata, ...], requested: set[str], paged: bool
    ) -> Iterator[tuple[list[ChunkMetadata], bool]]:
        page: list[ChunkMetadata] = []
        used = 0
        hard_budget = MAX_MESSAGE_SIZE - _FRAME_HEADROOM
        for entry in entries:
            if entry.chunk_hash is None or entry.chunk_hash.digest not in requested:
                continue
            # Account for the encoded metadata and the binary length prefix
            # before reading the range. b"" already accounts for a bin8 prefix;
            # four extra bytes safely cover promotion to bin16/bin32.
            size = entry.size + len(msgpack.packb(_chunk_payload(entry, b""))) + 4
            if entry.size > _MAX_ANNOUNCED_CHUNK_BYTES or size > hard_budget:
                raise ProtocolError("Chunk exceeds the supported response size")
            if (
                paged
                and page
                and (
                    len(page) >= _PULL_PAGE_CHUNKS
                    or used + size > min(_PULL_PAGE_BYTES, hard_budget)
                )
            ):
                yield page, True
                page = []
                used = 0
            if used + size > hard_budget:
                raise ProtocolError("Pull requires a client with paged chunk responses")
            page.append(entry)
            used += size
        # No matches is a valid, explicitly final empty response.
        yield page, False

    @staticmethod
    def _read_page(path: Path, entries: list[ChunkMetadata]) -> list[dict[str, Any]]:
        result = []
        with path.open("rb") as stream:
            for entry in entries:
                stream.seek(entry.offset)
                data = stream.read(entry.size)
                if len(data) != entry.size:
                    raise ProtocolError("File changed while serving a chunk page")
                result.append(_chunk_payload(entry, data))
        return result

    @staticmethod
    def _chunk_from_payload(payload: dict[str, Any]) -> Chunk:
        """Reconstruct a `Chunk` from a decoded chunk-response payload entry."""
        metadata = ChunkMetadata(
            chunk_id=str(payload["chunk_id"]),
            index=int(payload["index"]),
            size=int(payload["size"]),
            offset=int(payload["offset"]),
            chunk_hash=ChunkHash(
                algorithm=ChunkAlgorithm(payload["hash_algorithm"]),
                digest=str(payload["hash_digest"]),
            ),
        )
        return Chunk(metadata=metadata, data=payload["data"])

    @staticmethod
    async def _write_message(writer: asyncio.StreamWriter, message: dict[str, Any]) -> None:
        """Write a length-prefixed, msgpack-encoded message."""
        data = msgpack.packb(message)
        writer.write(struct.pack(_LENGTH_PREFIX_FORMAT, len(data)) + data)
        await writer.drain()

    @staticmethod
    async def _read_message(reader: asyncio.StreamReader) -> dict[str, Any]:
        """Read and decode a length-prefixed, msgpack-encoded message."""
        data = await read_length_prefixed(reader, max_size=MAX_MESSAGE_SIZE)
        result: dict[str, Any] = msgpack.unpackb(data, raw=False)
        return result

    def _safe_resolve(self, relative_path: str) -> Path:
        """Resolve a peer-supplied relative path against the sync root.

        Delegates to :func:`~securesync.shared.safe_path.resolve_within`
        so this transport and the push receiver enforce exactly the same
        rules. This previously used a ``str.startswith`` prefix
        comparison, which is both weaker than it looks (``/srv/sync-evil``
        passes a check against ``/srv/sync``) and inconsistent with the
        push path, which had no check at all.

        Raises:
            UnsafePathError: If the path would resolve outside the sync root.
        """
        return resolve_within(self._sync_root, relative_path)


def _chunk_payload(entry: ChunkMetadata, data: bytes) -> dict[str, Any]:
    digest = entry.chunk_hash
    assert digest is not None  # _chunk_pages selects only hashed entries
    return {
        "chunk_id": entry.chunk_id,
        "index": entry.index,
        "size": entry.size,
        "offset": entry.offset,
        "hash_algorithm": digest.algorithm.value,
        "hash_digest": digest.digest,
        "data": data,
    }
