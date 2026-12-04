"""``ContentDefinedChunkingStrategy`` — FastCDC-style content-defined chunking.

The second :class:`~securesync.domain.chunking.ChunkingStrategy`
implementation, added six releases after the port anticipated it (ADR-0007
named this exact adapter; ADR-0033 records why it exists now and what it
costs). Where ``FixedSizeChunkingStrategy`` cuts every ``chunk_size`` bytes
regardless of content — so a single byte inserted near a file's start
changes every boundary and the next sync re-sends the whole file — this
strategy cuts wherever a rolling fingerprint over the actual bytes crosses
a threshold. Boundaries follow the content, not absolute offsets, so bytes
already held by a peer survive edits that shift the file's layout.

The fingerprint is a 64-bit gear hash: ``fp = ((fp << 1) + GEAR[byte]) mod
2^64``. The per-byte cost is one table index, one shift and one add; the
gear table below is generated at import time by a fixed-seed splitmix64
expansion, so every machine and every run derives the identical table and
identical boundaries — chunking is a pure function of the bytes, which is
what lets two peers independently chunk the same content into the same
chunks without coordinating.

Boundary selection follows the FastCDC paper's normalized chunking (Xia
et al., 2015), rescaled to SecureSync's chunk sizes. Positions below
``min_size`` never cut; from there to ``avg_size`` the fingerprint is
tested against a mask one bit shorter than ``log2(avg)`` — a
twice-average-probability cut that keeps most chunks near the target —
and from ``avg_size`` to ``max_size`` against a mask three bits longer —
a one-eighth-probability cut that lets the occasional long run survive
without pushing every chunk to the cap. ``max_size`` is a hard cut.

This module imports no hashing library; hashing remains a separate
concern (:class:`~securesync.domain.chunking.ChunkHasher`), and no I/O
happens here — the strategy only ever inspects bytes a reader has already
read.
"""

from __future__ import annotations

from securesync.domain.chunk_exceptions import InvalidChunkSizeError
from securesync.domain.chunking import ChunkingStrategy

#: Smallest average chunk size accepted — below this the per-chunk
#: overhead (one manifest record, one hash, one push message each)
#: starts to dominate the delta savings the strategy exists to provide.
MIN_AVG_CHUNK_SIZE = 64 * 1024

#: Largest average chunk size accepted — above this the boundary
#: probability drops so far that most files fit in one or two chunks and
#: the strategy behaves like fixed-size chunking with extra CPU cost.
MAX_AVG_CHUNK_SIZE = 16 * 1024 * 1024

#: 64-bit mask. The gear hash is defined modulo 2**64; masking every
#: step keeps the Python integer at machine-word size instead of
#: letting it grow without bound.
_U64 = (1 << 64) - 1

#: Fixed seed for the gear-table expansion. Arbitrary but stable —
#: never change this value (or the splitmix64 constants below), or
#: previously produced chunk boundaries will no longer reproduce, and
#: peers chunking with an older and a newer build would disagree about
#: where one chunk ends and the next begins.
_GEAR_TABLE_SEED = 0x53A4_1F2E_9B7C_60D8


def _build_gear_table() -> list[int]:
    """Expand the fixed seed into 256 full-quality 64-bit entries.

    splitmix64 is used because every output bit passes an avalanche
    test independently of the others, and the boundary masks test
    individual *low* bits — a generator whose low bits were weaker
    than its high bits (xorshift, for one) would bias where boundaries
    fall. Deterministic by construction: no ``random``, no entropy, no
    platform variation.

    Returns:
        256 gear constants, one per possible byte value.
    """
    state = _GEAR_TABLE_SEED
    table: list[int] = []
    for _ in range(256):
        state = (state + 0x9E37_79B9_7F4A_7C15) & _U64
        z = state
        z = ((z ^ (z >> 30)) * 0xBF58_476D_1CE4_E5B9) & _U64
        z = ((z ^ (z >> 27)) * 0x94D0_49BB_1331_11EB) & _U64
        z = z ^ (z >> 31)
        table.append(z)
    return table


#: The gear table itself — built once at import, shared by every
#: instance. Mutation would corrupt every strategy in the process;
#: the list is treated as immutable by convention and never exposed.
_GEAR = _build_gear_table()


def _low_bits_mask(bits: int) -> int:
    """A mask over ``bits`` low bits — the boundary test for one region."""
    return (1 << bits) - 1


class ContentDefinedChunkingStrategy(ChunkingStrategy):
    """Cuts where a rolling gear fingerprint crosses a content boundary.

    Configuration is a single target, ``avg_chunk_size`` (a power of
    two); ``min_size`` and ``max_size`` derive from it at a 1:4 ratio
    in each direction, matching the FastCDC paper's proportions. The
    realized mean chunk length lands somewhat above the target — the
    normalized masks bias toward the target but the tail below
    ``max_size`` is real; the exact distribution for a given workload
    is measured, not asserted, in ``benchmarks/bench_cdc.py``.

    A single instance may be reused across files: the rolling state is
    reset at every cut (including final-at-EOF cuts), so each chunk
    starts from a clean fingerprint. As a defensive guard against a
    state leak from an abandoned chunk (an exception mid-file leaving
    the fingerprint half-way through), a call whose buffer is shorter
    than the bytes already consumed is treated as the start of a new
    chunk and re-hashed from scratch rather than trusted.

    Throughput is honest pure-Python: roughly an order of magnitude
    slower than :class:`FixedSizeChunkingStrategy`'s zero-per-byte
    cutting, measured in ``benchmarks/bench_cdc.py`` alongside the
    delta savings that are the reason to pay it. That is why this
    strategy is opt-in per configuration and ``fixed-size`` remains
    the default.
    """

    def __init__(self, avg_chunk_size: int = 1024 * 1024) -> None:
        """Initialize the strategy.

        Args:
            avg_chunk_size: The target mean chunk length, in bytes.
                Must be a power of two in
                ``[MIN_AVG_CHUNK_SIZE, MAX_AVG_CHUNK_SIZE]``. The
                minimum and maximum chunk bounds derive from it:
                ``min = avg / 4``, ``max = avg * 4``.

        Raises:
            InvalidChunkSizeError: If ``avg_chunk_size`` is out of
                range or not a power of two.
        """
        if avg_chunk_size < MIN_AVG_CHUNK_SIZE or avg_chunk_size > MAX_AVG_CHUNK_SIZE:
            raise InvalidChunkSizeError(
                f"avg_chunk_size must be in [{MIN_AVG_CHUNK_SIZE}, {MAX_AVG_CHUNK_SIZE}], "
                f"got {avg_chunk_size}"
            )
        if avg_chunk_size & (avg_chunk_size - 1) != 0:
            raise InvalidChunkSizeError(
                f"avg_chunk_size must be a power of two, got {avg_chunk_size}"
            )
        self._avg = avg_chunk_size
        self._min = avg_chunk_size // 4
        self._max = avg_chunk_size * 4
        bits = avg_chunk_size.bit_length() - 1  # log2, exactly, for a power of two
        self._mask_early = _low_bits_mask(bits - 1)  # ~2/avg cut probability
        self._mask_late = _low_bits_mask(bits + 2)  # ~1/(4*avg) cut probability
        self._fingerprint = 0
        self._consumed = 0

    @property
    def avg_chunk_size(self) -> int:
        """The configured target mean chunk length, in bytes."""
        return self._avg

    @property
    def min_size(self) -> int:
        """No boundary may cut below this many bytes into a chunk."""
        return self._min

    @property
    def max_size(self) -> int:
        """Every non-final chunk is cut at or before this many bytes."""
        return self._max

    @property
    def name(self) -> str:
        """See :attr:`ChunkingStrategy.name`."""
        return "content-defined"

    @property
    def preferred_read_block_size(self) -> int:
        """See :attr:`ChunkingStrategy.preferred_read_block_size`.

        A reader may hand the strategy one whole maximum-size chunk in
        a single read; ``StreamingChunkReader`` still clamps this to
        its own hard cap.
        """
        return self._max

    def reset(self) -> None:
        """Drop the rolling state, as if no byte had been consumed.

        Called internally at every cut; exposed for callers that
        abandon a chunk mid-way and want the instance provably clean
        before reusing it.
        """
        self._fingerprint = 0
        self._consumed = 0

    def next_cut(self, buffered: memoryview, *, at_eof: bool) -> int | None:
        """See :meth:`ChunkingStrategy.next_cut`.

        The rolling state persists across calls for the chunk being
        assembled: bytes are hashed exactly once, in order, and the
        boundary test runs as each byte crosses ``min_size``. A cut
        consumes and resets; the next call starts a fresh chunk.
        """
        available = len(buffered)
        if available == 0:
            return None

        gear = _GEAR
        fingerprint = self._fingerprint
        consumed = self._consumed

        # Defensive re-synchronization: within one chunk the caller's
        # buffer only ever grows, so a buffer shorter than the bytes
        # already hashed cannot be the same chunk — the instance is
        # seeing a new chunk while carrying stale state (an abandoned
        # cut, an exception mid-file). Restart this chunk from scratch
        # rather than produce boundaries that skipped bytes.
        if available < consumed:
            fingerprint = 0
            consumed = 0

        min_size = self._min
        avg_size = self._avg
        max_size = self._max
        mask_early = self._mask_early
        mask_late = self._mask_late

        # Consume newly arrived bytes one at a time, testing the
        # boundary the moment each byte's fingerprint is known. Bytes
        # below min_size are hashed but never cut; the mask tightens
        # after avg_size so long content does not run to the cap.
        limit = min(available, max_size)
        while consumed < limit:
            fingerprint = ((fingerprint << 1) + gear[buffered[consumed]]) & _U64
            consumed += 1
            if consumed >= min_size:
                mask = mask_early if consumed < avg_size else mask_late
                if not fingerprint & mask:
                    self._fingerprint = 0
                    self._consumed = 0
                    return consumed

        self._fingerprint = fingerprint
        self._consumed = consumed

        # The cap is a hard cut regardless of the fingerprint, and at
        # EOF whatever has been hashed is the final chunk (even if it
        # is shorter than min_size — a tail is a tail).
        if consumed >= max_size or at_eof:
            self._fingerprint = 0
            self._consumed = 0
            return consumed

        return None
