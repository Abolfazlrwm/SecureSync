"""SecureSync — chunking infrastructure adapters.

Concrete implementations of the ``domain.chunking`` ports
(``ChunkingStrategy``, ``ChunkReader``, ``ChunkHasher``, ``ChunkWriter``,
``ChunkRepository``). See ``docs/architecture.md`` for how this package
fits into the layering.
"""

from __future__ import annotations

from securesync.domain.chunking import ChunkingStrategy
from securesync.infrastructure.chunking.content_defined_chunking import (
    ContentDefinedChunkingStrategy,
)
from securesync.infrastructure.chunking.streaming_chunk_reader import (
    FixedSizeChunkingStrategy,
    StreamingChunkReader,
)

#: Strategy names accepted by :func:`build_chunking_strategy`, in the
#: order they should be offered to users.
CHUNKING_STRATEGY_NAMES = ("fixed", "content-defined")


class UnknownChunkingStrategyError(ValueError):
    """Raised when a configuration names a chunking strategy that doesn't exist."""


def build_chunking_strategy(
    strategy: str, *, chunk_size: int, cdc_avg_chunk_size: int
) -> ChunkingStrategy:
    """Construct the configured :class:`ChunkingStrategy` from raw config values.

    The one place that maps configuration strings to strategy
    instances, so the daemon and the one-shot CLI paths cannot drift
    apart. Both shipped strategies are wired here; a third (the port's
    docstring mentions Rabin-style variants) joins this function and
    :data:`CHUNKING_STRATEGY_NAMES` and nowhere else.

    Args:
        strategy: The ``storage.chunking_strategy`` value — ``"fixed"``
            or ``"content-defined"``.
        chunk_size: The ``storage.chunk_size`` value, used by the
            fixed-size strategy.
        cdc_avg_chunk_size: The ``storage.cdc_avg_chunk_size`` value,
            used by the content-defined strategy.

    Returns:
        A freshly constructed strategy of the requested kind.

    Raises:
        UnknownChunkingStrategyError: If ``strategy`` names no
            shipped strategy.
    """
    if strategy == "fixed":
        return FixedSizeChunkingStrategy(chunk_size=chunk_size)
    if strategy == "content-defined":
        return ContentDefinedChunkingStrategy(avg_chunk_size=cdc_avg_chunk_size)
    raise UnknownChunkingStrategyError(
        f"storage.chunking_strategy must be one of {', '.join(CHUNKING_STRATEGY_NAMES)}, "
        f"got {strategy!r}"
    )


__all__ = [
    "CHUNKING_STRATEGY_NAMES",
    "ContentDefinedChunkingStrategy",
    "FixedSizeChunkingStrategy",
    "StreamingChunkReader",
    "UnknownChunkingStrategyError",
    "build_chunking_strategy",
]
