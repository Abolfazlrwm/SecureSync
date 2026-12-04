"""Unit tests for the chunking strategy factory (`build_chunking_strategy`)."""

from __future__ import annotations

import pytest

from securesync.infrastructure.chunking import (
    CHUNKING_STRATEGY_NAMES,
    UnknownChunkingStrategyError,
    build_chunking_strategy,
)
from securesync.infrastructure.chunking.content_defined_chunking import (
    ContentDefinedChunkingStrategy,
)
from securesync.infrastructure.chunking.streaming_chunk_reader import (
    FixedSizeChunkingStrategy,
)


def test_offered_names_are_stable() -> None:
    """The advertised strategy names are exactly the two shipped ones."""
    assert CHUNKING_STRATEGY_NAMES == ("fixed", "content-defined")


def test_builds_fixed_size_strategy() -> None:
    """`"fixed"` maps to `FixedSizeChunkingStrategy` with the given size."""
    strategy = build_chunking_strategy("fixed", chunk_size=1024, cdc_avg_chunk_size=4096)
    assert isinstance(strategy, FixedSizeChunkingStrategy)
    assert strategy.chunk_size == 1024


def test_builds_content_defined_strategy() -> None:
    """`"content-defined"` maps to `ContentDefinedChunkingStrategy` with the
    given target, and ignores the fixed strategy's chunk size."""
    strategy = build_chunking_strategy(
        "content-defined", chunk_size=1024, cdc_avg_chunk_size=256 * 1024
    )
    assert isinstance(strategy, ContentDefinedChunkingStrategy)
    assert strategy.avg_chunk_size == 256 * 1024


def test_unknown_strategy_name_rejected() -> None:
    """A typo in `storage.chunking_strategy` fails loudly, not silently."""
    with pytest.raises(UnknownChunkingStrategyError, match="must be one of"):
        build_chunking_strategy("fastcdc", chunk_size=1024, cdc_avg_chunk_size=4096)


def test_strategy_validation_still_applies() -> None:
    """A recognized name with invalid parameters still raises the
    strategy's own validation error."""
    with pytest.raises(Exception, match="power of two"):
        build_chunking_strategy(
            "content-defined", chunk_size=1024, cdc_avg_chunk_size=3 * 1024 * 1024
        )
