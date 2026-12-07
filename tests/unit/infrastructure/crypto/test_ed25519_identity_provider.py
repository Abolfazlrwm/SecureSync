"""Unit tests for Ed25519IdentityProvider."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from securesync.domain.identity_exceptions import IdentityError
from securesync.infrastructure.crypto.ed25519_identity_provider import Ed25519IdentityProvider


class TestLoadOrCreate:
    """Tests for identity generation and persistence."""

    def test_creates_a_new_identity_when_none_exists(self, tmp_path: Path) -> None:
        provider = Ed25519IdentityProvider(tmp_path)

        keypair = provider.load_or_create()

        assert len(keypair.private_key) == 32
        assert len(keypair.public_key) == 32

    def test_returns_the_same_identity_on_repeated_calls(self, tmp_path: Path) -> None:
        provider = Ed25519IdentityProvider(tmp_path)

        first = provider.load_or_create()
        second = provider.load_or_create()

        assert first.public_key == second.public_key
        assert first.private_key == second.private_key

    def test_persists_across_provider_instances(self, tmp_path: Path) -> None:
        first_provider = Ed25519IdentityProvider(tmp_path)
        original = first_provider.load_or_create()

        second_provider = Ed25519IdentityProvider(tmp_path)
        reloaded = second_provider.load_or_create()

        assert reloaded.public_key == original.public_key

    def test_different_storage_dirs_get_different_identities(self, tmp_path: Path) -> None:
        provider_a = Ed25519IdentityProvider(tmp_path / "a")
        provider_b = Ed25519IdentityProvider(tmp_path / "b")

        keypair_a = provider_a.load_or_create()
        keypair_b = provider_b.load_or_create()

        assert keypair_a.public_key != keypair_b.public_key


class TestSignAndVerify:
    """Tests for signing and signature verification."""

    def test_valid_signature_verifies(self, tmp_path: Path) -> None:
        provider = Ed25519IdentityProvider(tmp_path)
        keypair = provider.load_or_create()
        message = b"hello handshake"

        signature = provider.sign(keypair.private_key, message)

        assert provider.verify(keypair.public_key, message, signature) is True

    def test_tampered_message_fails_verification(self, tmp_path: Path) -> None:
        provider = Ed25519IdentityProvider(tmp_path)
        keypair = provider.load_or_create()
        signature = provider.sign(keypair.private_key, b"original message")

        assert provider.verify(keypair.public_key, b"tampered message", signature) is False

    def test_signature_from_a_different_key_fails_verification(self, tmp_path: Path) -> None:
        provider = Ed25519IdentityProvider(tmp_path)
        keypair_a = Ed25519IdentityProvider(tmp_path / "a").load_or_create()
        keypair_b = Ed25519IdentityProvider(tmp_path / "b").load_or_create()
        message = b"hello handshake"

        signature = provider.sign(keypair_a.private_key, message)

        assert provider.verify(keypair_b.public_key, message, signature) is False


@pytest.mark.parametrize("missing", ["identity.private", "identity.public"])
def test_incomplete_pair_is_not_replaced(tmp_path: Path, missing: str) -> None:
    provider = Ed25519IdentityProvider(tmp_path)
    provider.load_or_create()
    (tmp_path / missing).unlink()
    remaining = next(tmp_path.iterdir())
    original = remaining.read_bytes()
    with pytest.raises(IdentityError, match="Incomplete"):
        provider.load_or_create()
    assert remaining.read_bytes() == original
    assert not (tmp_path / missing).exists()


def test_mismatched_identity_is_not_loaded(tmp_path: Path) -> None:
    provider = Ed25519IdentityProvider(tmp_path)
    provider.load_or_create()
    (tmp_path / "identity.public").write_bytes(bytes(32))
    with pytest.raises(IdentityError, match="do not match"):
        provider.load_or_create()


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits do not describe Windows ACLs")
def test_private_key_is_owner_only(tmp_path: Path) -> None:
    Ed25519IdentityProvider(tmp_path).load_or_create()
    assert stat.S_IMODE((tmp_path / "identity.private").stat().st_mode) & 0o077 == 0
