"""Ed25519 implementation of the IdentityProvider port.

Persists a device's long-term signing keypair as two raw-byte files
on disk, generating them once on first use. Separate from
:class:`~securesync.infrastructure.crypto.pyca_crypto.PycaKeyExchangeProvider`
(X25519, ephemeral, never persisted) — see ``domain/identity.py``'s
module docstring for why these are different key types for different
purposes.
"""

from __future__ import annotations

import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from securesync.domain.identity import IdentityKeyPair, IdentityProvider
from securesync.domain.identity_exceptions import IdentityError


class Ed25519IdentityProvider(IdentityProvider):
    """Persists a device's Ed25519 identity keypair as files under `storage_dir`."""

    def __init__(self, storage_dir: Path) -> None:
        """Initialize the provider.

        Args:
            storage_dir: Directory the keypair is stored in (created
                if missing). File permissions on the private key are
                restricted to the owner where the platform supports it.
        """
        self._private_key_path = storage_dir / "identity.private"
        self._public_key_path = storage_dir / "identity.public"

    def load_or_create(self) -> IdentityKeyPair:
        """Load this device's persisted identity, generating one if none exists.

        Returns:
            The (possibly newly created) `IdentityKeyPair`.
        """
        has_private = self._private_key_path.exists()
        has_public = self._public_key_path.exists()
        if has_private != has_public:
            raise IdentityError("Incomplete device identity; restore the matching pair from backup")
        if has_private:
            raw = self._private_key_path.read_bytes()
            public = self._public_key_path.read_bytes()
            try:
                expected = Ed25519PrivateKey.from_private_bytes(raw).public_key().public_bytes_raw()
            except ValueError as exc:
                raise IdentityError("Invalid device identity; restore from backup") from exc
            if public != expected:
                raise IdentityError("Device identity files do not match; restore from backup")
            return IdentityKeyPair(private_key=raw, public_key=public)

        key = Ed25519PrivateKey.generate()
        keypair = IdentityKeyPair(key.private_bytes_raw(), key.public_key().public_bytes_raw())
        self._private_key_path.parent.mkdir(parents=True, exist_ok=True)
        # Never replace a key installed by another process. Apply POSIX permissions
        # at creation, not in a later chmod. Windows relies on the directory ACL.
        for path, data in (
            (self._private_key_path, keypair.private_key),
            (self._public_key_path, keypair.public_key),
        ):
            fd = os.open(
                path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600
            )
            with os.fdopen(fd, "wb") as destination:
                destination.write(data)
                destination.flush()
                os.fsync(destination.fileno())
        return keypair

    def sign(self, private_key: bytes, message: bytes) -> bytes:
        """Sign `message` with `private_key`.

        Args:
            private_key: Raw Ed25519 private key bytes.
            message: The bytes to sign.

        Returns:
            The raw signature bytes.
        """
        return Ed25519PrivateKey.from_private_bytes(private_key).sign(message)

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        """Verify `signature` over `message` was produced by `public_key`'s private key.

        Args:
            public_key: Raw Ed25519 public key bytes.
            message: The bytes that were signed.
            signature: The signature to verify.

        Returns:
            True if the signature is valid, False otherwise.
        """
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
            return True
        except InvalidSignature:
            return False
