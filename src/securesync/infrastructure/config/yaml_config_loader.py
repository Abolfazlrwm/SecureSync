"""Infrastructure for loading configuration from YAML files and environment."""

from __future__ import annotations

import os
from pathlib import Path

import yaml

from securesync.domain.config import Configuration, NetworkConfig, RuntimeProfile, StorageConfig


class ConfigurationError(ValueError):
    """A configuration file cannot safely be used for sync."""


class YamlConfigLoader:
    """Loads and merges configuration from multiple sources."""

    @staticmethod
    def load(path: str) -> Configuration:
        """Load configuration from a YAML file.

        Args:
            path: Path to the YAML configuration file.

        Returns:
            A populated Configuration object.
        """
        with open(path, encoding="utf-8-sig") as f:
            try:
                data = yaml.safe_load(f)
            except yaml.YAMLError as exc:
                # The source line echoed by PyYAML might contain sensitive values.
                raise ConfigurationError("Invalid YAML syntax in configuration") from exc
        if data is None:
            data = {}
        if not isinstance(data, dict):
            raise ConfigurationError("Configuration must be a mapping")

        # Extract sections
        storage_data = data.get("storage", {})
        network_data = data.get("network", {})

        for section, values in (("storage", storage_data), ("network", network_data)):
            if not isinstance(values, dict):
                raise ConfigurationError(f"{section} must be a mapping")
        for key in ("database_path", "sync_directory", "chunk_repository_path"):
            if key in storage_data and not (
                isinstance(storage_data[key], str) and storage_data[key]
            ):
                raise ConfigurationError(f"storage.{key} must be a non-empty path")
        database_path = storage_data.get("database_path", "metadata.db")
        storage = StorageConfig(
            sync_directory=storage_data.get("sync_directory", os.getcwd()),
            database_path=database_path,
            chunk_repository_path=storage_data.get(
                "chunk_repository_path", str(Path(database_path).resolve().parent / "chunks")
            ),
            chunk_size=storage_data.get("chunk_size", 4 * 1024 * 1024),
            chunking_strategy=storage_data.get("chunking_strategy", "fixed"),
            cdc_avg_chunk_size=storage_data.get("cdc_avg_chunk_size", 1024 * 1024),
            watch_enabled=storage_data.get("watch_enabled", True),
            tombstone_reconcile_interval_s=storage_data.get("tombstone_reconcile_interval_s", 3600),
            tombstone_retention_days=storage_data.get("tombstone_retention_days", 30),
            resume_retention_days=int(storage_data.get("resume_retention_days", 7)),
        )

        network = NetworkConfig(
            port=network_data.get("port", 8080),
            discovery_enabled=network_data.get("discovery_enabled", True),
            mDNS_service_type=network_data.get("mDNS_service_type", "_securesync._tcp.local."),
            transfer_port=network_data.get("transfer_port", 8082),
            manifest_port=network_data.get("manifest_port", 8083),
            compression_enabled=network_data.get("compression_enabled", True),
            bandwidth_limit_mib_s=float(network_data.get("bandwidth_limit_mib_s", 0.0)),
        )

        return Configuration(
            profile=RuntimeProfile(data.get("profile", "production")),
            storage=storage,
            network=network,
            device_id=data.get("device_id"),
            log_level=data.get("log_level", "INFO"),
        )

    @classmethod
    def load_for_sync(cls, path: str) -> Configuration:
        """Reject unsafe storage layouts before opening files, keys or sockets."""
        config = cls.load(path)
        storage = config.storage
        sync_root = Path(storage.sync_directory).resolve()
        state_dir = Path(storage.database_path).resolve().parent
        cache_dir = Path(storage.chunk_repository_path).resolve()
        if Path(path).resolve().is_relative_to(sync_root):
            raise ConfigurationError(
                "The configuration file must be outside storage.sync_directory"
            )
        if state_dir.is_relative_to(sync_root):
            raise ConfigurationError(
                "The directory containing storage.database_path holds private device state; "
                "it must be outside storage.sync_directory"
            )
        if cache_dir.is_relative_to(sync_root) or sync_root.is_relative_to(cache_dir):
            raise ConfigurationError("storage.chunk_repository_path must not overlap the sync tree")
        return config
