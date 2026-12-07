"""Read YAML configuration, validate known settings and apply omitted defaults."""

from __future__ import annotations

import math
import os
import re
from dataclasses import fields
from pathlib import Path
from typing import Any

import yaml
from yaml.nodes import MappingNode, ScalarNode

from securesync.domain.config import Configuration, NetworkConfig, RuntimeProfile, StorageConfig


class ConfigurationError(ValueError):
    """A configuration file cannot safely be used for sync."""


class _ConfigSafeLoader(yaml.SafeLoader):
    """Reject duplicate settings before merges are expanded or a value is lost."""

    # PyYAML passes an opaque composer anchor through this hook unchanged.
    def compose_mapping_node(self, anchor: Any) -> MappingNode:
        node = super().compose_mapping_node(anchor)
        seen: set[tuple[str, str]] = set()
        for key, _ in node.value:
            if isinstance(key, ScalarNode):
                identity = (key.tag, key.value)
                if identity in seen:
                    raise ConfigurationError(
                        f"Duplicate YAML key on line {key.start_mark.line + 1}"
                    )
                seen.add(identity)
        return node


def _integer(key: str, value: object, minimum: int, maximum: int | None = None) -> None:
    if type(value) is not int or value < minimum or (maximum is not None and value > maximum):
        bounds = f"{minimum}..{maximum}" if maximum is not None else f">= {minimum}"
        raise ConfigurationError(f"{key} must be an integer in the range {bounds}")


def _validate_settings(config: Configuration) -> None:
    from securesync.infrastructure.chunking import CHUNKING_STRATEGY_NAMES
    from securesync.infrastructure.chunking.content_defined_chunking import (
        MAX_AVG_CHUNK_SIZE,
        MIN_AVG_CHUNK_SIZE,
    )

    storage, network = config.storage, config.network
    for key, value in (
        ("storage.watch_enabled", storage.watch_enabled),
        ("network.discovery_enabled", network.discovery_enabled),
        ("network.compression_enabled", network.compression_enabled),
    ):
        if type(value) is not bool:
            raise ConfigurationError(f"{key} must be a YAML boolean (true or false, unquoted)")
    for key in ("port", "transfer_port", "manifest_port"):
        _integer(f"network.{key}", getattr(network, key), 1, 65535)
    if len({network.port, network.transfer_port, network.manifest_port}) != 3:
        raise ConfigurationError("network.port, transfer_port and manifest_port must be distinct")
    for key in (
        "resume_retention_days",
        "tombstone_retention_days",
        "tombstone_reconcile_interval_s",
    ):
        _integer(f"storage.{key}", getattr(storage, key), 0)
    _integer("storage.chunk_size", storage.chunk_size, 1, 64 * 1024 * 1024)
    _integer(
        "storage.cdc_avg_chunk_size",
        storage.cdc_avg_chunk_size,
        MIN_AVG_CHUNK_SIZE,
        MAX_AVG_CHUNK_SIZE,
    )
    if storage.cdc_avg_chunk_size & (storage.cdc_avg_chunk_size - 1):
        raise ConfigurationError("storage.cdc_avg_chunk_size must be a power of two")
    if storage.chunking_strategy not in CHUNKING_STRATEGY_NAMES:
        raise ConfigurationError("storage.chunking_strategy must be fixed or content-defined")
    if config.device_id is not None and not (
        isinstance(config.device_id, str) and config.device_id.strip()
    ):
        raise ConfigurationError("device_id must be a non-empty string or null")
    if config.log_level not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
        raise ConfigurationError("log_level must be DEBUG, INFO, WARNING, ERROR or CRITICAL")
    service = network.mDNS_service_type
    match = (
        re.fullmatch(r"_([A-Za-z0-9-]{1,15})\._tcp\.local\.", service)
        if isinstance(service, str)
        else None
    )
    if match is None or not (
        re.search(r"[a-zA-Z]", match[1])
        and match[1][0] != "-"
        and match[1][-1] != "-"
        and "--" not in match[1]
    ):
        raise ConfigurationError("network.mDNS_service_type must be a valid local TCP service type")


def _bandwidth(value: object) -> float:
    message = "network.bandwidth_limit_mib_s must be a finite non-negative number"
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ConfigurationError(message)
    try:
        rate = float(value)
    except OverflowError:
        raise ConfigurationError(message) from None
    if rate < 0 or not math.isfinite(rate * 1024 * 1024):
        raise ConfigurationError(message)
    return rate


class YamlConfigLoader:
    """Loads YAML over built-in defaults; optional strict mode also catches typos."""

    @staticmethod
    def load(path: str, *, strict: bool = False) -> Configuration:
        """Load configuration from a YAML file.

        Args:
            path: Path to the YAML configuration file.

        Returns:
            A populated Configuration object.
        """
        with open(path, encoding="utf-8-sig") as f:
            try:
                data = yaml.load(f, Loader=_ConfigSafeLoader)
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
        if strict:
            for prefix, values, model in (
                ("", data, Configuration),
                ("storage.", storage_data, StorageConfig),
                ("network.", network_data, NetworkConfig),
            ):
                known = {field.name for field in fields(model)}
                for name in values:
                    if name not in known:
                        label = (
                            name
                            if isinstance(name, str)
                            and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", name)
                            else "<invalid name>"
                        )
                        raise ConfigurationError(f"Unknown configuration key: {prefix}{label}")
        for key in ("database_path", "sync_directory", "chunk_repository_path"):
            if key in storage_data and not (
                isinstance(storage_data[key], str)
                and storage_data[key].strip()
                and "\x00" not in storage_data[key]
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
            resume_retention_days=storage_data.get("resume_retention_days", 7),
        )

        network = NetworkConfig(
            port=network_data.get("port", 8080),
            discovery_enabled=network_data.get("discovery_enabled", True),
            mDNS_service_type=network_data.get("mDNS_service_type", "_securesync._tcp.local."),
            transfer_port=network_data.get("transfer_port", 8082),
            manifest_port=network_data.get("manifest_port", 8083),
            compression_enabled=network_data.get("compression_enabled", True),
            bandwidth_limit_mib_s=_bandwidth(network_data.get("bandwidth_limit_mib_s", 0.0)),
        )

        try:
            profile = RuntimeProfile(data.get("profile", "production"))
        except ValueError:
            raise ConfigurationError("profile must be development, testing or production") from None
        config = Configuration(
            profile=profile,
            storage=storage,
            network=network,
            device_id=data.get("device_id"),
            log_level=data.get("log_level", "INFO"),
        )

        _validate_settings(config)
        return config

    @classmethod
    def load_for_sync(cls, path: str, *, strict: bool = False) -> Configuration:
        """Reject unsafe storage layouts before opening files, keys or sockets."""
        config = cls.load(path, strict=strict)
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
