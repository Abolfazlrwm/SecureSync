"""Unit tests for YamlConfigLoader."""

import pytest
import yaml

from securesync.domain.config import RuntimeProfile
from securesync.infrastructure.config.yaml_config_loader import YamlConfigLoader


def test_load_valid_config(tmp_path) -> None:
    config_data = {
        "profile": "development",
        "storage": {
            "sync_directory": "/tmp/sync",
            "database_path": "test.db",
        },
        "network": {
            "port": 9090,
        },
        "log_level": "DEBUG",
    }

    config_file = tmp_path / "config.yaml"
    with open(config_file, "w") as f:
        yaml.dump(config_data, f)

    config = YamlConfigLoader.load(str(config_file))

    assert config.profile == RuntimeProfile.DEVELOPMENT
    assert config.storage.sync_directory == "/tmp/sync"
    assert config.storage.database_path == "test.db"
    assert config.network.port == 9090
    assert config.log_level == "DEBUG"


def test_load_minimal_config(tmp_path) -> None:
    config_file = tmp_path / "minimal.yaml"
    with open(config_file, "w") as f:
        f.write("")  # Empty file

    config = YamlConfigLoader.load(str(config_file))

    assert config.profile == RuntimeProfile.PRODUCTION
    assert config.network.port == 8080
    assert config.log_level == "INFO"


def test_compression_defaults_to_enabled(tmp_path) -> None:
    config_file = tmp_path / "default.yaml"
    with open(config_file, "w") as f:
        f.write("")

    config = YamlConfigLoader.load(str(config_file))

    assert config.network.compression_enabled is True


def test_compression_can_be_disabled(tmp_path) -> None:
    """`network.compression_enabled: false` opts out of ADR-0029 entirely —
    the device announces nothing, reads nothing, and sends legacy bytes."""
    config_data = {"network": {"compression_enabled": False}}
    config_file = tmp_path / "nocomp.yaml"
    with open(config_file, "w") as f:
        yaml.dump(config_data, f)

    config = YamlConfigLoader.load(str(config_file))

    assert config.network.compression_enabled is False


def test_tombstone_reconciliation_defaults(tmp_path) -> None:
    """ADR-0030 ships enabled: hourly pass, 30-day retention."""
    config_file = tmp_path / "default.yaml"
    with open(config_file, "w") as f:
        f.write("")

    config = YamlConfigLoader.load(str(config_file))

    assert config.storage.tombstone_reconcile_interval_s == 3600
    assert config.storage.tombstone_retention_days == 30


def test_tombstone_reconciliation_can_be_configured_and_disabled(tmp_path) -> None:
    """Both knobs round-trip from YAML; retention 0 disables pruning."""
    config_data = {
        "storage": {
            "tombstone_reconcile_interval_s": 0,
            "tombstone_retention_days": 0,
        }
    }
    config_file = tmp_path / "nogc.yaml"
    with open(config_file, "w") as f:
        yaml.dump(config_data, f)

    config = YamlConfigLoader.load(str(config_file))

    assert config.storage.tombstone_reconcile_interval_s == 0
    assert config.storage.tombstone_retention_days == 0


def test_bandwidth_limit_defaults_to_unlimited(tmp_path) -> None:
    """ADR-0031 ships off: no limiter exists on the hot path unless asked."""
    config_file = tmp_path / "default.yaml"
    with open(config_file, "w") as f:
        f.write("")

    config = YamlConfigLoader.load(str(config_file))

    assert config.network.bandwidth_limit_mib_s == 0.0


def test_bandwidth_limit_round_trips_from_yaml(tmp_path) -> None:
    config_data = {"network": {"bandwidth_limit_mib_s": 2.5}}
    config_file = tmp_path / "limited.yaml"
    with open(config_file, "w") as f:
        yaml.dump(config_data, f)

    config = YamlConfigLoader.load(str(config_file))

    assert config.network.bandwidth_limit_mib_s == 2.5


def test_chunking_strategy_defaults_to_fixed(tmp_path) -> None:
    """ADR-0033 ships opt-in: absent keys mean today's fixed-size chunking."""
    config_file = tmp_path / "default.yaml"
    with open(config_file, "w") as f:
        f.write("")

    config = YamlConfigLoader.load(str(config_file))

    assert config.storage.chunking_strategy == "fixed"
    assert config.storage.cdc_avg_chunk_size == 1024 * 1024


def test_chunking_strategy_round_trips_from_yaml(tmp_path) -> None:
    """Both content-defined keys round-trip from YAML."""
    config_data = {
        "storage": {
            "chunking_strategy": "content-defined",
            "cdc_avg_chunk_size": 512 * 1024,
        }
    }
    config_file = tmp_path / "cdc.yaml"
    with open(config_file, "w") as f:
        yaml.dump(config_data, f)

    config = YamlConfigLoader.load(str(config_file))

    assert config.storage.chunking_strategy == "content-defined"
    assert config.storage.cdc_avg_chunk_size == 512 * 1024


@pytest.mark.parametrize("section", ["storage", "network"])
def test_config_rejects_non_mapping_section(tmp_path, section):
    config = tmp_path / "device.yaml"
    config.write_text(yaml.safe_dump({section: ["unexpected"]}))
    with pytest.raises(ValueError, match=section):
        YamlConfigLoader.load(str(config))


@pytest.mark.parametrize("unsafe", ["state", "cache", "parent_cache"])
def test_runtime_rejects_overlapping_storage(tmp_path, unsafe):
    shared = tmp_path / "shared"
    state = shared / "state" if unsafe == "state" else tmp_path / "state"
    cache = {"state": state / "chunks", "cache": shared / "cache", "parent_cache": tmp_path}[unsafe]
    storage = {
        "sync_directory": str(shared),
        "database_path": str(state / "metadata.db"),
        "chunk_repository_path": str(cache),
    }
    config = tmp_path / "device.yaml"
    config.write_text(yaml.safe_dump({"storage": storage}))
    with pytest.raises(ValueError, match="storage"):
        YamlConfigLoader.load_for_sync(str(config))
    assert list(tmp_path.iterdir()) == [config]


def test_runtime_rejects_a_config_inside_the_shared_tree(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    config = shared / "config.yaml"
    config.write_text(
        yaml.safe_dump(
            {
                "storage": {
                    "sync_directory": str(shared),
                    "database_path": str(tmp_path / "state" / "db"),
                }
            }
        )
    )
    with pytest.raises(ValueError, match="configuration file"):
        YamlConfigLoader.load_for_sync(str(config))


@pytest.mark.parametrize(
    "section,key,value",
    [
        ("storage", "watch_enabled", "false"),
        ("network", "compression_enabled", "false"),
        ("network", "discovery_enabled", 1),
        ("network", "port", True),
        ("network", "transfer_port", 65536),
        ("network", "manifest_port", -1),
        ("network", "bandwidth_limit_mib_s", float("nan")),
        ("network", "bandwidth_limit_mib_s", float("inf")),
        ("network", "bandwidth_limit_mib_s", -2),
        ("storage", "resume_retention_days", 1.5),
        ("storage", "tombstone_retention_days", -1),
        ("storage", "chunk_size", 0),
        ("storage", "cdc_avg_chunk_size", 100000),
        ("storage", "chunking_strategy", "unknown"),
    ],
)
def test_invalid_runtime_setting_names_its_field(tmp_path, section, key, value):
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump({section: {key: value}}))
    with pytest.raises(ValueError, match=rf"{section}\.{key}"):
        YamlConfigLoader.load(str(path))


def test_listener_ports_must_be_distinct_including_defaults(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("network: {port: 8082}")
    with pytest.raises(ValueError, match="distinct"):
        YamlConfigLoader.load(str(path))


def test_strict_keys_are_opt_in_for_backwards_compatibility(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("network: {manfest_port: 9000}")
    assert YamlConfigLoader.load(str(path)).network.manifest_port == 8083
    with pytest.raises(ValueError, match="network.manfest_port"):
        YamlConfigLoader.load(str(path), strict=True)


def test_duplicate_keys_are_rejected_but_yaml_merge_override_is_valid(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("network:\n  port: 8080\n  port: 9000\n")
    with pytest.raises(ValueError, match="Duplicate YAML key on line 3"):
        YamlConfigLoader.load(str(path))
    path.write_text("network: {<<: &defaults {port: 8090}, port: 9000}")
    assert YamlConfigLoader.load(str(path), strict=True).network.port == 9000
