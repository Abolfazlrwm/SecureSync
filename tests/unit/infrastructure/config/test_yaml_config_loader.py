"""Unit tests for YamlConfigLoader."""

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
