"""Exercise the demo's file checks without starting a daemon or waiting on real time."""

from pathlib import Path

import pytest

from demo import verify_report as demo


def test_verifies_the_latest_revision(tmp_path: Path, monkeypatch, capsys) -> None:
    source = tmp_path / "laptop"
    target = tmp_path / "nas"
    source.write_bytes(b"current")
    target.write_bytes(b"stale")
    waits = []

    def replace_report(delay: float) -> None:
        waits.append(delay)
        if len(waits) == 1:
            target.unlink()
        else:
            target.write_bytes(source.read_bytes())

    monkeypatch.setattr(demo, "sleep", replace_report)
    assert demo.verify_report(source, target, "push 2")
    assert len(waits) == 2
    assert "push 2: checksums match" in capsys.readouterr().out


@pytest.mark.parametrize("stale", [False, True])
def test_timeout_is_bounded_and_reports_failure(tmp_path: Path, monkeypatch, capsys, stale) -> None:
    source = tmp_path / "laptop"
    target = tmp_path / "nas"
    source.write_bytes(b"new")
    if stale:
        target.write_bytes(b"old")
    waits = []
    monkeypatch.setattr(demo, "monotonic", lambda: sum(waits))
    monkeypatch.setattr(demo, "sleep", waits.append)
    assert not demo.verify_report(source, target, "push 1", timeout=0.25)
    assert sum(waits) == pytest.approx(0.25)
    output = capsys.readouterr()
    assert "push 1: CHECKSUM MISMATCH" in output.err
    assert ("missing report" in output.out) is not stale


def test_matching_report_requires_no_wait(tmp_path: Path, monkeypatch) -> None:
    source = tmp_path / "laptop"
    target = tmp_path / "nas"
    source.write_bytes(b"complete")
    target.write_bytes(b"complete")
    monkeypatch.setattr(demo, "sleep", lambda _: pytest.fail("unexpected wait"))
    assert demo.verify_report(source, target, "push 3", timeout=0)


def test_missing_source_is_not_a_transient_receiver_error(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        demo.verify_report(tmp_path / "missing", tmp_path / "target", "push 4")
