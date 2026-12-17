"""Wait for the current report revision, even while the receiver replaces the file."""

import hashlib
import sys
from pathlib import Path
from time import monotonic, sleep


def checksum(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_report(source: Path, target: Path, label: str, timeout: float = 5.0) -> bool:
    expected = checksum(source)
    deadline = monotonic() + timeout
    while True:
        try:
            observed = checksum(target)
        except FileNotFoundError:
            # The receiver may rename the file between revisions. A separate
            # existence check before opening it would still leave a race.
            observed = None
        remaining = deadline - monotonic()
        if observed == expected or remaining <= 0:
            break
        sleep(min(0.1, remaining))

    print(f"laptop: {expected}")
    print(f"nas:    {observed or 'missing report'}")
    if observed != expected:
        print(f"{label}: CHECKSUM MISMATCH", file=sys.stderr)
        return False
    print(f"{label}: checksums match")
    return True


if __name__ == "__main__":
    checked = verify_report(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])
    sys.exit(0 if checked else 1)
