#!/usr/bin/env bash
# A scripted two-device run: a "laptop" pushes a report to a "nas" running
# the SecureSync daemon, checks the checksums, edits the report, and pushes
# again — the second push moves only the chunk that changed. Then both
# devices switch to content-defined chunking, and the same demo shows what
# that buys: an edit at the very top of the file transfers one chunk instead
# of all twelve.
#
# Needs the `securesync` command on PATH (a release wheel from GitHub, or
# `pip install -e .` from a checkout). Both devices live in a temporary
# directory that is removed when the script ends, so nothing is left behind.

set -euo pipefail

if ! command -v securesync >/dev/null 2>&1; then
    echo "securesync is not on PATH. Install it first:" >&2
    echo "  pip install securesync-<version>-py3-none-any.whl   # from Releases" >&2
    echo "  pip install -e .                                    # from a checkout" >&2
    exit 1
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/securesync-demo.XXXXXX")"
LAPTOP="$WORK/laptop"
NAS="$WORK/nas"
DAEMON_PID=""
cleanup() {
    if [ -n "$DAEMON_PID" ]; then
        kill "$DAEMON_PID" 2>/dev/null || true
        wait "$DAEMON_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$1"; }

check() {
    local label="$1"
    local a b="" deadline
    a="$(sha256sum "$LAPTOP/sync/report.md" | awk '{print $1}')"
    # The receiver may still be replacing the file when the sender exits.
    # Wait for this revision, not just an earlier copy at the same path.
    deadline=$((SECONDS + 5))
    while :; do
        if [[ -f "$NAS/sync/report.md" ]]; then
            b="$(sha256sum "$NAS/sync/report.md" | awk '{print $1}')"
            if [[ "$a" == "$b" ]]; then
                break
            fi
        else
            b=""
        fi
        if ((SECONDS >= deadline)); then
            break
        fi
        sleep 0.1
    done
    echo "laptop: $a"
    echo "nas:    ${b:-missing report}"
    if [[ -n "$b" && "$a" == "$b" ]]; then
        echo "$label: checksums match"
    else
        echo "$label: CHECKSUM MISMATCH" >&2
        exit 1
    fi
}

write_config() {
    local dir="$1" device="$2" base_port="$3"
    mkdir -p "$dir/storage" "$dir/sync"
    cat > "$dir/config.yaml" <<EOF
device_id: "$device"
profile: "production"
storage:
  sync_directory: "$dir/sync"
  database_path: "$dir/storage/metadata.db"
  chunk_repository_path: "$dir/storage/chunks"
  chunk_size: 65536
network:
  port: $base_port
  transfer_port: $((base_port + 1))
  manifest_port: $((base_port + 2))
  discovery_enabled: false
log_level: "INFO"
EOF
}

start_daemon() {
    cd "$NAS"
    securesync daemon -c config.yaml >>daemon.log 2>&1 &
    DAEMON_PID=$!
    cd "$WORK"
    # The manifest port binds last, so once it answers, all three are up.
    for _ in $(seq 1 50); do
        if (exec 3<>/dev/tcp/127.0.0.1/22012) 2>/dev/null; then
            exec 3>&- 3<&-
            break
        fi
        sleep 0.2
    done
    kill -0 "$DAEMON_PID" 2>/dev/null || { echo "daemon died — see $NAS/daemon.log" >&2; exit 1; }
}

step "Two devices, a laptop and a NAS, each with its own folder"
write_config "$LAPTOP" laptop 22000
write_config "$NAS" nas 22010
echo "laptop: $LAPTOP"
echo "nas:    $NAS  (daemon on 127.0.0.1:22010)"

# A daemon left behind by an aborted earlier run owns these ports and
# would answer with stale state — refuse to start on top of it.
if (exec 3<>/dev/tcp/127.0.0.1/22012) 2>/dev/null; then
    exec 3>&- 3<&-
    echo "port 22012 is already owned by another process —" >&2
    echo "another demo run or daemon is still using it; stop that first" >&2
    exit 1
fi

step "Starting the NAS daemon"
start_daemon
echo "daemon is up (pid $DAEMON_PID)"

step "Writing a ~750 KB report on the laptop"
# Every line carries twelve hex characters derived (deterministically)
# from its line number: varied enough bytes that content-defined
# chunking can cut where the content changes, and reproducible so the
# chunk counts below are a property of the script, not of a run.
python3 - "$LAPTOP/sync/report.md" <<'EOF'
import hashlib, sys
from pathlib import Path
lines = ["Q3 report\n"]
for i in range(1, 16001):
    ref = hashlib.sha256(str(i).encode()).hexdigest()[:12]
    lines.append(f"line {i:06d} ref {ref} quarterly margin xy\n")
lines.append("STATUS: DRAFT\n")
Path(sys.argv[1]).write_text("".join(lines))
print(f"size: {Path(sys.argv[1]).stat().st_size} bytes")
EOF

step "Pushing it: securesync sync sync/report.md --peer 127.0.0.1:22010"
cd "$LAPTOP"
securesync sync sync/report.md --peer 127.0.0.1:22010 2>/dev/null
check "push 1"

step "The report is approved on the laptop (last line: DRAFT -> APPROVED)"
sed -i '$ s/DRAFT/APPROVED/' "$LAPTOP/sync/report.md"

step "Pushing the edit — only the changed chunk crosses the network"
securesync sync sync/report.md --peer 127.0.0.1:22010 2>/dev/null
check "push 2"

step "The NAS copy now ends with"
tail -1 "$NAS/sync/report.md"

step "Both devices switch to content-defined chunking (one config line each)"
# Boundaries now follow the bytes instead of fixed 64 KiB offsets. A
# switch re-chunks every baseline once — the next push pays for the
# whole file, and the pushes after it only move what changed.
python3 - "$WORK" <<'EOF'
import sys
from pathlib import Path
work = Path(sys.argv[1])
for side in ("laptop", "nas"):
    config = work / side / "config.yaml"
    text = config.read_text()
    text = text.replace(
        "  chunk_size: 65536\n",
        "  chunk_size: 65536\n"
        '  chunking_strategy: "content-defined"\n'
        "  cdc_avg_chunk_size: 65536\n",
    )
    config.write_text(text)
print("chunking_strategy: content-defined (avg 64 KiB) on both devices")
EOF

step "Restarting the NAS daemon — the chunking strategy is read at startup"
kill "$DAEMON_PID" 2>/dev/null || true
wait "$DAEMON_PID" 2>/dev/null || true
DAEMON_PID=""
start_daemon
echo "daemon restarted (pid $DAEMON_PID)"

step "An edit at the very top of the report (line one, and it shifts the length)"
python3 - "$LAPTOP/sync/report.md" <<'EOF'
import sys
from pathlib import Path
p = Path(sys.argv[1])
text = p.read_text()
assert text.startswith("Q3 report\n"), "unexpected report header"
p.write_text(text.replace("Q3 report\n", "Q4 report - finalized\n", 1))
print("'Q3 report' -> 'Q4 report - finalized'")
EOF

step "First push under content-defined chunking — the one-time re-chunk"
cd "$LAPTOP"
securesync sync sync/report.md --peer 127.0.0.1:22010 2>/dev/null
check "push 3"

step "Another edit at the very top of the report"
python3 - "$LAPTOP/sync/report.md" <<'EOF'
import sys
from pathlib import Path
p = Path(sys.argv[1])
text = p.read_text()
p.write_text(text.replace("Q4 report - finalized\n", "Q4 report - FINAL, signed off\n", 1))
print("'Q4 report - finalized' -> 'Q4 report - FINAL, signed off'")
EOF

step "Pushing it — fixed boundaries would re-send every chunk behind the edit"
securesync sync sync/report.md --peer 127.0.0.1:22010 2>/dev/null
check "push 4"

step "What the laptop recorded so far: securesync status --files"
# Read-only: reads the metadata store and the chunk cache, touches no daemon.
securesync status --files

step "First contact pinned the NAS identity on the laptop (trust-on-first-use)"
python3 - "$LAPTOP/storage/trusted_peers.json" <<'EOF'
import json, sys
peers = json.load(open(sys.argv[1]))
for device_id in peers:
    print(f"trusted peer: {device_id}")
EOF

echo
echo "Done. Both devices lived in a temporary directory that has been"
echo "removed — nothing installed, nothing left behind."
