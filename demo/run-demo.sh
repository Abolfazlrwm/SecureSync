#!/usr/bin/env bash
# A scripted two-device run: a "laptop" pushes a report to a "nas" running
# the SecureSync daemon, checks the checksums, edits the report, and pushes
# again — the second push moves only the chunk that changed.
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

step "Two devices, a laptop and a NAS, each with its own folder"
write_config "$LAPTOP" laptop 22000
write_config "$NAS" nas 22010
echo "laptop: $LAPTOP"
echo "nas:    $NAS  (daemon on 127.0.0.1:22010)"

step "Starting the NAS daemon"
cd "$NAS"
securesync daemon -c config.yaml >daemon.log 2>&1 &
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
echo "daemon is up (pid $DAEMON_PID)"

step "Writing a ~750 KB report on the laptop"
awk 'BEGIN {
    printf "Q3 report\n";
    for (i = 1; i <= 16000; i++) printf "quarterly figures and margin notes - line %06d\n", i;
    printf "STATUS: DRAFT\n"
}' > "$LAPTOP/sync/report.md"
echo "size: $(wc -c < "$LAPTOP/sync/report.md") bytes"

step "Pushing it: securesync sync sync/report.md --peer 127.0.0.1:22010"
cd "$LAPTOP"
securesync sync sync/report.md --peer 127.0.0.1:22010 2>/dev/null

step "Checksums on both devices"
A="$(sha256sum "$LAPTOP/sync/report.md" | awk '{print $1}')"
B="$(sha256sum "$NAS/sync/report.md" | awk '{print $1}')"
echo "laptop: $A"
echo "nas:    $B"
if [ "$A" = "$B" ]; then
    echo "checksums match"
else
    echo "CHECKSUM MISMATCH" >&2
    exit 1
fi

step "The report is approved on the laptop (last line: DRAFT -> APPROVED)"
sed -i '$ s/DRAFT/APPROVED/' "$LAPTOP/sync/report.md"

step "Pushing the edit — only the changed chunk crosses the network"
securesync sync sync/report.md --peer 127.0.0.1:22010 2>/dev/null

step "The NAS copy now ends with"
tail -1 "$NAS/sync/report.md"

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
