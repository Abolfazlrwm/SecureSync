# A two-device demo

Reading about a sync tool is not the same as watching one move a file.
This page runs the whole thing: two devices, a real handshake, a 784 KB
report crossing an encrypted connection, a one-line edit, and a second
push that moves exactly one chunk. It is the script from
[demo/run-demo.sh](https://github.com/Abolfazlrwm/SecureSync/blob/main/demo/run-demo.sh)
in the repository, run for real and played back here.

![Two-device demo: laptop pushes a report to a NAS, pushes a one-line
edit that transfers a single chunk, and shows the recorded sync state](assets/demo-run.svg)

The output above is from a real run — every line, including the
checksums, is what the terminal printed. The animation smooths the
pauses so it plays in under twenty seconds. If you want the raw
session instead, grab
[demo-session.cast](assets/demo-session.cast) and run
`asciinema cat demo-session.cast`; it replays the same output without
any rendering. Both assets are generated from a fresh demo run by
[scripts/render_demo_assets.py](https://github.com/Abolfazlrwm/SecureSync/blob/main/scripts/render_demo_assets.py),
so they can never drift from what the script actually does.

## What happens, step by step

The script creates two temporary directories, `laptop` and `nas`, each
with its own `config.yaml`, identity, and SQLite store. Discovery is
switched off in both: the two devices sit on localhost, so mDNS would
add nothing but noise. The NAS runs `securesync daemon`, which binds
its three ports and waits.

The laptop writes a report — 784,024 bytes, which is 12 chunks at the
configured 64 KiB chunk size — and pushes it with
`securesync sync report.md --peer 127.0.0.1:22010`. Before any file
data moves, the two devices do an X25519 key exchange signed with their
Ed25519 identity keys. This is the first time they meet, so the laptop
pins the NAS's key into its trust store; from now on, any other key
claiming to be `nas` is refused. Then the laptop sends a manifest of
chunk hashes, the NAS says which ones it is missing, and 12 chunks go
over the wire. Both sides print the same SHA-256, which is not a
coincidence — the NAS verified every chunk against the digest the
laptop declared before writing a byte (ADR 0027 covers how the
handshake protects this exchange).

Then the last line of the report changes: `STATUS: DRAFT` becomes
`STATUS: APPROVED`. The second push transfers **1** chunk, not 12.
That number is honest rather than lucky: the edit sits deliberately at
the end of the file because fixed-size chunking cuts at every 64 KiB
boundary. A change on line one shifts every boundary after it, and all
12 chunks would differ even though 99.9% of the bytes did not. Editing
the tail leaves the first 11 chunks byte-identical, so the delta
calculation has something to skip. On a real deployment the same logic
applies wherever your editor happens to write — appended logs, for
instance, behave like the demo. For the other case there is the opt-in
content-defined strategy
([ADR-0033](adr/0033-content-defined-chunking.md)): its boundaries
follow the bytes, so the line-one edit re-sends only the chunks
overlapping the edit instead of all 12 — the
[performance page](performance.md) measures both sides of that
trade-off. The demo stays on the default fixed-size strategy, which is
also why the second push can be narrated chunk by chunk.

Finally the laptop runs `securesync status --files`, the read-only
window on its own sync state. Everything it prints comes off local disk
— the metadata database, the chunk cache, the trust store — and nothing
goes over the network, so it cannot disturb a running daemon. It shows
the file as tracked and live with its version vector (`{"laptop": 2}`
after two pushes), the chunk baseline the delta calculation will compare
against next time (12 chunks, read from the chunk cache manifest, where
both sides actually record baselines), the storage each layer uses, the
network settings that shaped the last transfer, and the trust store —
which is still empty at that moment, because the pinning shown in the
next step is exactly what fills it.

## Run it yourself

The script needs nothing but Python 3.12 and a `securesync` on PATH:

```
git clone https://github.com/Abolfazlrwm/SecureSync
cd SecureSync
pip install -e .
bash demo/run-demo.sh
```

or, without a checkout, install a wheel from the
[releases page](https://github.com/Abolfazlrwm/SecureSync/releases)
and run `bash demo/run-demo.sh` from anywhere. It finishes in a few
seconds, prints matching checksums twice, and removes both temporary
devices on exit — no root, nothing persistent, and nothing leaves
localhost. If a step fails, the NAS's `daemon.log` inside the
temporary directory is kept until the script exits; the
[troubleshooting page](troubleshooting.md) explains the log lines.

The daemon behind the NAS does watch its own sync directory — a file
appearing there is pushed to every peer it knows about — but this demo
stays on the explicit path: the laptop decides when to push. The
watcher side is what makes the daemon a sync node rather than a dumb
receiver; the two-device watcher run is covered by
[tests/integration/test_watch_triggered_sync.py](https://github.com/Abolfazlrwm/SecureSync/blob/main/tests/integration/test_watch_triggered_sync.py)
in CI, and the discovery-and-push loop is described in
[networking.md](networking.md).
