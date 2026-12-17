# A two-device demo

A laptop sends a 784,024-byte report to a NAS. The next two edits both
change just one line. Why does one send **one chunk** and the other
**fourteen**?

## Four pushes, one report

| Push and change | Chunks sent |
| --- | ---: |
| 1. First copy, fixed boundaries | **12** |
| 2. Approve the last line | **1** |
| 3. Switch to content-defined boundaries and edit the title | **14** |
| 4. Edit the title again | **1** |

The third push replaces the old layout. On the fourth, the receiver can
reuse the chunks after the title. **Count is not byte size**: chunks can
have different lengths. The two devices reported matching checksums
after each push.

- [Compare bytes for the same edit under both strategies](performance.md#content-defined-chunking-adr-0033).
- [See what a retry sends after an interruption](performance.md#resumable-transfers-adr-0032). That is a separate experiment, not a fifth push.

<details markdown="1">
<summary>Show or hide the terminal recording (27 seconds, loops)</summary>

![Two-device demo: laptop pushes a report to a NAS, pushes a one-line
edit that transfers a single chunk, switches both devices to
content-defined chunking, and shows the recorded sync state](assets/demo-run.svg)

</details>

The [demo script](https://github.com/Abolfazlrwm/SecureSync/blob/main/demo/run-demo.sh)
produced this output. The animation shortens pauses. For a text-only
transcript, download the [raw session](assets/demo-session.cast) and run
`asciinema cat demo-session.cast`. Both recordings come from
[the same capture](https://github.com/Abolfazlrwm/SecureSync/blob/main/scripts/render_demo_assets.py).

## What happens, step by step

The script creates two temporary directories, `laptop` and `nas`, each
with its own `config.yaml`, identity, and SQLite store. Discovery is
switched off in both: the two devices sit on localhost, so mDNS would
add nothing but noise. The NAS runs `securesync daemon`, which binds
its three ports and waits.

The laptop writes a report — 784,024 bytes, which is 12 chunks at the
configured 64 KiB chunk size — and pushes it with
`securesync sync sync/report.md --peer 127.0.0.1:22010`. Every line of the
report carries twelve hex characters derived (deterministically) from
its line number, so the bytes vary enough for content-defined chunking
to cut where the content actually changes later in the run — and so
the chunk counts you see are a property of the script, reproducible on
your machine. Before any file data moves, the two devices do an X25519
key exchange signed with their Ed25519 identity keys. This is the
first time they meet, so the laptop pins the NAS's key into its trust
store; from now on, any other key claiming to be `nas` is refused.
Then the laptop sends a manifest of chunk hashes, the NAS says which
ones it is missing, and 12 chunks go over the wire. Both sides print
the same SHA-256, which is not a coincidence — the NAS verified every
chunk against the digest the laptop declared before writing a byte
(ADR 0027 covers how the handshake protects this exchange).

Then the last line of the report changes: `STATUS: DRAFT` becomes
`STATUS: APPROVED`. The second push transfers **1** chunk, not 12.
That number is honest rather than lucky: the edit sits deliberately at
the end of the file because fixed-size chunking cuts at every 64 KiB
boundary. A change on line one shifts every boundary after it, and all
12 chunks would differ even though 99.9% of the bytes did not. Editing
the tail leaves the first 11 chunks byte-identical, so the delta
calculation has something to skip. On a real deployment the same logic
applies wherever your editor happens to write — appended logs, for
instance, behave like the demo.

The run then flips the script on that limitation. Both devices switch
to the opt-in content-defined strategy
([ADR-0033](adr/0033-content-defined-chunking.md)) — one config line
each — and the NAS daemon restarts, because the chunking strategy is
read at startup. Content-defined boundaries follow the bytes, which is
exactly what a line-one edit wants: cut points sit inside the content,
so bytes that did not change keep landing in chunks with the same
content, whatever their offset. The price comes first, and the demo
shows it honestly: the third push (the same laptop's line-one edit,
under the new boundaries) transfers **14** chunks — the whole file,
because the NAS's recorded baseline is still a fixed-size layout, and
none of the new cuts coincide with it. Every strategy switch re-chunks
every baseline like this once; ADR-0033 documents that cost up front.

The fourth push is the payoff. The laptop edits line one again —
`Q4 report - finalized` becomes `Q4 report - FINAL, signed off`, a
length-changing edit at the very top of the file, the case fixed-size
chunking handles worst — and **1** chunk crosses the network. Every
chunk behind the edit re-derived the same cut points and the same
digests, so the delta skipped them; the [performance page](performance.md)
measures the same effect at larger scale. The two pushes side by side
are the whole trade-off in four numbers: 12, 1, 14, 1.

Finally the laptop runs `securesync status --files`, the read-only
window on its own sync state. Everything it prints comes off local disk
— the metadata database, the chunk cache, the trust store — and nothing
goes over the network, so it cannot disturb a running daemon. It shows
the file as tracked and live with its version vector (`{"laptop": 4}`
after four pushes), the chunk baseline the delta calculation will compare
against next time (14 chunks now — the content-defined layout the last
push installed), the storage each layer uses, the network settings that
shaped the last transfer, and the trust store: one peer, `nas`, pinned
on first contact and read from the same store the daemon maintains.

## Run it yourself

Use Bash and Python 3.12 or later in an activated virtual environment.
The demo script and its checksum helper live together in the repository,
not in the Python wheel. Keep both files in the `demo/` directory. After
each push the helper waits up to five seconds for the receiver’s SHA-256
to match the current report. A missing or older copy does not count as
success. If it still differs at the deadline the demo stops and prints
both checksums, or `missing report` if the file never appeared.

```
git clone https://github.com/Abolfazlrwm/SecureSync
cd SecureSync
pip install -e .
bash demo/run-demo.sh
```

If you already installed a [release wheel](https://github.com/Abolfazlrwm/SecureSync/releases),
use the matching source tag and skip `pip install -e .`. Run the script
from the repository root with `securesync` on `PATH`. It finishes in well
under a minute, prints matching checksums after every push, and removes
both temporary devices on exit — no root, nothing persistent, and
nothing leaves localhost. It also refuses to start if the demo ports
are already owned by a daemon from an aborted earlier run, rather than
syncing against stale state. If a step fails, the NAS's `daemon.log`
inside the temporary directory is kept until the script exits; the
[troubleshooting page](troubleshooting.md) explains the log lines.

The daemon behind the NAS does watch its own sync directory — a file
appearing there is pushed to every peer it knows about — but this demo
stays on the explicit path: the laptop decides when to push. The
watcher side is what makes the daemon a sync node rather than a dumb
receiver; the two-device watcher run is covered by
[tests/integration/test_watch_triggered_sync.py](https://github.com/Abolfazlrwm/SecureSync/blob/main/tests/integration/test_watch_triggered_sync.py)
in CI, and the discovery-and-push loop is described in
[networking.md](networking.md).
