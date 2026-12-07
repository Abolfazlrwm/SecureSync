# Changelog

All notable changes to this project are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Dependencies

- Chunk manifests are encoded with the standard-library `json` module, and
  `orjson` is no longer a dependency. Its latest release, 3.13.0, is affected
  by PYSEC-2026-4403 through PYSEC-2026-4406, which have no fixed version yet.
  The manifest bytes are unchanged, so existing chunk caches load as before.

### Transfer policies

- Manual push and pull honor compression opt-out and the same directional
  bandwidth settings as the daemon. Limited pulls reserve missing content bytes
  before opening their requests; repeated positions are counted without fetching
  the same digest group twice. The burst for CDC handles its largest chunk.

### Configuration preflight

- `check-config [-c PATH] [--json]` catches mistyped keys, duplicate options,
  invalid values, conflicting ports and unsafe storage layouts without creating
  state. Daemon and explicit sync reject invalid known settings before startup.
  CI checks both shipped example configurations.

### Large-file pulls

- Pulls can receive multiple authenticated chunk-data pages over one connection.
  Content larger than the single-message limit no longer needs a larger frame
  limit. Page generation observes socket backpressure; interrupted pulls keep
  the existing destination. Older peers retain the original single-reply format.

### Local integrity check

- `securesync verify PATH...` compares files with their saved chunk layouts
  without rehashing them into the cache or contacting peers. `--all` checks
  the tracked live paths, `--json` emits a versioned report, and nonzero exit
  codes distinguish findings from command/configuration errors.

### Transfer correctness

- Automatic sync preserves both copies when causal versions conflict or equal
  versions disagree about byte layout. Look for `file_conflict_preserved` in
  the daemon log. An explicit push/pull remains an operator-directed transfer.

- Count uploaded positions, not distinct hashes. Repeated chunks, layout-only
  reorders and truncations now drive the receiver with the correct frame count.
- Support creating and truncating to an empty file via a negotiated empty-layout
  push. Peers without that capability receive an explicit error, not a false
  success. Disabling parked-transfer persistence does not disable layout checks.
- A pull checks whether its destination was edited or replaced while bytes were
  in flight. On a detected change it preserves the local copy. Cancellation and
  unexpected disconnection clean up staged images without deleting the live file.
- Pull distinguishes a committed empty file from a missing/partial-only manifest.
  Explicit pull reports missing files per item and records the version returned
  with the verified manifest, even when no content chunks crossed the network.

### Storage and deployment hardening

- `check-storage` validates sync/state separation without writing files or
  opening sockets. The daemon and explicit commands use the same check and
  honor the configured manifest cache. See the configuration guide before
  upgrading a deployment with a non-default cache path.
- `init` preserves existing config. New devices have distinct persistent IDs;
  explicit sync and daemon mode agree when no name is configured. An explicit
  `peers --config` no longer falls back to an unrelated trust store.
- Key files are created exclusively; an incomplete or mismatched keypair
  stops startup rather than silently changing device identity.
- SQLite file/chunk updates are atomic. Explicit rollback works and concurrent
  saves cannot mix chunk generations. Listing reads a single ordered snapshot
  using an additive `(file_path, chunk_index)` index; no data migration required.
- Partial daemon startup now unwinds workers, listeners and stores. Compose
  launches the daemon and persists each peer's private state separately.
- The publish workflow verifies the SBOM together with the distributions but
  passes only the wheel and sdist to PyPI. Demo CI retains fresh recordings when
  the comparison fails, and container CI checks startup and state isolation.

### Added

- The demo page now shows content-defined chunking doing its job, not
  just fixed-size delta sync. After the two fixed-size pushes (12
  chunks, then 1), both devices switch strategies — one config line
  each, plus a daemon restart, because the chunking strategy is read at
  startup — and the recording follows through the honest one-time
  re-chunk (14 chunks) to the payoff: a second length-changing edit at
  the very top of the file transfers **1** chunk, where the fixed-size
  first act showed the same class of edit would re-send all 12. The
  demo report's lines now carry deterministic per-line hex refs so the
  content-defined cuts land on real content boundaries and every chunk
  count is reproducible; the recorded assets are regenerated from the
  real run, and two consecutive runs produce byte-identical output
  modulo the ephemeral directory name and pid. The script also refuses
  to start when the demo ports are already owned by a daemon from an
  aborted earlier run, instead of syncing against stale state.

- CI now keeps the demo page honest by force: a new job re-runs the real
  two-device demo on every push and compares the bytes it prints against
  the recorded assets the demo page embeds
  (`scripts/render_demo_assets.py --check`). Editing the demo script
  without re-recording now fails CI instead of letting the page quietly
  show output the script no longer produces. `make demo-check` gives
  contributors the same check locally, and the README gained live
  release and CodeQL badges.

### Fixed

- `securesync status` and `securesync peers` read the trust store from
  `~/.securesync` regardless of configuration, while the daemon and
  `sync --peer` pin peers next to the configured database — so a device
  that had pinned a peer reported `Trusted peers: 0` (and `status` could
  never show the peer it actually syncs with). Both commands now resolve
  the store the way `bootstrap` and `run_sync` write it: beside
  `storage.database_path`. `peers` grows a `--config` option; with no
  config anywhere it keeps the home-directory fallback, matching `init`'s
  default storage dir. Found by watching the recorded demo claim an empty
  trust store one step after printing the pinned peer.

- Documentation accuracy pass, found by auditing every doc against the
  code and the release metadata: the architecture page still claimed
  there was "no socket transport yet" and pointed at the in-process
  transport as the only adapter — a direct contradiction of the real
  TCP transport the demo and the end-to-end tests run on; it now lists
  the actual port set and adapters (`TcpTransferTransport`, both
  chunking strategies, the chunk repository, the watcher) and links the
  five ADRs shaping the current transfer path. The landing page said
  "32 ADRs" (34 now) and never mentioned content-defined chunking or
  the ADR-0034 integrity fix; the README had the same stale ADR count.
  The demo page's chunk-by-chunk narration now names the opt-in
  content-defined strategy as the answer to the line-one-edit case it
  deliberately avoids. The repository description on GitHub still
  advertised "766 tests at 95%" from an earlier release — updated to
  the real numbers.

## [1.10.0] - 2026-12-04

### Added

- Content-defined chunking (ADR-0033): an opt-in second strategy on the
  `ChunkingStrategy` port ADR-0007 reserved. `storage.chunking_strategy:
  "content-defined"` cuts where a rolling gear fingerprint over the
  actual bytes crosses a threshold (FastCDC-style normalized chunking,
  `storage.cdc_avg_chunk_size` targeting the mean), so edits that shift
  a file's layout — a header inserted near the top, a rename-with-edit
  of a growing log — re-send only the region around the edit instead of
  every chunk behind it. On the benchmark's seeded 8 MiB file, a 1 KiB
  insertion at the start re-sends 11.5% of the file instead of 100%
  (fixed 4 MiB chunks), and a 64 KiB overwrite re-sends 8.6% instead of
  50% — measured through the real `StreamingChunkReader` path in
  `benchmarks/bench_cdc.py`, deterministic and portable. The price is
  honest pure-Python per-byte CPU: ~4.6 MB/s versus ~1 GB/s for fixed
  boundaries (~200×), which is why fixed-size remains the default and
  the strategy is one config line away. The gear table is expanded at
  import from a fixed seed (splitmix64), so two peers chunk identical
  bytes identically without coordinating; mixed-strategy peers
  interoperate unchanged (chunks stay content-addressed; the delta
  exchange just finds fewer shared hashes); no protocol change; the
  manifest fingerprint (ADR-0032) works identically for content-defined
  layouts. Switching a deployment between strategies re-chunks every
  baseline at its next sync — correct by construction, but the first
  transfer pays for the whole file again. A factory
  (`build_chunking_strategy`) builds the daemon's and the one-shot
  CLI's strategies from the same config keys so the two paths cannot
  drift.

### Fixed

- A data-integrity bug in the delta path, found by running the real
  two-device flow with content-defined chunking enabled (ADR-0034): a
  length-changing edit — a 1 KiB header inserted at a file's start —
  shifted every chunk offset behind it while their digests survived,
  and the push receiver filled the unsent regions from its existing
  file at the old offsets. The committed file was new content on top
  of stale bytes: grown by the insertion's length, everything behind
  the edit sitting a thousand bytes early, no error anywhere. The pull
  path had the same digest/offset gap and wrote into the live file
  besides. Both directions now work off a layout the sender announces
  over the manifest exchange and the receiver acknowledges: hash-only
  delta filtering only when the peer can place held content, placement
  of omitted chunks from a pristine source, and a hash-for-hash
  verification of the whole assembled image before anything commits.
  An unacknowledging peer (an older release, a refused announcement)
  gets conservative same-offset filtering instead — correct on any
  version, just more bytes on the wire. Every committed file, pushed
  or pulled, is now either provably matching its declared digests or
  not committed, and pulls assemble into a scratch file instead of
  writing into the live one. Pinned end-to-end over real TCP by
  `tests/integration/test_cdc_delta_sync.py`, which fails against the
  pre-fix code exactly the way the manual reproduction did.
- The README's Known Limitations still described the pre-1.9.0 world:
  it said tombstone reconciliation was roadmap work and that
  compression, resumable transfers, and bandwidth limiting did not
  exist — all four shipped in 1.9.0. The section now states what is
  actually true (the retention-window edge case for a peer offline
  longer than 30 days, the edit-wins rule, the plaintext-on-disk nature
  of parked resume state), the Features list gains the resumable
  transfers and `securesync status` entries it was missing, and the
  installation section mentions the SBOM asset. The landing page now
  presents the same capabilities, and ADR-0028's "tombstone growth is
  roadmap work" paragraph points to ADR-0030, which resolved it.

## [1.9.0] - 2026-12-04

### Added

- Wire compression (ADR-0029): peers negotiate adaptively over the
  manifest exchange and compressible payloads — chunk pushes, manifests,
  chunk responses — travel with far fewer bytes. Compress-then-encrypt,
  with the compressed flag inside the AEAD-authenticated inner header so
  the frame is self-describing and the receiver keys decompression off
  the frame itself (no ordering races across the two ports'
  independent connections). Compression is adaptive per frame: a payload
  zlib does not shrink travels raw, so incompressible data costs no wire
  bytes. Decompression is bounded at 128 MiB — a compressed frame that
  inflates past the ceiling, fails to terminate within it, or carries
  trailing bytes is refused before msgpack ever sees the bytes, so the
  4-byte length prefix cannot become a zlib-bomb vector. Negotiation
  rides one optional msgpack key on existing manifest-exchange payloads,
  so v1.8.0 peers interoperate unchanged and mixed configurations
  degrade gracefully to the exact pre-1.9 wire format per session; no
  protocol version bump. Measured (deterministic, seeded payloads):
  83–99% fewer wire bytes on text-like 4 MiB chunks, 92% on manifests,
  0% on incompressible data; CPU ~153 MB/s to compress, ~403 MB/s to
  inflate at zlib level 1. Disable with
  `network.compression_enabled: false`.
- A `benchmarks/bench_compression.py` benchmark (registered with
  `python -m benchmarks`) measuring the real `Packet.encode` path: the
  deterministic wire-savings table above plus the CPU throughput, so the
  numbers in `docs/performance.md` stay reproducible rather than
  transcribed.
- Deletion propagation (ADR-0028): deleting a watched file now removes
  it from every online peer, and from peers that come online later —
  the tombstone is propagated at discovery time as well. The receiving
  side decides, from its own lineage: an edit newer than (or concurrent
  with) the delete is kept, a lineage-less notification is refused, and
  a directory is never deleted. The three resurrection back doors are
  closed alongside it — the deleting device stops serving the deleted
  file's stale manifest, its push receiver refuses stale content for a
  tombstoned file (unless the content's vector strictly dominates the
  tombstone), and applied peer deletions are echo-suppressed so a
  device never re-broadcasts a deletion it just obeyed. The wire gains
  one authenticated message (`FILE_DELETE`, 0x13) with an explicit
  acknowledgement; peers without a delete handler answer
  `no_delete_handler` and are skipped.
- Tombstone reconciliation (ADR-0030): a periodic daemon pass prunes a
  deleted file's tombstone once every holder has acknowledged holding
  no copy — every peer this device knows about, plus the device itself,
  each confirmed through ADR-0028's `applied`/`already_deleted`
  acknowledgements (a peer that refused still holds content and blocks
  pruning) — and the youngest acknowledgement is older than
  `storage.tombstone_retention_days` (default 30). Acknowledgement
  timestamps are first-write-wins, so a long-lived swarm
  re-acknowledging a tombstone cannot push its prune date into the
  future. The retention window is the documented margin against a
  peer that has been offline since before the deletion rejoining with
  a stale copy; `storage.tombstone_retention_days: 0` (or
  `storage.tombstone_reconcile_interval_s: 0`) restores the 1.8
  behaviour of keeping every tombstone forever. The metadata store
  gains one additive `tombstone_acks` table on next connect.
- Bandwidth limiting (ADR-0031): `network.bandwidth_limit_mib_s` caps
  chunk transfers with a token bucket — one bucket per direction at
  the configured rate (MiB/s), wired as a decorator on the transfer
  port, so pushes and pulls are paced while the TCP adapter stays
  byte-plumbing. Tokens accrue up to a burst of two chunk sizes, so
  idle time between files is banked rather than wasted, and a send
  that outruns the bucket waits only its deficit at the refill rate.
  Unsolicited pushes a peer sends are paced by that peer's own
  limiter; sleeping on the receiving side would only buffer delay.
  The default of 0 constructs no limiter at all — the hot path is
  byte-for-byte the unthrottled one.
- `securesync status [--files]`: a read-only view of this device's
  sync state. It opens the metadata database in SQLite read-only mode
  (never disturbing a running daemon's writes), the chunk cache, and
  the trust store, and reports tracked files (live vs tombstoned),
  tombstone acknowledgement ages, per-file chunk baselines and version
  vectors with `--files`, storage usage per directory, the network
  settings that shaped the last transfer (discovery, compression,
  bandwidth limit), and the trusted peers. What it deliberately does
  not show is which peers are online right now — that state lives
  inside the running daemon process and is logged there, not guessed
  at from another process.
- Resumable transfers (ADR-0032): a push that is interrupted — a
  dropped connection, a daemon restart, a peer reboot — no longer
  throws away everything the receiver had assembled. The sender now
  declares a deterministic manifest fingerprint and a per-attempt push
  id on every chunk (two optional msgpack keys; legacy senders send
  neither and are unaffected, no protocol version bump), and the
  receiver parks the partial assembly — bytes and bookkeeping — in a
  persisted registry instead of discarding it on the 300 s inactivity
  timeout or at shutdown. A retry whose fingerprint matches continues
  the parked partial: duplicate chunks are acknowledged without being
  rewritten, and progress survives restarts within the retention
  window (`storage.resume_retention_days`, default 7 days; 0 disables
  the feature and restores the exact pre-1.9 behaviour). The manifest
  exchange additionally reports the parked progress back to the
  file's sender, so the retry carries only the chunks that are
  actually missing — measured (deterministic): a retry after a drop at
  75% of a 48 MiB file re-sends 12 MiB instead of the full 48 MiB;
  the per-chunk cost of parking progress is ~0.3 ms. A finalize-time
  destination guard refuses the commit when the file changed
  underneath the transfer (a concurrent pull or local edit), turning a
  pre-existing torn-write race into a logged refusal the sync loop
  reconciles. `securesync status` shows parked transfers. Benchmarked
  in `benchmarks/bench_resume.py`; wire format documented in
  `docs/protocol.md`.

### Fixed

- `securesync status` no longer crashes on a store created without the
  daemon. The `tombstone_acks` table is created by the daemon bootstrap,
  not by the metadata repository the CLI push path uses, so a device
  that has only ever pushed (the exact shape the two-device demo
  exercises) hit `no such table: tombstone_acks` the moment it asked
  for status. The read-only summary now adapts to the schema it finds:
  a store without the daemon-only tables reports zero acknowledgements
  instead of failing, and still creates nothing. Found by running the
  demo against a push-only laptop; regression test in the CLI suite.
- `securesync status` now reports chunk baselines from the chunk cache
  manifests, which is where both sides actually record them — the push
  path stores the sender's baseline there, and the receiving daemon
  re-records the completed file's baseline from the bytes on disk. The
  metadata database's chunk rows are written by no live path, so the
  old summary printed `chunk baselines: 0` and a per-file
  `chunks=0` on every real device, sender and receiver alike. The
  summary now reads `1 file(s), 12 chunks (from the chunk cache)` and
  the `--files` view joins each tracked file to its manifest by
  resolved path, showing `chunks=12 (765.7 KiB)` or an explicit `no
  baseline manifest` rather than a silent zero.
- The demo gained a `securesync status --files` step between the edit
  push and the trust-store check, so the recorded run shows the
  read-only state window (baselines, version vector, storage, network
  settings) alongside the transfer itself. The recorded assets are now
  reproducible instead of hand-frozen: a new
  `scripts/render_demo_assets.py` runs the real demo and writes
  `docs/assets/demo-session.cast` and the animated
  `demo-run.svg` from its actual output (only the ephemeral tempdir
  name and pid are masked in `--check` mode), so the demo page can
  never drift from what the script prints.
- The documentation matched the suite again: README, ROADMAP, and the
  landing page now cite 913 tests (the counts had drifted to 881, 874,
  and 911 across the 1.8 development), and the ADR count is 32
  everywhere it is claimed.
- The Release workflow creates GitHub releases with an explicit title.
  The 1.8.0 release came out untitled because newer `gh` versions no
  longer default the title to the tag name; the release page showed the
  tag instead. Future releases carry `v<version>` as their title
  directly, and the workflow no longer depends on `gh`'s defaults.

## [1.8.0] - 2026-12-03

### Added

- The daemon now watches its sync directory: a file you create, edit,
  rename, or move is synced to every online peer the moment it settles,
  through the same version-aware direction resolution peer discovery
  uses. The whole watcher stack (watchdog adapter, debouncer, event
  translator, monitor use case) existed and was tested before, but
  nothing wired it into the daemon — `storage.watch_enabled: false`
  restores the old react-only-to-discovery behavior. Files a peer
  caused (received pushes, pulls) are echo-suppressed so the watcher
  cannot mistake them for local edits.
- Deletions inside the sync directory are recorded as local tombstones,
  so a peer coming online no longer re-pushes the deleted file.
  Propagating deletions to peers is still roadmap work.
- The Release workflow now attaches a CycloneDX 1.5 SBOM
  (`securesync-<version>-sbom.json`) to every GitHub release, scanned
  from a clean install of the built wheel, and uses the version's
  CHANGELOG section as the release notes (falling back to generated
  notes when the changelog has no section).
- `publish-pypi.yml`: a PyPI publishing workflow, gated — it publishes
  only when the `PYPI_API_TOKEN` secret is configured and otherwise
  exits cleanly, so it can sit in the repository until credentials
  exist. See the workflow header for the exact setup steps.

### Fixed

- `sync` and `pull` without `--peer` now say so in their own words —
  "sync needs a destination: add --peer HOST:PORT" — instead of Typer's
  usage box, which exits non-zero but never names the one flag the
  command cannot run without.
- A data-loss bug in version-aware syncing, found by the new
  watcher-driven end-to-end test: the receiving side bumped its own
  counter into the version vector when a pushed file landed in its
  watched sync directory, which made the sender's next edit look like a
  concurrent change. Last-writer-wins then "resolved" the conflict by
  overwriting the sender's fresh edit with the stale copy it had just
  received. Received writes are now marked as peer-driven and skipped
  by the watcher, so version vectors stay honest.
- `securesync peers` no longer claims "No running SecureSync daemon
  detected." unconditionally — it lists the trust store and says that
  it does not check liveness.
- The README's Quick Start showed `securesync sync file.txt` without
  the required `--peer`, and `pull --from <device-id>`, which no such
  flag exists — both now match the actual CLI.
- networking.md claimed data-plane connections use TLS. They do not:
  the protection is the application-layer X25519/AEAD scheme in
  docs/security.md. The page now says so, and describes what a running
  daemon actually does.
- SECURITY.md's supported-versions table named the 1.6.x line; the
  latest release line is 1.7.x.

### Changed

- The CI workflow pins its token permissions to `contents: read`. The
  repository default was already read-only; the workflow now enforces
  it itself, so loosening the repo default cannot silently widen CI.

### Removed

- The unused `rich` runtime dependency (declared "for the live
  dashboard", a feature that does not exist).

## [1.7.1] - 2026-11-29

### Fixed

- The `sync` and `pull` commands shipped in 1.7.0 were stubs: the ADRs
  (0026, 0027) and the docs described an explicit push/pull engine, but
  the code behind them never made it into the release. `securesync sync
  FILE --peer HOST:PORT` now does what the docs always said — handshake
  with the peer, pin its key on first use (TOFU), exchange chunk
  manifests, and transfer only the chunks the peer is missing. The
  receiving side records the completed file as its chunk baseline, so a
  later push in the other direction is also a real delta.
- `network.discovery_enabled: false` was parsed but never consulted: the
  daemon always started mDNS, and on a host without multicast (containers,
  CI sandboxes) the zeroconf registration could block for its full
  timeout and then take the whole daemon down with an `EventLoopBlocked`
  out of `orchestrator.start()`. The orchestrator now skips discovery
  entirely when the flag is off. Explicit `sync --peer`/`pull --peer`
  pushes never needed mDNS and work as before. Found while recording the
  new two-device demo inside a multicast-less sandbox.

### Added

- `demo/run-demo.sh`: a scripted two-device run (laptop pushes a report
  to a NAS daemon, checksums match, a one-line edit transfers exactly
  one chunk) that anyone can run against a local install; the rendered
  version lives on the site's demo page.

## [1.7.0] - 2026-11-26

### Added

- Release pipeline (`release.yml`): a `v*` tag push now builds the
  sdist and wheel, smoke-tests the wheel in a clean venv (import, CLI
  entry point, py.typed marker), writes `SHA256SUMS.txt` next to the
  artifacts, and attaches everything to the GitHub release. The same
  push publishes `ghcr.io/abolfazlrwm/securesync` tagged with the
  version and `latest`. The workflow verifies the tag matches the
  version in `pyproject.toml` before building anything — v1.6.0 once
  shipped with the two out of sync.
- Dependency audit: `pip-audit --strict` runs as a CI job on every
  build, over the resolved environment (dev extras included, the local
  distribution filtered out since pip-audit cannot look up a
  not-on-PyPI package). `make audit` runs the same check locally.
- CodeQL analysis on push, PR and a weekly schedule — static analysis
  of the Python source itself (taint flows, injection paths, insecure
  patterns), complementing the dependency audit.
- `py.typed` (PEP 561): the codebase is `mypy --strict`-clean, and the
  wheel now ships the marker so downstream projects importing
  `securesync` get the annotations instead of `Any`.

### Fixed

- `Makefile`: recipes were indented with spaces, so every `make`
  invocation — including `make help` — died with "missing separator"
  before running anything. Recipes use tabs now, and `make build` /
  `make audit` were added alongside.
- Package metadata no longer carries the personal email address; the
  GitHub noreply address is used instead, matching what the privacy
  settings already force on commits.

### Changed

- `README.md`: installation now starts from the release artifacts —
  wheel with checksum verification and the GHCR image — instead of
  clone-only instructions. `CONTRIBUTING.md` documents the release
  process (bump, changelog, tag, push) and what the workflow does.

## [1.6.1] - 2026-11-25

### Fixed

- `tests/unit/presentation/test_cli.py`: the daemon-failure test works on
  both click 8.1 and 8.2 again. click 8.2 changed how `CliRunner` captures
  stderr, and the old assertion only worked on the newer behavior.
- README figures corrected to the real suite size (732 tests, 95%
  line coverage) and the stale build-stage status badge dropped.

### Changed

- Documentation pass over README, ROADMAP, CONTRIBUTING, SECURITY and the
  pages under `docs/`: everything now describes the project as it is
  today, not the original build sequence. ADR dates use calendar dates.
- Build-stage numbering removed from code comments, `ci.yml`,
  the Makefile and `pyproject.toml`; the main CI test job no longer treats
  "no tests collected" as a pass (the suite has 732 tests, that branch
  only made sense when it was empty).
- `SECURITY.md`: supported-versions table filled in for the tagged
  releases; the placeholder email line removed (GitHub private
  vulnerability reporting is the supported channel).
- `examples/config/`, `docker-compose.yml` and `docs/configuration.md`
  now agree with the schema `YamlConfigLoader` actually parses. The old
  example files used a schema the loader never read, so the two-peer
  compose demo silently ran on defaults (and synced the wrong
  directory). `docs/configuration.md` also now says plainly which
  parts of the old page were only ever plans: load-time validation,
  environment variables, and hot reload are not implemented; identity
  keys are stored with `0600` permissions, not passphrase-encrypted.
- `pyproject.toml`: development-status classifier moved to Beta to match
  the actual project state; stale comments about a CLI entry point that
  has existed for a while removed.

### Removed

- `docs/documentation-plan.md`: an internal planning artifact, no longer
  useful now that the docs describe the finished state.

## [1.6.0] - 2026-08-30

### Added — Push Receiver

- `domain/transfer.py`: `send_chunk` now takes `relative_path`,
  `total_chunks`, and optional `version_vector`; new `IncomingPush`
  dataclass and `TransferTransport.receive_pushes()` abstract method.
- `TcpTransferTransport`/`InProcessTransferTransport`: implement
  `receive_pushes()`. The TCP implementation identifies an unsolicited
  sender by trying each known session's key in turn.
- `SessionKeyStore.all_sessions()`.
- `application/use_cases/receive_pushed_files.py` (new):
  `ReceivePushedFilesUseCase` — drains pushes, reconstructs files,
  merges version vectors, finalizes metadata. Wired into `main.py` as
  a background task.
- `docs/adr/0026-push-receiver.md`.

### Fixed

- `main.py`: `SyncFileUseCase` now has a real `local_version_provider`
  backed by `metadata_repo` -- pushes previously always sent
  `version_vector=None` regardless of what the sender actually knew.
- `sync_file.py`: `LocalVersionProvider` is now a proper `Protocol`
  (was a plain class, silently rejecting any ordinary function passed
  for that parameter under mypy even though it worked at runtime).
- `tests/integration/test_end_to_end_sync.py`: removed the manual
  `DownloadChunksUseCase` workaround -- the file now syncs and is
  polled for with no receiving-side intervention.

## [1.5.0] - 2026-08-29

### Fixed — End-to-End Sync Verification

- `main.py`: `bootstrap()` now constructs and wires `SyncFileUseCase`
  (with `SyncDirectionResolver`) into `SyncOrchestrator`, along with
  `sync_root` and a `FixedSizeChunkingStrategy`. Previously
  `_auto_push_known_files` silently no-op'd on every real run.
- `TcpTransferTransport.send_chunk`/`request_chunks`: fixed session
  lookup to use `peer.device_id` (matching how sessions are always
  stored) instead of the device's own ID.
- `TcpTransferTransport.send_chunk`: now connects to the peer's
  negotiated transfer port (`own_session.transfer_port`) instead of
  its handshake port.
- `SyncOrchestrator`: added `metadata_repo` and `download_use_case`
  read-only properties.

### Added

- `tests/integration/test_end_to_end_sync.py`: two real bootstrapped
  instances, real crypto, real TCP, verifying a pushed file's bytes
  round-trip correctly.
- `docs/adr/0025-end-to-end-sync-verification.md`.

## [1.4.0] - 2026-08-28

### Added

- Unit tests for `main.py` bootstrap wiring and the CLI; both files now
  sit at 100% line coverage.

### Fixed

- Windows-only crash during shutdown when `asyncio` cannot install
  signal handlers; the runtime now falls back gracefully on platforms
  that do not support them. Also settled a macOS-only test race and a
  Windows-only timer-precision flake surfaced by the multi-OS CI matrix.

## [1.3.0] - 2026-08-28

### Fixed

- Nine pre-existing test failures and a `TcpTransferTransport` bug that
  looked up session keys under the peer's ID instead of the local one.
- Repo-wide lint cleanup: ruff and black run over all of `src/` and
  `tests/`, line endings normalized through `.gitattributes`.
- README and ROADMAP brought in line with what was actually implemented.

## [1.2.0] - 2026-08-27

### Added — Version-Aware Sync Direction

- `domain/manifest_exchange.py`: added `ManifestWithVersion` dataclass
  pairing a `ChunkCollection` with an optional `VersionVector`.
  `ManifestExchangeTransport.request_manifest` return type changed from
  `ChunkCollection | None` to `ManifestWithVersion | None`.
- `domain/sync_direction.py` (new): `SyncDirection` enum (PUSH, PULL,
  CONFLICT, NOOP), `SyncDirectionDecision` dataclass, and stateless
  `SyncDirectionResolver` service that compares local vs. remote
  `VersionVector` using the version-vector happens-before/concurrent logic.
  Falls back to content-hash comparison when the peer reports no version
  (legacy peers that send no version vector).
- `application/use_cases/sync_file.py`: added `sync()` method that
  composes request manifest → resolve direction → push/pull/noop/conflict.
  On CONFLICT, falls back to `LastWriterWinsStrategy` instead
  of crashing. Added `MergeStrategy` protocol and `LocalVersionProvider`
  protocol. `push`/`pull` return `SyncFileResult` with optional
  `direction` field.
- `infrastructure/networking/tcp_manifest_exchange.py`: accepts optional
  `metadata_lookup` parameter to resolve local `VersionVector` for
  manifest responses. Response payload now includes `version` field
  alongside `collection`.
- `application/orchestration.py`: `_auto_push_known_files` now calls
  `SyncFileUseCase.sync()` instead of `.push()`, so newly discovered
  peers trigger direction-aware sync automatically.
- `docs/adr/0024-version-aware-sync-direction.md`: full account of the
  decision, including the msgpack type-stub regression lesson learned.

### Changed

- `FakeManifestExchangeTransport` (`tests/doubles.py`): updated to return
  `ManifestWithVersion` instead of raw `ChunkCollection`. Added `versions`
  dict for seeding version vectors in tests.
- Existing tests updated: `test_tcp_manifest_exchange.py` accesses
  `result.collection.chunks`; `test_orchestration.py` asserts
  `.sync.assert_has_awaits` instead of `.push.assert_has_awaits`.
- `TcpTransferTransport.send_chunk`/`request_chunks` key-lookup corrected:
  now uses own device's `send_key`/`receive_key` instead of looking up
  the peer's session (a pre-existing bug that surfaced during integration
  testing).

### Added — Automatic Push on Peer Discovery

- `application/orchestration.py`: `SyncOrchestrator._auto_push_known_files`
  pushes every locally known, non-deleted file to a newly discovered peer
  after `X25519Handshake` session establishment. Direction (push vs. pull)
  deliberately left to the direction resolver. See ADR-0023.

### Fixed

- Path-traversal vector in the push path (a crafted relative path could
  escape the sync root; writes are now confined to it), a race condition
  in the session store, Dockerfile port mismatches, and several CLI
  issues.

## [0.15.0] - 2026-08-21

### Added — File Synchronization Use Case

- `application/use_cases/sync_file.py` (new): `SyncFileUseCase` with
  explicit `push`/`pull` methods (deliberately not one automatic
  bidirectional method — see below). Composes manifest exchange,
  `DeltaCalculator`, upload, and chunk pull into the first real
  "synchronize this file" operation.
- Three real bugs found and fixed while verifying this against two
  real peer processes (not found by inspection — each reproduced with
  an actual two-device test scenario):
    - Syncing a file that doesn't exist locally yet (the normal "first
      pull" case) crashed with `ChunkSourceNotFoundError`. Fixed:
      treated as an empty local manifest, not an error.
    - `ManifestExchangeTransport` originally identified files by
      absolute path — invisible across two peers whose sync
      directories live at different absolute locations. Fixed: every
      cross-peer file reference (`request_manifest`, the new
      `request_chunks`, `SyncFileUseCase`'s own parameters) now uses a
      path relative to each side's own sync root.
      `TcpManifestExchangeTransport` gained a `sync_root` constructor
      parameter to resolve a peer's relative request back to this
      device's own absolute path.
    - An automatic-bidirectional first version of this use case
      silently overwrote a device's own fresh edit with a peer's stale
      copy of the same chunk — verified with an actual round-trip test
      that ended in mismatched file contents. Root cause: without a
      timestamp or version signal, a pure content-hash diff can't tell
      "new content the peer needs" apart from "stale content the peer
      has already moved past." Fixed by making `push` and `pull`
      separate, explicit-direction methods instead of attempting
      automatic reconciliation — removing the ambiguity rather than
      patching around it (a heuristic guard was tried first and found
      insufficient — the same ambiguity corrupted the upload decision
      too, not just download).
- `domain/manifest_exchange.py`, `infrastructure/networking/tcp_manifest_exchange.py`:
  added a genuine `request_chunks(peer, relative_path, chunk_hashes)`
  pull — the requester actively asks, the responder reads the exact
  requested byte ranges from its own file and answers on the same
  connection. Needed because `TransferTransport.request_chunks`'s
  disclosed "no real request/response round trip" limitation
  (ADR-0017/0018) turned out to hang forever the first time a real
  caller (this use case) actually needed a pull.
- `domain/reconstruction.py`, `infrastructure/chunking/local_file_reconstructor.py`
  (new): `FileReconstructor` port + `LocalFileReconstructor` —
  writes a downloaded chunk's bytes at its correct offset within the
  file being reconstructed. Deliberately not the chunk engine's `ChunkWriter`,
  which writes a chunk as its own standalone file. Verified:
  out-of-order chunk writes reassemble correctly; overwriting one
  chunk doesn't disturb others already written.
- `infrastructure/chunking/file_chunk_repository.py`: no changes
  needed beyond the manifest exchange's public `collection_to_dict`/`collection_from_dict`
  — reused again here for the chunk-response payload shape.
- Verified end to end across a full scenario: fresh push, fresh pull,
  an incremental edit pushed and pulled (only the changed chunk
  transferred each way, confirmed by count), and a final no-op push
  (zero chunks) — file contents matched byte-for-byte throughout.
- 10 new tests: `test_sync_file.py` (6, using new `FakeTransferTransport`
  and extended `FakeManifestExchangeTransport` doubles),
  `test_local_file_reconstructor.py` (4). `test_tcp_manifest_exchange.py`
  extended with 2 `request_chunks` tests (7 total).
- `docs/adr/0022-file-synchronization-use-case.md`: full account of
  all three bugs, why automatic bidirectional sync was rejected in
  favor of explicit push/pull, and what's still left to
  `SyncOrchestrator`'s automatic loop (deciding which direction is
  correct for a given file — real conflict detection, not addressed
  here).

### Added — Manifest Exchange Protocol

- `domain/manifest_exchange.py` (new): `ManifestExchangeTransport`
  port — `request_manifest(peer, source_path) -> ChunkCollection | None`.
- `infrastructure/networking/tcp_manifest_exchange.py` (new):
  `TcpManifestExchangeTransport` — a real request/response
  implementation over TCP (one connection: write a request, read a
  response, close — structurally like `X25519Handshake`, not
  `TcpTransferTransport`'s push-to-inbox model, since a manifest
  lookup needs an answer on the same connection). Reuses the
  already-negotiated `PeerSession` keys from the handshake and serves
  manifests from the same `ChunkRepository`
  `ComputeDeltaUseCase` already reads baselines from.
- `infrastructure/chunking/file_chunk_repository.py`: `_collection_to_dict`/
  `_collection_from_dict` made public (`collection_to_dict`/
  `collection_from_dict`) so the network transport reuses the same
  serialization logic as disk persistence instead of duplicating it.
- `infrastructure/networking/x25519_handshake.py`,
  `infrastructure/networking/session_key_store.py`: `HandshakeResult`/
  `PeerSession` gained `peer_manifest_port`/`manifest_port`, exchanged
  as part of the signed handshake payload the same way
  `transfer_port` already was (ADR-0020's reasoning applied again).
- `domain/config.py`: added `NetworkConfig.manifest_port` (default `8083`).
- `main.py`: starts and stops `TcpManifestExchangeTransport` alongside
  the chunk-transfer transport. Verified by running `bootstrap()`
  through `orchestrator.start()` successfully.
- Verified end to end: a handshake between two instances correctly
  exchanges the real manifest port; a manifest request for a file the
  peer has returns its real `ChunkCollection` (chunk hash confirmed
  matching); a request for a file it doesn't have returns `None`.
- 3 new tests in `test_tcp_manifest_exchange.py`, all running against
  real sockets. `tests/doubles.py`: added `FakeManifestExchangeTransport`
  per `CONTRIBUTING.md`'s every-new-port-needs-a-fake rule.
- `docs/adr/0021-manifest-exchange-protocol.md`: full rationale, and
  the explicitly disclosed remaining gap — `SyncOrchestrator`'s
  automatic loop doesn't call this yet, so discovering a peer
  establishes a session but doesn't request manifests, compute deltas,
  or transfer anything as a result.

## [0.13.0] - 2026-08-17

### Added — Peer Authentication and Full main.py Wiring

- `domain/identity.py` (new): `IdentityKeyPair`, `IdentityProvider`
  (load/create a persistent identity, sign, verify), and
  `TrustedPeerRepository` (pin/check a peer's long-term public key).
  `domain/identity_exceptions.py` (new): `IdentityError`,
  `InvalidHandshakeSignatureError`, `PeerIdentityMismatchError`.
- `infrastructure/crypto/ed25519_identity_provider.py` (new):
  `Ed25519IdentityProvider` — persists a device's Ed25519 identity as
  two files (`identity.private`, restricted to `0o600` where
  supported; `identity.public`), generated once, reloaded thereafter.
  Verified: persistence across instances, valid/tampered/wrong-key
  signature verification.
- `infrastructure/networking/file_trusted_peer_repository.py` (new):
  `FileTrustedPeerRepository` — atomically-written JSON trust store.
  Verified: unknown-peer lookup, pin-and-retrieve, persistence across
  instances, independent multi-peer entries.
- `infrastructure/networking/x25519_handshake.py`: every handshake
  message is now signed with the sender's persistent Ed25519 identity
  and verified against `TrustedPeerRepository` (trust-on-first-use).
  Verified end to end: a genuine repeat handshake with the same
  identity succeeds; an impostor presenting a _different_ identity for
  an already-trusted `device_id` is rejected (`HandshakeServer`
  publishes no result for it). See ADR-0019.
- `infrastructure/networking/session_key_store.py` (new):
  `SessionKeyStore` (`device_id -> PeerSession`) and `PeerSession`
  (`send_key`, `receive_key`, `transfer_port`) — replaces
  `TcpTransferTransport`'s single fixed key pair, so a device can hold
  independently-keyed sessions with multiple peers simultaneously.
- `infrastructure/networking/x25519_handshake.py`: `X25519Handshake`
  now exchanges each side's chunk-transfer port as part of the signed
  handshake payload (`HandshakeResult.peer_transfer_port`) rather than
  guessing it from a port-offset convention. Verified: a handshake
  between instances on non-adjacent ports correctly taught each side
  the other's real transfer port, and `TcpTransferTransport.send_chunk`
  connected to that negotiated port.
- `infrastructure/networking/tcp_transport.py`: refactored from fixed
  `send_key`/`receive_key` constructor parameters to a `SessionKeyStore`
  looked up per call by `peer.device_id` — no wire-format change needed,
  since `send_chunk`/`request_chunks` already took `peer` as a parameter.
- `domain/handshake.py` (new): `SessionCoordinator` port, so
  `SyncOrchestrator` (application layer) can depend on "ensure a
  session exists for this peer" without depending on
  `X25519Handshake` (infrastructure) directly.
  `infrastructure/networking/x25519_session_coordinator.py` (new):
  `X25519SessionCoordinator`, the concrete adapter.
- `application/orchestration.py`: `SyncOrchestrator` gained an
  optional `session_coordinator` parameter; `handle_peer_discovered`
  calls `ensure_session` for newly discovered peers, catching and
  logging any failure (counted in `stats.errors_encountered`) so one
  peer's failed handshake doesn't stop discovery of others. Verified:
  3 new tests covering the call, graceful failure, and the no-coordinator
  default.
- `main.py`: fully wired — real `Ed25519IdentityProvider`,
  `FileTrustedPeerRepository`, `X25519Handshake` (both initiator via
  `X25519SessionCoordinator` and responder via `HandshakeServer`, with
  a new `_drain_inbound_handshakes` background task feeding inbound
  results into the same `SessionKeyStore`), and `TcpTransferTransport`.
  `download_use_case`/`upload_use_case` are no longer `None`. Verified
  by actually running `bootstrap()` against the real wired app (with `zeroconf`/
  `aiosqlite` stood in for, since neither is installed in this
  sandbox) through `orchestrator.start()` binding real handshake and
  transfer ports successfully.
- `domain/config.py`: added `NetworkConfig.transfer_port` (default
  `8082`); `config.network.port` (already advertised via mDNS) is
  reused as the handshake port rather than adding a third port field.
- `tests/doubles.py`: added `FakeIdentityProvider` and
  `FakeTrustedPeerRepository` for the new `domain/identity.py` ports,
  per `CONTRIBUTING.md`'s every-new-port-needs-a-fake rule.
- `docs/adr/0019-peer-authentication-and-trust-on-first-use.md` and
  `docs/adr/0020-multi-peer-session-keys-and-main-py-wiring.md`:
  full account of both decisions, what was verified, and the
  trade-offs accepted (TOFU's first-contact weakness, no key-rotation
  recovery path, `InProcessTransferTransport` intentionally not
  refactored to the same session-key model since it's a test-only
  component).

### Added — Key Exchange Handshake

- `infrastructure/networking/x25519_handshake.py` (new):
  `X25519Handshake` (initiator/responder halves of a real X25519
  exchange over TCP) and `HandshakeServer` (accepts inbound
  handshakes, publishes results to a queue). Resolves the exact
  ambiguity `PycaSessionKeyProvider.derive_session_keys`'s docstring
  flagged: initiator and responder deterministically get
  complementary `(send_key, receive_key)` pairs by role convention
  (initiator: `(key_1, key_2)`; responder: swapped `(key_2, key_1)`).
  Verified over a real socket: `initiator.send_key == responder.receive_key`
  and `initiator.receive_key == responder.send_key` both hold, the two
  keys are confirmed distinct, and repeated handshakes produce
  different keys every time (fresh ephemeral keypair + salt each
  time).
- `infrastructure/networking/in_process_transport.py` and
  `infrastructure/networking/tcp_transport.py`: refactored from a
  single shared `key: bytes` to separate `send_key`/`receive_key`
  parameters, matching what a real handshake actually produces.
  Breaking change to code added earlier in this same integration
  effort (ADR-0016/0017), not to any previously-stabilized phase.
- Full chain verified end to end, no hardcoded key anywhere: a real
  `X25519Handshake` negotiates keys over a real socket, those exact
  keys construct two `TcpTransferTransport` instances, and a chunk
  uploads and downloads correctly through the unmodified
  `UploadChunksUseCase`/`DownloadChunksUseCase`.
- 4 new tests in `test_x25519_handshake.py`; `test_in_process_transport.py`
  and `test_tcp_transport.py` updated for the new constructor
  signature (12 tests total across the three files, all passing).
- `docs/adr/0018-key-exchange-handshake.md`: the role-swap resolution,
  what was verified, and the two things this handshake still doesn't
  do — peer authentication, and wiring into `main.py` — disclosed
  explicitly rather than silently deferred.

### Added — Real Network Transport (partial — not yet wired into main.py)

- `infrastructure/networking/tcp_transport.py` (new): `TcpTransferTransport` —
  a real `TransferTransport` implementation over `asyncio` TCP
  sockets. `start()`/`stop()` open and close a real listening socket;
  `send_chunk` opens a short-lived outbound connection per chunk;
  `request_chunks` reads from an inbox populated by the listening
  server. Each connection carries one length-prefixed (TCP has no
  message boundaries of its own), AEAD-encrypted envelope using the
  same `core/protocol.py` framing as `InProcessTransferTransport`.
  Verified over real localhost sockets, not just reasoned about:
  bidirectional multi-chunk transfer through the unmodified
  `UploadChunksUseCase`/`DownloadChunksUseCase`, and a wrong key
  correctly raising `cryptography.exceptions.InvalidTag`.
- 4 new tests in `tests/unit/infrastructure/networking/test_tcp_transport.py`,
  all running against real sockets on real (test-local) ports.
- `docs/adr/0017-tcp-transfer-transport.md`: why no TLS layer was
  added (message-level AEAD already provides confidentiality and
  integrity), and — just as importantly — why this still isn't wired
  into `main.py`: no code anywhere establishes the per-session key it
  needs. `PacketType.HELLO`/`KEY_EXCHANGE`/`AUTH` are declared and
  `PycaKeyExchangeProvider` exists, but no handshake calls them yet.
  Hardcoding a shared key into `main.py` to make the wiring "complete"
  was considered and rejected — see the ADR's "Rejected" section.

## [0.10.5] - 2026-08-09

### Fixed — Real Integration (post-hoc audit)

- `core/protocol.py`: `Packet.encode()` never actually computed a
  CRC32 (comment: _"In a real implementation, CRC would be calculated
  here"_) — it now computes a real CRC32 and the correct
  `payload_length` from the actual serialized payload. Added
  `Packet.decode()` (didn't exist before), which raises the new
  `PayloadIntegrityError` on a CRC mismatch or truncated payload, and
  `InvalidHeaderError` (replacing generic `ValueError`) for a
  malformed header. Verified: encode→decode round-trips correctly; a
  single flipped payload byte is correctly rejected.
- `domain/transfer.py`: `TransferTransport.request_chunks` was
  declared as a plain coroutine (no `yield`) but called directly with
  `async for` in `transfer_chunks.py`, masked by
  `# type: ignore[attr-defined]`. The abstract method now includes an
  unreachable `yield` after `raise NotImplementedError`, making it a
  real async generator function per Python's rules; the
  `# type: ignore` was removed. Verified: `inspect.isasyncgen()` on a
  concrete implementation now returns `True`.
- `infrastructure/networking/in_process_transport.py` (new):
  `InProcessNetwork` + `InProcessTransferTransport` — a real,
  encrypted, tested `TransferTransport` implementation. `send_chunk`
  frames a chunk through `core/protocol.py` (real CRC-checked
  msgpack), encrypts with an injected `AeadCipher` + key, and delivers
  it to the recipient's inbox; `request_chunks` decrypts and
  reconstructs matching chunks from its own inbox. Verified against
  the real, unmodified `UploadChunksUseCase`/`DownloadChunksUseCase`:
  multiple chunks transferred correctly end to end; a wrong key
  correctly raises `cryptography.exceptions.InvalidTag` rather than
  silently succeeding. This is what actually connects the crypto layer to chunk transfer — previously, nothing did.
- `application/orchestration.py`: `SyncOrchestrator`'s constructor
  never called any of its four injected use cases outside `__init__`;
  the sync loop only slept (comment: _"In a real implementation, this
  would react to events"_). `start()`/`stop()` now call
  `discovery_use_case.start()`/`.stop()` for real. The loop polls the
  new `DiscoverPeersUseCase.list_online_peers()` every 5 seconds and
  reacts via `handle_peer_discovered`, which now reads
  `MetadataRepository.list_all_files()` for real to refresh
  `stats.files_processed`. `download_use_case`/`upload_use_case`
  became optional (`| None`): actually calling them per peer needs a
  remote-manifest exchange this codebase doesn't have yet — see
  ADR-0016 for why that gap is disclosed rather than papered over
  with fabricated data. Also fixed: `stop()` could block for up to 5
  seconds waiting out an in-progress poll interval; it now returns as
  soon as requested (`asyncio.wait_for` on the stop event instead of a
  plain `asyncio.sleep`). Verified: 7 tests, including one asserting
  `stop()` completes in under 1 second.
- `main.py`: removed the hand-rolled `MagicMock` class and all four
  `# type: ignore[arg-type]` comments (comment: _"Mocks for
  demonstration in this phase"_). Now wires real adapters —
  `MdnsDiscoveryService` + `InMemoryPeerRepository` for discovery,
  `InMemoryConflictRepository` for conflict detection — everywhere a
  real one exists. `download_use_case`/`upload_use_case` are left
  unset with an explanatory comment (no socket-based transport exists
  yet; `InProcessTransferTransport` only connects peers in one
  process). Also fixed: `main.py` read `orchestrator._stop_event`
  directly (a private attribute); it now calls the new public
  `SyncOrchestrator.wait_until_stopped()`.
- `application/use_cases/discover_peers.py`: added
  `list_online_peers()`, needed by the orchestrator's polling loop
  above.
- `docs/adr/0016-in-process-encrypted-transport.md`: full account of
  every gap found, every fix made, and the one gap still open (no real socket transport, so no cross-machine transfer yet).
- 12 new/updated tests: `test_protocol.py` (CRC round-trip, tamper
  and truncation rejection, domain-specific exceptions),
  `test_in_process_transport.py` (new — encrypted send/receive,
  wrong-key rejection, real use-case round-trip),
  `test_orchestration.py` (rewritten — real discovery start/stop,
  real metadata reads, prompt `stop()`), `test_discover_peers.py`
  (added `list_online_peers` coverage).

### Fixed — code-quality audit

- `infrastructure/crypto/pyca_crypto.py`: added Google-style
  docstrings to all 7 previously-undocumented public methods across
  `PycaKeyExchangeProvider`, `PycaSessionKeyProvider`, `AesGcmCipher`,
  and `ChaCha20Cipher` — including a documented warning on
  `derive_session_keys` about the send/receive key-swap ambiguity a
  future caller must resolve.
- `application/orchestration.py`: added docstrings to the `state` and
  `stats` properties.
- `domain/conflict_exceptions.py` (new): `ConflictError`,
  `ConflictNotFoundError`. `application/use_cases/conflict_resolution.py`
  now raises `ConflictNotFoundError` instead of a generic `ValueError`
  for an unknown `conflict_id`, matching the domain-specific-exception
  pattern used everywhere else in this codebase. Added a regression
  test.

### Added — Production Runtime

- `domain/config.py`: Defined `Configuration`, `StorageConfig`, `NetworkConfig`, and `RuntimeProfile` entities.
- `infrastructure/config/yaml_config_loader.py`: Implemented YAML configuration loading with `PyYAML`.
- `main.py`: Created the application bootstrap process, dependency injection wiring, and signal handling for graceful shutdown.
- `docs/adr/0015-production-runtime-and-configuration.md`: Documented the runtime and configuration architecture.
- Unit tests for configuration loading and validation.

### Added — Synchronization Orchestrator

- `application/orchestration.py`: Implemented `SyncOrchestrator` to coordinate discovery, transfer, metadata, and conflict resolution.
- `SyncState` machine and `SyncStats` for monitoring synchronization health and progress.
- `docs/adr/0014-synchronization-orchestrator-state-machine.md`: Documented the orchestration and state management design.
- Unit tests for the orchestrator lifecycle and event handling.

### Added — Metadata Database

- `domain/metadata.py`: Defined the `MetadataRepository` port and `FileMetadata` entity.
- `infrastructure/metadata/sqlite_metadata_repository.py`: Implemented a production-grade SQLite backend using `aiosqlite`.
- Relational schema for files and chunks with foreign key integrity and transactional support.
- `docs/adr/0013-sqlite-for-metadata-persistence.md`: Documented the database architecture and schema decisions.
- Unit tests for SQLite persistence, including chunk mapping and file metadata retrieval.

### Added — Conflict Resolution

- `domain/conflict.py`: Introduced `VersionVector` for causal tracking, `ConflictMetadata`, and `ConflictRepository` port.
- `application/use_cases/conflict_resolution.py`: Implemented `DetectConflictUseCase` and `ResolveConflictUseCase` with pluggable `MergeStrategy`.
- `LastWriterWinsStrategy` for automatic conflict resolution.
- `docs/adr/0012-conflict-resolution-with-version-vectors.md`: Documented the version vector and conflict detection logic.
- Unit tests for version vector arithmetic (increment, merge, comparison) and conflict detection/resolution use cases.

## [0.6.0] - 2026-08-08

### Added — End-to-End Encryption

- `domain/crypto.py`: Defined `KeyExchangeProvider`, `SessionKeyProvider`, and `AeadCipher` ports.
- `infrastructure/crypto/pyca_crypto.py`: Implemented `cryptography.io` adapters for X25519, HKDF, AES-256-GCM, and ChaCha20-Poly1305.
- `docs/adr/0011-peer-discovery-with-mdns-and-in-memory-repo.md`: Combined ADR for networking and crypto decisions.
- Full unit tests for key exchange, session key derivation, and both AEAD ciphers.

### Added — Transfer Engine

- `core/protocol.py`: Implemented the binary wire protocol with a 32-byte header and MessagePack payload.
- `domain/transfer.py`: Defined `TransferTransport` and `TransferSession` ports.
- `application/use_cases/transfer_chunks.py`: Created `UploadChunksUseCase` and `DownloadChunksUseCase` for orchestrating data transfer.
- Unit tests for protocol serialization and transfer use cases.

### Added — Peer Discovery

- `domain/networking.py`: Introduced `Peer`, `PeerIdentity`, `PeerAddress`, and `PeerCapabilities` entities, plus `DiscoveryService` and `PeerRepository` ports.
- `infrastructure/networking/mdns_discovery.py`: Implemented mDNS discovery using the `zeroconf` library.
- `infrastructure/networking/in_memory_peer_repository.py`: Created a thread-safe in-memory peer cache.
- `application/use_cases/discover_peers.py`: Orchestrates discovery and peer status tracking.
- Unit tests for discovery, repository, and peer tracking.

### Documented — Persistent Manifest Repository

- Documented that `ChunkRepository`/`FileChunkRepository` already provided persistent manifest storage.
- Added `docs/adr/0010-persistent-manifest-storage-is-chunk-repository.md`.

### Added — Delta Synchronization

- `domain/delta.py`: `DeltaCalculator` for content-hash comparison.
- `application/use_cases/compute_delta.py`: `ComputeDeltaUseCase` for identifying chunks to transfer.

## [0.3.0] - 2026-07-26

### Added — Chunk Engine

- Streaming, bounded-memory file chunking and SHA-256 hashing.

## [0.1.0] - 2026-07-25

### Added — Filesystem Watcher

- Real-time filesystem monitoring using `watchdog`.
