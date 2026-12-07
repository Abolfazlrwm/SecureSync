# SecureSync engineering review

Scope: branch `engineering/sync-integrity-review` from `main` at `fd1e302`.
This is an engineering milestone, not a security certification or a release.

## Product and boundaries

SecureSync is a local-network P2P file synchronizer. Typer commands start
an asyncio daemon or perform one-shot transfers. Filesystem and discovery events
feed the orchestrator. Application services decide direction from version
vectors, exchange manifests and verify chunks before committing file images.
Infrastructure handles authenticated TCP frames, filesystem state and SQLite.
SQLite stores metadata and deletion acknowledgements; JSON manifests record
chunk baselines. MkDocs is the documentation frontend, not an HTTP control
plane. SQL injection, browser sessions and CSRF are not interchangeable
threat models for this system. The important boundaries here are peer identity,
shared vs private files, concurrent writers, and what survives a restart.

## Findings and evidence

| Finding | Change and verification |
|---|---|
| Private state or configuration could sit in the shared tree. The daemon and CLI ignored explicit cache paths. | Shared preflight before keys, SQLite or TCP; read-only `check-storage`; real two-peer tests verify both custom caches. |
| Re-initialization overwrote config; partial identity pairs silently rotated. | Exclusive creation, public/private consistency checks, identity preservation tests, and POSIX permissions at creation. Windows deployments require directory ACLs. |
| Automatic device IDs varied between daemon and one-shot sync; explicit peer inspection could select the wrong config. | Same public-key-derived ID across both entry points, literal configured names retained; real named and unnamed peer tests plus CLI precedence and idempotence tests. |
| SQLite saved or deleted outside a caller's intended transaction, and concurrent writes could mix generations. | Statement groups are serialized with savepoints; explicit transactions are task-owned. Regression tests cover rollback, a simulated storage failure, competing writers and transaction ownership. |
| Listing used one path query plus two per file, with no chunk lookup index. | Ordered LEFT JOIN preserves chunkless files and tombstones; an additive index supports ordered lookup, and chunk inserts are batched. At 500 chunkless files: 1,001 SELECTs before, one after. The query-count regression is deterministic; elapsed time depends on the host. |
| A startup error could leave services active before the cleanup block was entered. | AsyncExitStack owns workers and services from startup. A simulated late bind failure followed by immediate restart verifies cleanup. |
| Compose inherited the image's help command and lacked durable private state. | Explicit daemon command and separate per-peer volumes; CI builds the image and checks readiness, non-root execution and the state mount. |
| PyPI verification did not download the checksummed SBOM. | Download and verify the complete asset set, then stage only Python distributions. Local checksum fixture accepted the intact set and rejected a modified SBOM; nothing was uploaded. |

Five new database regressions failed against the baseline adapter and passed
against its replacement. The branch does not rewrite Git history, migrate
production data, publish a package, or change the wire format.

## Release decision and follow-up

- Do not treat this as general production sign-off. The project's security guide
  requires independent review of the custom handshake, and ADR-0027 documents
  limitations in the v2 path. A v3 module in the tree is not evidence that every
  deployed entry point uses it. Confirm negotiated versions and migration policy
  before changing protocol defaults.
- The metadata fixes serialize operations on one repository connection. They do
  not provide a distributed lock across processes or make a multi-step
  file-image, manifest, metadata and acknowledgement update one transaction.
  Validate crash recovery, concurrent daemon/CLI writers and backup/restore
  under representative workloads before claiming stronger durability guarantees.
- Store keys outside the sync root and back up private state separately. Keys
  are not encrypted at rest. Existing installations must preserve their device
  names/keys and review state-volume paths; do not silently re-pin peers.
- Windows/POSIX ACL equivalence, sustained multi-peer load, failure of physical
  media, and deployment across real multicast networks require operational
  validation beyond a loopback or CI container test.
- GitHub alert counts and a limited historical signature scan are useful checks,
  not proof there was never a credential in history. Dependency scan results
  apply to the resolved environment at the time of the run, not all versions
  allowed by the project's lower bounds.

See [PR #8](https://github.com/Abolfazlrwm/SecureSync/pull/8) for commits and
cross-platform CI. See the configuration and deployment guides for upgrade notes.
