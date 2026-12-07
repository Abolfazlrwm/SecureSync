# Troubleshooting

## How to file an entry here

Each entry follows this shape:

```markdown
### Symptom: <what the user observes>

**Likely cause:** <root cause>

**Fix / workaround:** <steps>

**Diagnostics:** <what logs/commands confirm this diagnosis>
```

## Where to look first

| Question | Where to check |
|---|---|
| Is the process running? | `docker ps` / `systemctl status securesync` (see `docs/deployment.md`) |
| Are two devices seeing each other at all? | Discovery logs — `logging.level: debug` (see `docs/configuration.md`) |
| Is a specific file not syncing? | Check `sync.folders.ignore` patterns in `config.yaml`; check the SQLite metadata store for that file's tracked state |
| Is a peer connection failing authentication? | Check the device fingerprint shown locally matches what was authorized — see `docs/security.md` §3 |
| Is sync slow? | Compare against `docs/performance.md` targets; check `logging.level: debug` for chunk-level timing |

## Known issues

*(None yet.)*

## Getting more help

- Search [existing issues](https://github.com/Abolfazlrwm/SecureSync/issues)
- Open a new issue using the Bug report template
  (`.github/ISSUE_TEMPLATE/bug_report.yml`)
- For security-related problems, see [SECURITY.md](https://github.com/Abolfazlrwm/SecureSync/blob/main/SECURITY.md) instead
  of opening a public issue


## Local integrity verification

`securesync verify` checks a named snapshot of local baselines. Select one or
more paths relative to the sync directory, or use `--all` to select tracked,
non-tombstoned paths from SQLite in path order. `--all` is not a recursive
filesystem scan: files absent from the index are not reported. An empty index
reports zero checked files. Named checks do not require SQLite.

```bash
securesync verify reports/quarterly.pdf receipts/may.pdf -c config.yaml
securesync verify --all --json -c config.yaml
```

| Result | Meaning | Suggested action |
|---|---|---|
| `verified` | Bytes match the locally recorded layout. | No content discrepancy found. |
| `modified` | Size or a SHA-256 digest differs. A digest failure includes the first differing chunk's zero-based index. | Determine whether this is an intentional edit before syncing. |
| `missing` | There is a baseline but no file at the requested path. | Check whether the file was moved or intentionally deleted. |
| `untracked` | No local manifest exists for the path. | Confirm the path or wait for the first successful sync. |
| `unstable` | The file changed or disappeared while being read. | Retry after writers have finished. |
| `error` | The path, manifest or local storage could not be checked. | Check the shared root, permissions and local state. |

With `--json`, stdout contains `schema_version` (currently 1), `total`,
`verified`, and ordered `results`. Each result has `path`, `status`, `detail`
and `chunk_index` (null when not applicable). Exit **0** means every selected
file verified; **1** means at least one did not; **2** means invalid arguments,
configuration or a missing/unreadable index for `--all` (diagnostic on stderr).
This is a local comparison, not a peer freshness or authenticity check: a local
actor able to change both the file and the baseline is outside its guarantees.
