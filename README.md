# lim-backup

Scheduled multi-stage backup of a [Hermes Agent](https://github.com/NousResearch/hermes-agent) home to a
removable disk, with verification at every stage. Standard library only, Python 3.9+; external programs:
`git`, the `hermes` CLI, and `/usr/bin/python3` for the optional integrity script.

Part of the Lim Stack. Licence: MIT (see `LICENSE`).

## Why a Python script

macOS does not give a background `launchd` job access to a removable disk or the Documents folder:
`rsync` and `unzip` started from a scheduled job get `Operation not permitted`. Access is granted per
interpreter, and the Hermes Python (`~/.hermes/tools/python-*/bin/python3.*`) is the one that has it.
So `lim_backup.py` does everything itself, and `examples/lim-backup.sh` finds the newest of those
interpreters and starts the script with it. On another system the wrapper is optional — any Python 3.9+
works when the paths are reachable.

```
lim_backup.py [--config FILE] [options]
lim-backup.sh  [the same options]        # wrapper: picks the Hermes Python, passes the arguments through
```

Everything site-specific is configuration (command line or a JSON file); the only built-in defaults are
the Hermes conventions. Missing required options are a usage error, never a silent skip.

## Stages

| # | Stage | What it does |
|---|-------|--------------|
| 0 | Integrity | Every day, regardless of the disk: `/usr/bin/python3 <integrity script> verify`. Exit 1 — the full output goes to `logs/integrity.log` under `MISMATCH:` and a `WARNING:` line to the backup log. Exit 2 and no flag `logs/.integrity-nomanifest` — one line in `integrity.log` (how to take a manifest) and the flag, so the note is written once. No script configured — one line in the log, stage skipped. |
| 1 | Local snapshot | `hermes backup --quick` (binary: `PATH`, `$HOME/.local/bin/hermes`, `<home>/hermes-agent/.hermes/bin/hermes`), its output goes to the log. If the newest generation after the run is the same as before — `WARNING: no new snapshot created (latest <name>)` and exit code 1 (the other stages still run). |
| 2 | Disk | `os.path.ismount(mount_point)` — a separate device, not an empty folder on the boot volume. Not mounted — `<disk> is not mounted — mirror skipped (local snapshot <name> is ready)`, exit code 0. Free space below `--min-free-gb` (default 2 GiB) — `ERROR: <disk> has … free, at least … needed`, exit code 1, the mirror is not started. Here it is also decided whether today is the full-archive day of the month (no `hermes-full-<YYYYMM>*.zip` yet) — then the full `git fsck` runs too. |
| 3 | State snapshots | Only new and changed generations are copied (file list, sizes, mtimes; in doubt — sha256). A copy is written under a temporary name `<name>.partial` and renamed into place after copying — the previous complete copy lives until the new one is ready; a leftover of an interrupted copy is removed. A generation on the disk without a local pair younger than `--keep-absent-days` (default 30) is retained (a future-dated name too); older ones are removed; a generation-looking directory with an impossible date counts as older than the threshold and is removed with `WARNING: directory with an impossible date removed: <name>`. The newest generation is verified: `state.db` and `memory_store.db` of the copy are opened read-only (`mode=ro&immutable=1`) and `PRAGMA quick_check` must return `ok`, otherwise `ERROR` and exit code 1. |
| 4 | Notes vault | Bare repository `<dest>/vault.git`, the work tree is the vault itself. The file list is built by a walk in Python with our own excludes (`.DS_Store`, `.obsidian/workspace*`, `.obsidian/cache`, `*.tmp`, `.trash/`, any `.git`) and fed to `git update-index --add --remove --stdin`; the vault's own `.gitignore` and the user's global excludes (`core.excludesFile=/dev/null`) do not affect the backup. A commit only when `diff --cached --quiet` fails. `user.name`/`user.email` = `lim-backup`/`lim-backup@local`, `core.autocrlf=false`, `core.quotepath=false`, `gc.auto=0`. Commit message — date-time and the number of changed files. Checks: `fsck --connectivity-only` without errors, `rev-parse HEAD` is a new commit on top of the previous one. Log: `vault: <N> changes, commit <7 chars>` or `vault: no changes`. Not configured — `vault: not configured — skipped`. |
| 5 | Code and settings | Bare repository `<dest>/hermes-code.git`, the work tree is the Hermes home, the same indexing mechanism. Included: `plugins/`, `skills/`, `scripts/`, `lim-graph/` (without `*.db` and `baseline/`), `memories/`, `SOUL.md`, `config.yaml`, `profiles/`; `__pycache__/` and `skills/.hub/index-cache/` (the skills index cache) are derived and not included; everything else and secrets — never (see «Secrets»). Files of nested git repositories (for example a plugin that is a clone) are included as regular files, uncommitted changes included; only the `.git` directory itself is skipped. Two service files in the repository root: `nested-repos.txt` (path, origin, HEAD, uncommitted-changes flag — provenance; a separate block lists directory symlinks, whose content is not included) and `secrets-skipped.txt` (what was left out because of secrets). A white-list entry that is a directory symlink is neither walked nor indexed — only named in that block (git does not accept paths behind a symlink). Without a secret detector the stage does not commit: `ERROR: code: secret detector unavailable — code repository not updated`, exit code 1, the other stages run. |
| 6 | Graph | `<home>/<graph_db>` (default `lim-graph/graph.db`) → `<dest>/graph.db` through a temporary name with a sha256 check, then a rename; the state (`updated`/`skipped`) is part of the summary line. |
| 7 | Full archive | First run of a calendar month: `hermes backup -o <dest>/.hermes-full-<YYYYMMDD-HHMM>.zip.tmp`, after `zipfile.testzip()` — renamed to `hermes-full-<YYYYMMDD-HHMM>.zip`; on a non-zero code, an exception or a failed check the temporary file is removed, exit code 1. «Already done for the month» counts only when the existing archive of this month passes the check; a broken one is removed and created anew. The latest 2 are kept (only files `hermes-full-<8 digits>-<4 digits>.zip` are ever removed), `.tmp` leftovers are cleaned. |
| 8 | Summary | `ok: snapshot <name> verified on <disk>; vault: …; code: …; graph: …; full archive: …; used <MB>`. A soft stage error (no new snapshot, detector unavailable) does not stop the other stages, but the summary starts with `ERROR: <step>: <text>; …` and the exit code is 1. A hard error — `ERROR: <step>: <exception>`, the disk-dependent stages after it do not run, exit code 1. |

How files get into the index: the list of paths is built by a walk in Python and fed to
`git update-index --add --remove --stdin`, not to `git add`: `add -A` silently puts a nested repository as
a link (gitlink) without content, `add` by an explicit path silently skips it, and both honour other
`.gitignore` files — verified experimentally on real git 2.50. A 160000 entry in the index is an error.
After a commit: `fsck --connectivity-only` every night; the full `git fsck` of both repositories — once a
month, on the full-archive day, as a separate stage after the vault and code stages regardless of whether
there was a commit (it catches corrupted blobs on disk); the result goes to the log, an error — exit
code 1, and the archive of that day is not created (so the fsck repeats the next day).

## Secrets

Nothing secret gets into `hermes-code.git` thanks to two layers, both fail closed: whatever the detector
did not look at does not reach the index.

- **By name** (always): `.env`, `.env.*`, `auth.json`, `.git-credentials`, `.netrc`, `*.key`, `*.pem`,
  `*.p12`, `*.pfx`, `*.kdbx`, `id_rsa*`, `id_ed25519*` — at any depth of the white list; the same rules
  are repeated in the repository's `info/exclude`.
- **By content**: before indexing, every white-list file up to 4 MB is checked by the configured secret
  detector (`--secret-detector`, see «Configuration»). Text (UTF-8) is read as is; a file with a UTF-16
  BOM (`FF FE` / `FE FF`) is decoded as UTF-16; any other file with NUL in the first 8 KB («binary») is
  scanned as latin-1 — detector patterns are ASCII-oriented, a finding in such a file is visible. A file
  with a **high**-confidence finding does not reach the index; its path and finding types (with the line,
  never the values) are written to `secrets-skipped.txt`, and `files skipped with secrets: N` to the log.
  Medium confidence (assignments of the `key: value` kind in documentation and tests) does not block.
  What the detector did not look at does not reach the index either: over 4 MB, unreadable, UTF-16 with
  BOM that does not decode or is empty — with the note `unscanned: …`. When the detector is not
  configured or fails to import — `WARNING: secret detector unavailable (…)`, stage 5 does not commit,
  exit code 1.

The detector itself is not part of this repository: it is a Python package of your choice with the
interface below. The tests ship a small fake one with the same interface.

Secrets stay in the full `hermes backup` archive and in the `state-snapshots` generations by Hermes' own
means, as before — those are never published.

## Lock against overlapping runs

An ordinary run takes `<home>/logs/.backup.lock` (`O_CREAT|O_EXCL`, pid and time inside). The file exists
and is younger than 6 hours — `already running (pid …)` and exit code 1; older — treated as a leftover of
a crashed run and overwritten. Released in `finally` — on a stage error too. `--dry-run` and
`--check-access` take no lock.

## What is on the disk

| Directory under `<dest>` | Contents |
|---|---|
| `state-snapshots/` | Mirror of the `<home>/state-snapshots` generations plus the retained absent ones |
| `vault.git/` | History of the notes vault |
| `hermes-code.git/` | Hermes code and settings (nested repository files included, without caches) |
| `graph.db` | Association graph copy |
| `hermes-full-*.zip` | Full Hermes archives, the latest 2 |

After the first run the size grows slowly (one snapshot generation and the git deltas per day); with the
retention of absent generations — up to about 30 days of extra generations.

## What gets deleted

- `<dest>/state-snapshots/<YYYYMMDD-HHMMSS>/` — generations no longer local and older than
  `--keep-absent-days` (default 30) by the time in their name, and generation-looking directories with an
  impossible date;
- `<dest>/state-snapshots/*.partial` — a leftover of an interrupted copy;
- `<dest>/hermes-full-<YYYYMMDD-HHMM>.zip` — older than the two newest; a failed archive of the current
  month; `.hermes-full-*.zip.tmp` leftovers;
- `<dest>/graph.db.tmp` — our own temporary copy (renamed into place);
- `<home>/logs/.backup.lock` — our own lock, at the end.

Nothing is deleted outside `<dest>` (except our own lock). Files in `<dest>` that do not match these
patterns are never touched.

## Honest limits

- **No disk — no mirror, and exit code 0**: when the disk is not mounted, stages 3–7 are skipped and the
  run ends with code 0 (the local snapshot is done) unless another stage failed. A missed night looks
  like success in the exit code; the log line says `not mounted — mirror skipped`.
- **No encryption**: everything on the disk is plain files and plain git repositories. Protect the disk
  physically or use an encrypted volume.
- **No trial restore**: the script verifies what it wrote (sqlite `quick_check`, zip CRC, sha256, git
  fsck) but never restores anything. A restore is a manual procedure that is not exercised here.
- Access rights on macOS are granted to the Hermes Python: when it is updated (a new directory under
  `~/.hermes/tools/`), the system has to ask once — verify with `--check-access`.
- git does not compress already compressed files (images, attachments) — they enter the repository as is.
- A blob that once entered the history of a repository stays in the history: when a file is later
  recognised as a secret or an exclusion, it disappears from the index but not from old commits. The two
  expected cases were: a secret with an unavailable detector (now impossible — no detector, no commit) and
  a name rule added later. When found — rewrite the history by hand (`git filter-repo`); the value is
  never printed anywhere.
- A nested repository is recorded in `nested-repos.txt` for provenance only; its uncommitted changes
  enter the backup as work-tree files, but it can be restored as a repository only by its origin and
  commit from the report.
- The secret detector is pattern-based: what does not look like any pattern is not found; a file with a
  high-confidence finding is dropped from `hermes-code.git` entirely — it is named in
  `secrets-skipped.txt`.
- Text in UTF-16 without BOM is invisible to the detector (a NUL between characters does not match the
  patterns); «binary» files are scanned as latin-1 only up to 4 MB, larger ones are not indexed at all.
- `fsck --connectivity-only` does not see a corrupted blob on disk; the monthly full `git fsck` finds it
  but does not repair — repair by hand.
- `ismount` checks the mount point, not the volume UUID: another disk mounted at the same path is not
  told apart.

## Configuration

Every option can be given on the command line or in a JSON file (`--config`); keys are the long option
names with dashes as underscores. An explicit command-line value wins over the file, the file wins over
the built-in default. Unknown keys, wrong types and unreadable files are usage errors (exit code 2).

| Option | Config key | Default | Meaning |
|---|---|---|---|
| `--config FILE` | — | — | JSON file with the options marked «config» |
| `--home DIR` | `home` | `$HERMES_HOME`, otherwise `~/.hermes` | Hermes home: snapshots, logs, lock, the white list |
| `--dest DIR` | `dest` | **required** | Backup directory on the disk |
| `--mount-point PATH` | `mount_point` | **required** unless `no_mount_check` is set | The path that must be a mount (stage 2) |
| `--vault DIR` | `vault` | not set — stage 4 is skipped | Notes vault mirrored into `vault.git` |
| `--log FILE` | `log` | `<home>/logs/backup.log` | Log file, lines `YYYY-MM-DD HH:MM text` |
| `--min-free-gb N` | `min_free_gb` | `2.0` | Minimum free space on the disk, GiB |
| `--keep-absent-days N` | `keep_absent_days` | `30` | Generations on the disk without a local pair younger than N days are kept |
| `--no-mount-check` | `no_mount_check` | `false` | Do not verify that the disk is mounted — tests only |
| `--integrity-script FILE` | `integrity_script` | not set — stage 0 is skipped | Run as `/usr/bin/python3 <script> verify`; exit codes 0 / 1 (mismatch) / 2 (no manifest) |
| `--secret-detector DIR` | `secret_detector` | not set — stage 5 does not commit | Directory put on `sys.path` to import the secret detector |
| `--secret-detector-module NAME` | `secret_detector_module` | — | Module inside that directory exposing `find_secrets`; required together with `--secret-detector` |
| `--graph-db REL` | `graph_db` | `lim-graph/graph.db` | Association graph database, relative to the home (stage 6); no file — skipped |
| `--vault-probe-file REL` | `vault_probe_file` | `README.md` | The vault file `--check-access` tries to read first (else the first file by walk) |
| `--dry-run` | — | — | Compute and print everything, write and delete nothing |
| `--print` | — | — | Repeat the log lines on stdout even when it is not a terminal (`--dry-run` and `--check-access` always print) |
| `--check-access` | — | — | Only verify that this Python can reach the vault and the disk; exit 0 / 1 / 2 (disk not mounted) |

`~` and `$VAR` are expanded in the config file values. A minimal file:

```json
{
  "dest": "/path/to/backup-disk/hermes-backup",
  "mount_point": "/path/to/backup-disk"
}
```

`examples/config.example.json` lists every key. The secret detector interface: a directory with a
Python package; the module named by `--secret-detector-module` exposes `find_secrets(text) -> list` of
findings with `.type`, `.line` and `.confidence`, and optionally `HIGH` (default `"high"`) — the
confidence that blocks a file. Any detector can be plugged in; nothing detector-specific is built into
the script.

Log lines go to the log file; on stdout they are repeated only when stdout is a terminal or `--print`
is given. Under `launchd` stdout already goes to `backup-launchd.log`, so without `--print` there are
no duplicates.

## Installation

1. Requirements: macOS with `launchd` (the wrapper), Python 3.9+ with the standard library only (tested
   with 3.9), `git` (tested with 2.50), the `hermes` CLI on `PATH` or in `$HOME/.local/bin/`.
2. Copy `lim_backup.py` and `examples/lim-backup.sh` into one directory, for example `~/.hermes/scripts/`,
   and make them executable (`chmod +x`). The wrapper looks for `lim_backup.py` next to itself, then one
   level up (the repository layout).
3. Write a config file, for example `~/.hermes/lim-backup.json`, from `examples/config.example.json`.
4. Check the rights of the interpreter that will run at night:
   `sh ~/.hermes/scripts/lim-backup.sh --config ~/.hermes/lim-backup.json --check-access` — exit code 0
   everything is reachable, 1 something is missing, 2 the disk is not mounted.
5. Look at what would happen: the same command with `--dry-run` instead of `--check-access` — it prints
   every stage and writes nothing.
6. Run once for real with `--print` and read the summary line.

## Running on a schedule

`examples/com.example.hermes-backup.plist` is a `launchd` job template. Replace the placeholders:

| Placeholder | Value |
|---|---|
| `__LABEL__` | A unique reverse-domain label, for example `com.example.hermes-backup` |
| `__WRAPPER__` | Absolute path to the installed `lim-backup.sh` |
| `__CONFIG__` | Absolute path to the config file |
| `__HERMES_HOME__` | The Hermes home (its `logs/backup-launchd.log` receives stdout and stderr) |

The job runs daily at 04:10 as a background process with nice level 5. Install it:

```sh
cp examples/com.example.hermes-backup.plist $HOME/Library/LaunchAgents/com.example.hermes-backup.plist
launchctl bootstrap gui/$(id -u) $HOME/Library/LaunchAgents/com.example.hermes-backup.plist
```

Unload with `launchctl bootout gui/$(id -u)/com.example.hermes-backup`. Every argument of the job after
the wrapper path is passed to `lim_backup.py`, so the job can override any option.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Everything done, or the disk was not mounted and nothing else failed |
| 1 | A stage failed (the summary line starts with `ERROR:`); with `--check-access`: something is not reachable |
| 2 | Usage or configuration error (a required option is missing, an unknown config key); with `--check-access`: the disk is not mounted |

## Tests

```
python3 -B -m unittest discover -s tests -v
```

The tests need `git` and nothing else: in a temporary home a fake `hermes` (a shell script) creates real
sqlite generations and a real zip, a temporary directory stands in for the disk (`--no-mount-check`),
and a fake secret detector with the same interface as a real one. The real `hermes`, a real disk and
live files are never used. `-B` keeps `__pycache__` out of the tree.
