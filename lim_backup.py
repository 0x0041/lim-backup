#!/usr/bin/env python3
"""lim-backup — scheduled multi-stage backup of a Hermes Agent home to a removable disk.

Replaces a shell script: rsync, unzip and cp started from launchd are not allowed to touch a
removable disk or the Documents folder, while the Hermes Python (~/.hermes/tools/python-*) is.
So everything is done by this file, and lim-backup.sh starts it with exactly that interpreter.
Details: README.md.

Stages:
  0. integrity check of protected files — every day, regardless of the disk;
  1. local state snapshot: hermes backup --quick;
  2. disk: the mount point is a mount (os.path.ismount) and has free space;
  3. mirror of state-snapshots generations — only new and changed ones, sqlite check of the copy;
  4. notes vault — git repository <dest>/vault.git, a commit only when something changed;
  5. Hermes code and settings — git repository <dest>/hermes-code.git, without secrets;
  6. copy of the association graph with a sha256 check;
  7. full Hermes archive — once a month, zip check, the latest 2 are kept.

A separate mode --check-access verifies the rights of this interpreter (vault and disk)
without copying anything.

Everything site-specific is configuration: the destination directory, the mount point, the
vault, the integrity script and the secret detector come from the command line or from the JSON
file given with --config; the only built-in defaults are the Hermes conventions. Standard
library only. Compatible with Python 3.9 and 3.14.
"""
from __future__ import annotations

import argparse
import errno
import fnmatch
import hashlib
import importlib
import json
import os
import re
import shutil
import sqlite3
import stat as stat_module
import subprocess
import sys
import time
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import quote

SYSTEM_PYTHON = "/usr/bin/python3"
# integrity log and flag — relative to the Hermes home (the script itself is a parameter)
INTEGRITY_LOG = Path("logs/integrity.log")
INTEGRITY_FLAG = Path("logs/.integrity-nomanifest")

SNAPSHOTS = Path("state-snapshots")
GRAPH_DB = Path("lim-graph/graph.db")       # association graph of the lim-graph plugin (configurable)
GRAPH_COPY = Path("graph.db")
STATE_DBS = ("state.db", "memory_store.db")

GENERATION_RE = re.compile(r"^\d{8}-\d{6}$")
FULL_ARCHIVE_RE = re.compile(r"^hermes-full-\d{8}-\d{4}\.zip$")
PARTIAL_SUFFIX = ".partial"                # temporary names of our copies
ARCHIVE_TMP_SUFFIX = ".tmp"                # temporary full archive: .hermes-full-....zip.tmp

KEEP_FULL = 2
KEEP_ABSENT_DAYS = 30.0                    # generations on the disk that are absent locally and younger — kept
GIB = 1024 ** 3
MIB = 1024 ** 2
CHUNK = 1 << 20

# --- notes vault (vault.git): the file list is built by a walk, the gitignore rules are our own
VAULT_EXCLUDES = [
    ".DS_Store",
    ".obsidian/workspace*",
    ".obsidian/cache",
    "*.tmp",
    ".trash/",
]

# --- Hermes code and settings (hermes-code.git): a white list, everything else never gets in
CODE_INCLUDE = ("plugins", "skills", "scripts", "lim-graph", "memories",
                "SOUL.md", "config.yaml", "profiles")
CODE_SKIP_DIRS = ("__pycache__",)          # derived, changes without meaning
CODE_SKIP_PATHS = ("skills/.hub/index-cache",)   # skills index cache (derived)
CODE_SECRET_FILES = {".env", "auth.json", ".git-credentials", ".netrc"}
CODE_SECRET_PREFIX = ".env."
CODE_SECRET_PREFIXES = ("id_rsa", "id_ed25519")
CODE_SECRET_SUFFIXES = (".key", ".pem", ".p12", ".pfx", ".kdbx")
CODE_GRAPH_DIR = "lim-graph"
CODE_GRAPH_SKIP_DIR = "baseline"
CODE_GRAPH_SKIP_SUFFIX = ".db"
# info/exclude repeats the same rules as a second layer: in case someone runs git add by hand
CODE_EXCLUDES = [
    "/*",
    "!/plugins", "!/skills", "!/scripts", "!/lim-graph", "!/memories",
    "!/SOUL.md", "!/config.yaml", "!/profiles",
    "__pycache__/",
    "/skills/.hub/index-cache/",
    "/lim-graph/**/*.db",
    "/lim-graph/baseline/",
    ".env", ".env.*", "auth.json", ".git-credentials", ".netrc",
    "*.key", "*.pem", "*.p12", "*.pfx", "*.kdbx", "id_rsa*", "id_ed25519*",
]
NESTED_REPORT = "nested-repos.txt"
SECRETS_REPORT = "secrets-skipped.txt"
SECRET_SCAN_LIMIT = 4 * 1024 * 1024        # larger text files are not scanned — and not indexed
SECRET_FINDING_LIMIT = 5                   # at most this many finding descriptions per file in the report

LOCK_FILE = Path("logs/.backup.lock")
LOCK_STALE_SECONDS = 6 * 3600              # older — a leftover of a crashed run

GIT_CONFIG = (
    ("user.name", "lim-backup"),
    ("user.email", "lim-backup@local"),
    ("core.autocrlf", "false"),
    ("core.quotepath", "false"),
    ("gc.auto", "0"),                      # no garbage collection on the removable disk after "ok"
)
GIT_ENV = {"GIT_OPTIONAL_LOCKS": "0"}     # read-only git commands do not update the index on disk


class BackupError(Exception):
    """Stage error: reaches the log as the line "ERROR: <step>: <text>"."""

    def __init__(self, message: str, step: str = "", already_logged: bool = False) -> None:
        super().__init__(message)
        self.step = step
        self.already_logged = already_logged


# ----------------------------------------------------------------------------
# configuration: command line and JSON config file

def default_home() -> Path:
    """Hermes home: HERMES_HOME, otherwise ~/.hermes — the Hermes convention."""
    return path_arg(os.environ.get("HERMES_HOME", str(Path.home() / ".hermes")))


def path_arg(text: str) -> Path:
    return Path(os.path.abspath(os.path.expanduser(text)))


def number_arg(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("expected a number")
    return float(value)


def bool_arg(value: object) -> bool:
    if not isinstance(value, bool):
        raise ValueError("expected true or false")
    return value


def text_arg(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("expected a non-empty string")
    return value


# option name → converter of a config-file value (raises ValueError/TypeError); the same names
# as the long options with dashes replaced by underscores
CONFIG_KEYS: Dict[str, Callable[[object], object]] = {
    "home": path_arg, "dest": path_arg, "vault": path_arg, "log": path_arg,
    "mount_point": path_arg, "min_free_gb": number_arg, "keep_absent_days": number_arg,
    "no_mount_check": bool_arg, "integrity_script": path_arg, "secret_detector": path_arg,
    "secret_detector_module": text_arg, "graph_db": text_arg, "vault_probe_file": text_arg,
}
# options that may be null in the config file (they are optional)
OPTIONAL_KEYS = {"vault", "log", "mount_point", "integrity_script", "secret_detector",
                 "secret_detector_module"}


def load_config(parser: argparse.ArgumentParser, path: Optional[Path]) -> Dict[str, object]:
    """The JSON object of the config file, checked against CONFIG_KEYS."""
    if path is None:
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        parser.error(f"cannot read config file {path}: {exc}")
    if not isinstance(data, dict):
        parser.error(f"config file {path} must be a JSON object")
    unknown = sorted(str(key) for key in data if key not in CONFIG_KEYS)
    if unknown:
        parser.error(f"unknown keys in config file {path}: {', '.join(unknown)} "
                     f"(known keys: {', '.join(sorted(CONFIG_KEYS))})")
    return data


def apply_config(parser: argparse.ArgumentParser, args: argparse.Namespace,
                 config: Dict[str, object], source: Optional[Path]) -> None:
    """File values fill only the options that the command line left at their default."""
    for key, convert in CONFIG_KEYS.items():
        if key not in config or getattr(args, key) != parser.get_default(key):
            continue
        value = config[key]
        try:
            if value is None:
                if key not in OPTIONAL_KEYS:
                    raise ValueError("null is not allowed here")
                converted = None
            else:
                converted = convert(value)
        except (TypeError, ValueError) as exc:
            parser.error(f"config key \"{key}\" in {source}: {exc}")
        setattr(args, key, converted)


# ----------------------------------------------------------------------------
# helper functions

def stamp() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M")


def human(number: int) -> str:
    for unit, size in (("GB", GIB), ("MB", MIB), ("KB", 1024)):
        if number >= size:
            return f"{number / size:.1f} {unit}"
    return f"{number} B"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tree_signature(root: Path) -> Dict[str, Tuple[int, int]]:
    """{relative path: (size, mtime)} for every file of the tree."""
    result: Dict[str, Tuple[int, int]] = {}
    for dirpath, _dirnames, filenames in os.walk(str(root)):
        for name in filenames:
            path = os.path.join(dirpath, name)
            try:
                info = os.lstat(path)
            except OSError:
                continue
            result[os.path.relpath(path, str(root))] = (info.st_size, info.st_mtime)
    return result


def same_tree(source: Path, copy: Path) -> bool:
    """Whether the trees are the same: by file list and sizes; in doubt (other mtime) — by sha256."""
    a, b = tree_signature(source), tree_signature(copy)
    if set(a) != set(b):
        return False
    for relative, (size, _mtime) in a.items():
        if size != b[relative][0]:
            return False
    for relative, (_size, mtime) in a.items():
        if mtime != b[relative][1] and sha256_file(source / relative) != sha256_file(copy / relative):
            return False
    return True


def dir_size(path: Path) -> int:
    total = 0
    for dirpath, _dirnames, filenames in os.walk(str(path)):
        for name in filenames:
            try:
                total += os.lstat(os.path.join(dirpath, name)).st_size
            except OSError:
                pass
    return total


def generation_age_days(name: str) -> Optional[float]:
    """Age of a generation by the time in its name YYYYMMDD-HHMMSS, in days; None — impossible date."""
    try:
        moment = time.mktime(time.strptime(name, "%Y%m%d-%H%M%S"))
    except (ValueError, OverflowError):
        return None
    return (time.time() - moment) / 86400


def sqlite_quick_check(path: Path) -> str:
    """PRAGMA quick_check on a file opened read-only (no locks, no journals)."""
    uri = "file:" + quote(str(path)) + "?mode=ro&immutable=1"
    connection = sqlite3.connect(uri, uri=True)
    try:
        rows = connection.execute("PRAGMA quick_check").fetchall()
    finally:
        connection.close()
    return str(rows[0][0]) if rows else "empty response"


def zip_ok(path: Path) -> bool:
    try:
        with zipfile.ZipFile(str(path)) as archive:
            return archive.testzip() is None
    except (OSError, zipfile.BadZipFile, RuntimeError, ValueError, EOFError, NotImplementedError):
        return False


def vault_excluded(relative: str, is_dir: bool) -> bool:
    """VAULT_EXCLUDES by gitignore rules: a pattern with a slash is anchored to the root, without
    one — a name at any depth, a trailing slash — directories only. A directory excludes everything below."""
    parts = relative.split("/")
    for index in range(len(parts)):
        prefix = "/".join(parts[:index + 1])
        prefix_is_dir = index < len(parts) - 1
        for pattern in VAULT_EXCLUDES:
            body = pattern.rstrip("/")
            if pattern.endswith("/") and not (is_dir or prefix_is_dir):
                continue
            candidate = prefix if "/" in body else parts[index]
            if fnmatch.fnmatchcase(candidate, body):
                return True
    return False


def probe_file(vault: Path, preferred_name: str) -> Path:
    """The first file of the vault for the read probe: <vault>/<preferred_name>, else the first by walk."""
    preferred = vault / preferred_name
    if preferred.is_file():
        return preferred
    for dirpath, dirnames, filenames in os.walk(str(vault)):
        dirnames.sort()
        for name in sorted(filenames):
            candidate = Path(dirpath) / name
            if candidate.is_file():
                return candidate
    raise FileNotFoundError(errno.ENOENT, "the vault has no files", str(vault))


# ----------------------------------------------------------------------------
class Backup:
    def __init__(self, args: argparse.Namespace) -> None:
        self.home: Path = args.home
        self.dest: Path = args.dest
        self.vault: Optional[Path] = args.vault
        self.log_path: Path = args.log
        self.mount_point: Optional[Path] = args.mount_point
        self.disk_name: str = (self.mount_point or self.dest).name   # the disk in messages
        self.mount_check: bool = not args.no_mount_check
        self.min_free: int = int(args.min_free_gb * GIB)
        self.keep_absent_days: float = args.keep_absent_days
        self.dry: bool = args.dry_run
        self.print_stdout: bool = args.print or args.dry_run or args.check_access or sys.stdout.isatty()
        self.integrity_script: Optional[Path] = args.integrity_script
        self.secret_detector: Optional[Path] = args.secret_detector
        self.secret_detector_module: Optional[str] = args.secret_detector_module
        self.graph_db: Path = Path(args.graph_db)
        self.vault_probe_file: str = args.vault_probe_file
        self.git_env: Dict[str, str] = {**os.environ, **GIT_ENV}
        self.secret_high: str = "high"
        self.hermes: Optional[str] = None
        self.snapshot_name: str = "none"
        self.vault_summary: str = "skipped"
        self.code_summary: str = "skipped"
        self.graph_summary: str = "skipped"
        self.full_summary: str = ""
        self.full_fsck: bool = False              # full git fsck — on the day of the full archive
        self.failed: Optional[str] = None         # "<step>: <text>" of a soft error: other steps go on, code 1

    # ---- infrastructure --------------------------------------------------
    def log(self, text: str) -> None:
        line = f"{stamp()} {text}".encode("utf-8", "replace").decode("utf-8")
        if self.print_stdout:                     # under launchd stdout already goes to the log — no duplicates
            print(line)
        if not self.dry:
            self.append_file(self.log_path, line)
    def soft_fail(self, step: str, text: str) -> None:
        """The step did not complete, but the other steps continue; in the end "ERROR: <step>: <text>", code 1."""
        self.failed = f"{step}: {text}"

    def append_file(self, path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(text if text.endswith("\n") else text + "\n")

    def run(self, cmd: Sequence[str], *, input_bytes: Optional[bytes] = None,
            cwd: Optional[Path] = None, check: bool = True, verbose: bool = False,
            env: Optional[Dict[str, str]] = None) -> Tuple[int, bytes]:
        """External command → (code, stdout). With check and code ≠ 0 — BackupError with the last stderr line."""
        shown = " ".join(str(part) for part in cmd)
        try:
            proc = subprocess.run([str(part) for part in cmd], input=input_bytes,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  cwd=str(cwd) if cwd else None, env=env)
        except OSError as exc:
            if check:
                raise BackupError(f"failed to start: {shown}: {exc}") from exc
            return 127, b""
        if verbose:
            for stream in (proc.stdout, proc.stderr):
                for line in stream.decode("utf-8", "replace").splitlines():
                    if line.strip():
                        self.log(line)
        if proc.returncode != 0 and check:
            detail = (proc.stderr.strip() or proc.stdout.strip()).decode("utf-8", "replace").splitlines()
            message = f"{shown} — exit code {proc.returncode}"
            if detail:
                message += ": " + detail[-1][:300]
            raise BackupError(message)
        return proc.returncode, proc.stdout
    def run_step(self, label: str, step: Callable[[], object]) -> object:
        try:
            return step()
        except BackupError as exc:
            exc.step = exc.step or label
            raise
        except Exception as exc:  # any unexpected step error — the same kind of line
            raise BackupError(f"{type(exc).__name__}: {exc}", step=label) from exc

    # ---- git -------------------------------------------------------------
    def git_cmd(self, repo: Path, work_tree: Path) -> List[str]:
        # core.excludesFile=/dev/null: the user's global excludes do not affect the backup
        return ["git", "-c", "core.excludesFile=/dev/null",
                "--git-dir", str(repo), "--work-tree", str(work_tree)]

    def git_z(self, cmd: List[str], cwd: Optional[Path] = None) -> List[str]:
        """List of paths from git output with -z (paths as is, unescaped)."""
        _rc, out = self.run(cmd, cwd=cwd, env=self.git_env)
        return [part.decode("utf-8", "surrogateescape") for part in out.split(b"\0") if part]

    def git_text(self, cmd: List[str], cwd: Optional[Path] = None) -> Optional[str]:
        rc, out = self.run(cmd, cwd=cwd, check=False, env=self.git_env)
        return out.decode("utf-8", "replace").strip() if rc == 0 else None

    def git_query(self, repo: Path, args: List[str]) -> Optional[str]:
        """Read-only command in a nested repository; None — it failed."""
        try:
            proc = subprocess.run(["git", "-c", "core.excludesFile=/dev/null", "-C", str(repo)] + args,
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=self.git_env)
        except OSError:
            return None
        if proc.returncode != 0:
            return None
        return proc.stdout.decode("utf-8", "replace").strip()

    def git_init(self, repo: Path, excludes: List[str]) -> None:
        """Bare repository on the first run; settings and info/exclude — on every run."""
        if not (repo / "HEAD").is_file():
            repo.parent.mkdir(parents=True, exist_ok=True)
            self.run(["git", "init", "--bare", "--quiet", str(repo)])
            self.log(f"repository created: {repo}")
        exclude = repo / "info" / "exclude"
        content = "\n".join(excludes) + "\n"
        if not exclude.is_file() or exclude.read_text(encoding="utf-8") != content:
            exclude.parent.mkdir(parents=True, exist_ok=True)
            exclude.write_text(content, encoding="utf-8")
        for key, value in GIT_CONFIG:
            self.run(["git", "--git-dir", str(repo), "config", key, value])

    def rev_parse(self, git: List[str], revision: str = "HEAD") -> Optional[str]:
        rc, out = self.run(git + ["rev-parse", "--verify", "--quiet", revision], check=False, env=self.git_env)
        return out.decode("ascii", "replace").strip() if rc == 0 else None

    def git_status_count(self, repo: Path, work_tree: Path) -> int:
        rc, out = self.run(self.git_cmd(repo, work_tree) + ["status", "--porcelain", "-z"],
                           cwd=work_tree, check=False, env=self.git_env)
        return len([part for part in out.split(b"\0") if part.strip()]) if rc == 0 else 0

    def assert_no_gitlink(self, git: List[str]) -> None:
        """A link to a nested repository (160000) is content that the backup does not have."""
        _rc, out = self.run(git + ["ls-files", "-s", "-z"], env=self.git_env)
        for entry in out.split(b"\0"):
            if entry.startswith(b"160000"):
                path = entry.split(b"\t", 1)[-1].decode("utf-8", "replace")
                raise BackupError(f"the index got a nested-repository link without content: {path}")

    @staticmethod
    def _z_paths(paths: Sequence[str]) -> bytes:
        return b"".join(path.encode("utf-8", "surrogateescape") + b"\0" for path in paths)

    def sync_index(self, git: List[str], work_tree: Path, files: List[str], keep_extra: Sequence[str]) -> None:
        """Index = the list of paths plus service files: add new and changed, remove vanished ones.

        The list of paths is built by a walk in Python, not through git add: add -A silently puts
        a nested repository as a link without content and honours other .gitignore files."""
        self.run(git + ["update-index", "-z", "--add", "--remove", "--stdin"],
                 input_bytes=self._z_paths(files), cwd=work_tree)
        indexed = self.git_z(git + ["ls-files", "-z"], cwd=work_tree)
        keep = set(files) | set(keep_extra)
        gone = [path for path in indexed if path not in keep]
        if gone:
            self.run(git + ["update-index", "-z", "--force-remove", "--stdin"],
                     input_bytes=self._z_paths(gone), cwd=work_tree)
        self.assert_no_gitlink(git)

    def commit_if_changed(self, git: List[str], work_tree: Path, label: str) -> Tuple[int, Optional[str]]:
        """Commit if the index has changes; commit and fsck verification → (number of files, short hash)."""
        rc, _ = self.run(git + ["diff", "--cached", "--quiet"], check=False, env=self.git_env)
        if rc == 0:
            return 0, None
        if rc != 1:
            raise BackupError(f"git diff --cached returned code {rc}")
        changed = [p for p in self.git_z(git + ["diff", "--cached", "--name-only", "-z"]) if p]
        previous = self.rev_parse(git)
        message = f"{datetime.now():%Y-%m-%d %H:%M} — files changed: {len(changed)}"
        self.run(git + ["commit", "--quiet", "-m", message], cwd=work_tree)
        created = self.rev_parse(git)
        if created is None:
            raise BackupError("HEAD is unreadable after the commit")
        if previous is None:
            if self.git_text(git + ["rev-list", "--count", "HEAD"]) != "1":
                raise BackupError("history is not a single commit after the first commit")
        elif self.rev_parse(git, "HEAD~1") != previous:
            raise BackupError("HEAD after the commit does not sit on the previous commit")
        rc, _ = self.run(git + ["fsck", "--connectivity-only"], check=False, env=self.git_env)
        if rc != 0:
            raise BackupError(f"git fsck --connectivity-only returned code {rc}")
        return len(changed), created[:7]

    def step_full_fsck(self) -> None:
        """Full git fsck of both repositories — once a month, on the day of the full archive, regardless of
        whether there was a commit: it catches corrupted blobs on disk that --connectivity-only cannot see."""
        if not self.full_fsck:
            return
        for label, name, work_tree in (("vault", "vault.git", self.vault), ("code", "hermes-code.git", self.home)):
            repo = self.dest / name
            if work_tree is None or not (repo / "HEAD").is_file():
                continue
            if self.dry:
                self.log(f"[dry-run] {label}: full archive day today — full git fsck will run")
                continue
            rc, out = self.run(self.git_cmd(repo, work_tree) + ["fsck"], check=False, env=self.git_env)
            if rc != 0:
                detail = out.decode("utf-8", "replace").strip().splitlines()
                raise BackupError(f"full git fsck (monthly) returned code {rc}"
                                  + (": " + detail[0][:200] if detail else ""))
            self.log(f"{label}: full git fsck (monthly) — no errors")

    # ---- 0. integrity ----------------------------------------------------
    def integrity_reason(self) -> Optional[str]:
        """Why the integrity stage is skipped, or None when the script can be run."""
        if self.integrity_script is None:
            return "script not configured (--integrity-script)"
        if not self.integrity_script.is_file():
            return f"script not found ({self.integrity_script})"
        return None

    def step_integrity(self) -> None:
        script = self.integrity_script
        integrity_log = self.home / INTEGRITY_LOG
        flag = self.home / INTEGRITY_FLAG
        reason = self.integrity_reason()
        if reason:
            self.log(("[dry-run] " if self.dry else "") + f"integrity: {reason} — skipped")
            return
        if self.dry:
            self.log(f"[dry-run] integrity: would run {SYSTEM_PYTHON} {script} verify")
            return
        try:
            proc = subprocess.run([SYSTEM_PYTHON, str(script), "verify"],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        except OSError as exc:
            self.log(f"WARNING: integrity check failed to start: {exc}")
            return
        output = proc.stdout.decode("utf-8", "replace")
        if proc.returncode == 1:
            self.append_file(integrity_log, f"{stamp()} MISMATCH:\n{output}")
            self.log(f"WARNING: integrity check found mismatches — see {integrity_log}")
        elif proc.returncode == 2 and not flag.exists():
            self.append_file(integrity_log,
                             f"{stamp()} no integrity manifest — take one with: python3 {script} snapshot")
            flag.touch()

    # ---- 1. local snapshot ---------------------------------------------
    def find_hermes(self) -> Optional[str]:
        found = shutil.which("hermes")
        if found:
            return found
        for candidate in (Path.home() / ".local" / "bin" / "hermes",
                          self.home / "hermes-agent" / ".hermes" / "bin" / "hermes"):
            if candidate.is_file() and os.access(str(candidate), os.X_OK):
                return str(candidate)
        return None

    def local_generations(self) -> Set[str]:
        directory = self.home / SNAPSHOTS
        if not directory.is_dir():
            return set()
        return {p.name for p in directory.iterdir() if p.is_dir() and GENERATION_RE.match(p.name)}

    def newest_snapshot(self) -> Optional[str]:
        names = self.local_generations()
        return max(names) if names else None

    def step_snapshot(self) -> None:
        hermes = self.find_hermes()
        newest = self.newest_snapshot()
        if self.dry:
            self.log(f"[dry-run] snapshot: would run {hermes or 'hermes'} backup --quick"
                     if hermes else "[dry-run] snapshot: hermes binary not found")
            self.log(f"[dry-run] snapshot: newest generation now {newest or 'none'}")
            self.snapshot_name = newest or "none"
            return
        if not hermes:
            raise BackupError("hermes binary not found (PATH, $HOME/.local/bin/hermes, "
                              "<home>/hermes-agent/.hermes/bin/hermes)")
        self.hermes = hermes
        before = newest
        self.run([hermes, "backup", "--quick"], verbose=True)
        newest = self.newest_snapshot()
        if not newest:
            raise BackupError(f"hermes backup --quick created no generation in {self.home / SNAPSHOTS}")
        self.snapshot_name = newest
        if newest == before:
            # code 0 but no new generation: in the log this is indistinguishable from a made snapshot
            self.log(f"WARNING: no new snapshot created (latest {newest})")
            self.soft_fail("snapshot", f"no new snapshot created (latest {newest})")

    # ---- 2. disk ----------------------------------------------------------
    def disk_probe(self) -> Path:
        probe = self.dest
        while not probe.exists() and probe.parent != probe:
            probe = probe.parent
        return probe

    def step_disk(self) -> bool:
        """True — the mirror is made; False — not mounted, exit with code 0."""
        if self.mount_check and not os.path.ismount(str(self.mount_point)):
            self.log(f"{self.mount_point.name} is not mounted — mirror skipped "
                     f"(local snapshot {self.snapshot_name} is ready)")
            return False
        month = time.strftime("%Y%m")
        self.full_fsck = not any(name.startswith(f"hermes-full-{month}") for name in self.full_archives())
        if self.dry:
            state = "mounted (separate device)" if self.mount_check else "mount check disabled"
            self.log(f"[dry-run] disk: {self.mount_point or self.dest} {state}")
            free = shutil.disk_usage(str(self.disk_probe())).free
            self.log(f"[dry-run] disk: {human(free)} free, at least {human(self.min_free)} needed")
            return True
        free = shutil.disk_usage(str(self.disk_probe())).free
        if free < self.min_free:
            self.log(f"ERROR: {self.disk_name} has {human(free)} free, "
                     f"at least {human(self.min_free)} needed")
            raise BackupError("not enough free space on the disk, mirror not started", already_logged=True)
        (self.dest / SNAPSHOTS).mkdir(parents=True, exist_ok=True)
        self.log(f"disk: {human(free)} free")
        return True

    # ---- 3. state snapshots ----------------------------------------------
    def dest_generations(self) -> Set[str]:
        directory = self.dest / SNAPSHOTS
        if not directory.is_dir():
            return set()
        return {p.name for p in directory.iterdir() if p.is_dir() and GENERATION_RE.match(p.name)}

    def absent_generations(self, local: Set[str]) -> Tuple[List[str], List[str], List[str]]:
        """Generations on the disk without a local pair → (remove, retain, of them with an impossible date).

        Younger than keep_absent_days (including from the future — the age is negative) is retained;
        older — removed; a name with an impossible date counts as older than the threshold and is removed."""
        remove, retain, invalid = [], [], []
        for name in sorted(self.dest_generations() - local):
            age = generation_age_days(name)
            if age is None:
                invalid.append(name)
                remove.append(name)
            elif age < self.keep_absent_days:
                retain.append(name)
            else:
                remove.append(name)
        return remove, retain, invalid

    def step_mirror_snapshots(self) -> None:
        local_dir = self.home / SNAPSHOTS
        dest_dir = self.dest / SNAPSHOTS
        local = self.local_generations()
        if not local:
            if self.dry:
                self.log("[dry-run] state snapshots: no local generations — the first one appears after the first snapshot")
                return
            raise BackupError(f"no snapshot generations in {local_dir}")
        if self.dry:
            to_copy = [name for name in sorted(local)
                       if not (dest_dir / name).is_dir() or not same_tree(local_dir / name, dest_dir / name)]
            to_remove, retained, invalid = self.absent_generations(local)
            self.log(f"[dry-run] state snapshots: {len(local)} local generations, copy {len(to_copy)}"
                     f" ({', '.join(to_copy) or 'none'}), remove {len(to_remove)} ({', '.join(to_remove) or 'none'}), "
                     f"retain {len(retained)} absent locally ({', '.join(retained) or 'none'})"
                     + (f", of the removed ones with an impossible date {len(invalid)} ({', '.join(invalid)})" if invalid else ""))
            self.log(f"[dry-run] state snapshots: copy {max(local)} will be checked with quick_check")
            return
        copied, removed = [], []
        for name in sorted(local):
            source, target = local_dir / name, dest_dir / name
            if target.is_dir() and same_tree(source, target):
                continue
            dest_dir.mkdir(parents=True, exist_ok=True)
            # copy into a temporary name and rename: the old complete copy lives until the new one is ready
            temporary = dest_dir / (name + PARTIAL_SUFFIX)
            if temporary.is_dir():
                shutil.rmtree(str(temporary))
            shutil.copytree(str(source), str(temporary))
            if target.is_dir():
                shutil.rmtree(str(target))
            elif target.exists():
                target.unlink()
            os.rename(str(temporary), str(target))
            copied.append(name)
        for leftover in sorted(dest_dir.glob("*" + PARTIAL_SUFFIX)):
            if leftover.is_dir():                                   # leftover of an interrupted copy
                shutil.rmtree(str(leftover))
                self.log(f"state snapshots: removed leftover of an interrupted copy {leftover.name}")
        to_remove, retained, invalid = self.absent_generations(local)
        for name in to_remove:
            shutil.rmtree(str(dest_dir / name))
            removed.append(name)
        if invalid:
            self.log("WARNING: directory with an impossible date removed: " + ", ".join(invalid))
        if copied:
            self.log(f"state snapshots: copied {', '.join(copied)}")
        if removed:
            self.log(f"state snapshots: removed old {', '.join(removed)}")
        if retained:
            self.log(f"state snapshots: retained {len(retained)} generations on disk that are absent locally")
        if not copied and not removed and not retained:
            self.log("state snapshots: no changes")
        newest = max(local)
        for db in STATE_DBS:
            path = dest_dir / newest / db
            if not path.is_file():
                raise BackupError(f"the copy of generation {newest} has no file {db}")
            try:
                check = sqlite_quick_check(path)
            except sqlite3.Error as exc:
                raise BackupError(f"copy {newest}/{db} did not open as sqlite: {exc}") from exc
            if check != "ok":
                raise BackupError(f"copy {newest}/{db} failed quick_check: {check}")
        self.log(f"state snapshots: copy {newest} verified (quick_check ok)")

    # ---- 4. notes vault --------------------------------------------------
    def walk_vault_tree(self) -> Tuple[List[str], List[str]]:
        """Walk of the vault → (files for the index, directory symlinks). .git and excludes are skipped."""
        files: List[str] = []
        links: List[str] = []
        for dirpath, dirnames, filenames in os.walk(str(self.vault)):
            rel_dir = os.path.relpath(dirpath, str(self.vault))
            keep = []
            for name in sorted(dirnames):
                relative = (rel_dir + "/" + name) if rel_dir != "." else name
                if os.path.islink(os.path.join(dirpath, name)):
                    links.append(f"{relative} -> {os.readlink(os.path.join(dirpath, name))}")
                    continue
                if name == ".git" or vault_excluded(relative, True):
                    continue
                keep.append(name)
            dirnames[:] = keep
            for name in sorted(filenames):
                relative = (rel_dir + "/" + name) if rel_dir != "." else name
                if name == ".git" or vault_excluded(relative, False):
                    continue
                try:
                    info = os.lstat(os.path.join(dirpath, name))
                except OSError:
                    continue
                if not (stat_module.S_ISREG(info.st_mode) or stat_module.S_ISLNK(info.st_mode)):
                    continue
                files.append(relative)
        return files, links

    def step_vault_git(self) -> None:
        repo = self.dest / "vault.git"
        if self.vault is None:
            self.log(("[dry-run] " if self.dry else "") + "vault: not configured — skipped")
            self.vault_summary = "skipped"
            return
        if not self.vault.is_dir():
            self.log(("[dry-run] " if self.dry else "") + f"vault: directory not found ({self.vault}) — skipped")
            self.vault_summary = "skipped"
            return
        files, links = self.walk_vault_tree()
        if self.dry:
            self.log(f"[dry-run] vault: repository {repo}, work tree {self.vault}, files {len(files)}")
            if links:
                self.log(f"[dry-run] vault: directory symlinks (content not included): {', '.join(links)}")
            if (repo / "HEAD").is_file():
                self.log(f"[dry-run] vault: changes ≈{self.git_status_count(repo, self.vault)}")
            else:
                self.log("[dry-run] vault: the repository will be created, all files go into the first commit")
            self.vault_summary = "no changes" if (repo / "HEAD").is_file() else "first commit"
            return
        self.git_init(repo, VAULT_EXCLUDES)
        git = self.git_cmd(repo, self.vault)
        self.sync_index(git, self.vault, files, ())
        if links:
            self.log(f"vault: directory symlinks (content not included): {', '.join(links)}")
        count, short = self.commit_if_changed(git, self.vault, "vault")
        if count:
            self.log(f"vault: {count} changes, commit {short}")
            self.vault_summary = f"{count} changes, commit {short}"
        else:
            self.log("vault: no changes")
            self.vault_summary = "no changes"

    # ---- 5. Hermes code and settings ----------------------------------------
    def code_excluded(self, relative: str) -> bool:
        name = relative.rsplit("/", 1)[-1]
        if (name in CODE_SECRET_FILES or name.startswith(CODE_SECRET_PREFIX)
                or name.startswith(CODE_SECRET_PREFIXES)):
            return True
        if name.endswith(CODE_SECRET_SUFFIXES):
            return True
        first = relative.split("/", 1)[0]
        return first == CODE_GRAPH_DIR and name.endswith(CODE_GRAPH_SKIP_SUFFIX)

    def walk_code_tree(self) -> Tuple[List[str], List[str], List[str]]:
        """Walk of the home white list → (files for the index, nested repositories, directory symlinks).

        A nested repository — a directory with .git inside the white list: its files are indexed
        as regular ones (the list of paths goes to update-index, so no gitlink arises), the .git
        directory itself is skipped; the provenance is recorded in nested-repos.txt. Directory
        symlinks give no content and are named in the same place. Secrets by name and derived
        files are skipped at any depth.
        """
        files: List[str] = []
        nested: List[str] = []
        links: List[str] = []
        for entry in CODE_INCLUDE:
            top = self.home / entry
            if top.is_symlink():
                links.append(f"{entry} -> {os.readlink(str(top))}")
                if top.is_dir():
                    continue                         # directory symlink: no content, git does not accept paths behind it
            if top.is_file():
                if not self.code_excluded(entry):
                    files.append(entry)
                continue
            if not top.is_dir():
                continue
            for dirpath, dirnames, filenames in os.walk(str(top)):
                rel_dir = os.path.relpath(dirpath, str(self.home))
                if ".git" in dirnames or ".git" in filenames:
                    nested.append(rel_dir)          # provenance — in nested-repos.txt
                keep = []
                for name in sorted(dirnames):
                    relative = rel_dir + "/" + name
                    if os.path.islink(os.path.join(dirpath, name)):
                        links.append(f"{relative} -> {os.readlink(os.path.join(dirpath, name))}")
                        continue
                    if (name == ".git"               # .git itself is not indexed, repository files — as regular ones
                            or name in CODE_SKIP_DIRS
                            or relative in CODE_SKIP_PATHS
                            or (rel_dir == CODE_GRAPH_DIR or rel_dir.startswith(CODE_GRAPH_DIR + "/"))
                            and name == CODE_GRAPH_SKIP_DIR
                            or self.code_excluded(relative)):
                        continue
                    keep.append(name)
                dirnames[:] = keep
                for name in sorted(filenames):
                    relative = rel_dir + "/" + name
                    if name == ".git" or self.code_excluded(relative):
                        continue
                    try:
                        info = os.lstat(os.path.join(dirpath, name))
                    except OSError:
                        continue
                    if not (stat_module.S_ISREG(info.st_mode) or stat_module.S_ISLNK(info.st_mode)):
                        continue
                    files.append(relative)
        return files, nested, links

    def nested_report(self, nested: List[str], links: List[str]) -> str:
        lines = [
            "# Nested git repositories inside the hermes-code.git white list:",
            "# their files are indexed as regular ones, the .git directory itself is not included; provenance below.",
            "# path\torigin\tcommit\tuncommitted changes",
        ]
        for relative in sorted(nested):
            repo = self.home / relative
            url = self.git_query(repo, ["config", "--get", "remote.origin.url"])
            head = self.git_query(repo, ["rev-parse", "HEAD"])
            dirty = self.git_query(repo, ["status", "--porcelain"])
            lines.append("\t".join((relative, url or "-", head or "-", "yes" if dirty else "no")))
        if links:
            lines.append("# directory symlinks (content not included)")
            lines.extend(sorted(links))
        return "\n".join(lines) + "\n"

    # ---- secrets by content ------------------------------------------------
    def load_secret_detector(self) -> Optional[Callable[[str], list]]:
        """find_secrets of the configured detector (a directory on sys.path + a module name) or None —
        then stage 5 does not commit."""
        plugin = self.secret_detector
        saved, sys.dont_write_bytecode = sys.dont_write_bytecode, True   # nothing is written into a live detector
        try:
            if plugin is None:
                reason = "not configured (--secret-detector and --secret-detector-module, or in the config file)"
            elif not plugin.is_dir():
                reason = "no such directory " + str(plugin)
            else:
                if str(plugin) not in sys.path:
                    sys.path.insert(0, str(plugin))
                module = importlib.import_module(self.secret_detector_module)
                self.secret_high = getattr(module, "HIGH", "high")
                return module.find_secrets
        except Exception as exc:  # noqa: BLE001 — the detector must not crash the backup
            reason = f"{type(exc).__name__}: {exc}"
        finally:
            sys.dont_write_bytecode = saved
        self.log(("[dry-run] " if self.dry else "")
                 + f"WARNING: secret detector unavailable ({reason})")
        return None

    def secret_describes(self, path: Path, detector: Callable[[str], list]) -> Optional[List[str]]:
        """Descriptions of high-confidence findings (type and line, no values) or None — the file is clean.

        Fail closed: everything the detector did not look at does not reach the index — with the note
        "unscanned: ..." (over the limit, unreadable, UTF-16 with BOM does not decode, or empty).
        UTF-16 with BOM is decoded and scanned as text; a file with NUL in the first 8 KB up to 4 MB
        is scanned as latin-1 — the detector patterns are ASCII-oriented."""
        try:
            if os.path.islink(str(path)):
                return None                                   # a symlink: there is no content
            size = path.stat().st_size
            with open(path, "rb") as handle:
                data = handle.read(SECRET_SCAN_LIMIT + 1)
        except OSError as exc:
            return [f"unscanned: unreadable ({type(exc).__name__})"]
        if size > SECRET_SCAN_LIMIT:
            return [f"unscanned: larger than {SECRET_SCAN_LIMIT // MIB} MB ({size} B)"]
        if data[:2] in (b"\xff\xfe", b"\xfe\xff"):            # UTF-16 with BOM — ordinary text, not "binary"
            try:
                text = data.decode("utf-16")
            except UnicodeDecodeError:
                return ["unscanned: UTF-16 BOM, but it does not decode"]
            if not text.strip():
                return ["unscanned: empty after UTF-16 decoding"]
        elif b"\0" in data[:8192]:
            text = data.decode("latin-1")                      # "binary" up to 4 MB: detector patterns are ASCII-oriented
        else:
            text = data.decode("utf-8", errors="replace")
        try:
            findings = detector(text)
        except Exception as exc:  # noqa: BLE001 — the detector broke on a file: the file is not indexed
            return [f"detector error: {type(exc).__name__}"]
        describes: List[str] = []
        for finding in findings:
            if getattr(finding, "confidence", "") != self.secret_high:
                continue                                   # medium confidence does not block
            describe = f"{getattr(finding, 'type', '?')} (line {getattr(finding, 'line', '?')})"
            if describe not in describes:
                describes.append(describe)
        if not describes:
            return None
        return describes[:SECRET_FINDING_LIMIT] + (["..."] if len(describes) > SECRET_FINDING_LIMIT else [])

    def scan_secrets(self, files: List[str], detector: Callable[[str], list]
                     ) -> Tuple[List[str], List[Tuple[str, List[str]]]]:
        """→ (files for the index, [(path, finding descriptions or the reason for skipping)])."""
        kept: List[str] = []
        leaked: List[Tuple[str, List[str]]] = []
        for relative in files:
            describes = self.secret_describes(self.home / relative, detector)
            if describes:
                leaked.append((relative, describes))
            else:
                kept.append(relative)
        return kept, leaked

    @staticmethod
    def secrets_report(leaked: List[Tuple[str, List[str]]]) -> str:
        lines = [
            "# White-list files not included in the index: high-confidence findings of the secret detector",
            "# or the file was not scanned (over the limit, unreadable). Values are never listed.",
            "# path\tfinding types (line) or reason",
        ]
        for relative, describes in sorted(leaked):
            lines.append(relative + "\t" + ", ".join(describes))
        return "\n".join(lines) + "\n"

    def step_code_git(self) -> None:
        repo = self.dest / "hermes-code.git"
        files, nested, links = self.walk_code_tree()
        detector = self.load_secret_detector()
        if detector is None:
            # fail closed: without a detector the very first commit could put a secret into history forever
            message = "secret detector unavailable — code repository not updated"
            self.log(("[dry-run] " if self.dry else "") + f"ERROR: code: {message}")
            self.soft_fail("code", message)
            self.code_summary = "not updated"
            return
        files, leaked = self.scan_secrets(files, detector)
        reports = ((NESTED_REPORT, self.nested_report(nested, links)),
                   (SECRETS_REPORT, self.secrets_report(leaked)))
        if self.dry:
            self.log(f"[dry-run] code: repository {repo}, work tree {self.home}")
            self.log(f"[dry-run] code: white-list files {len(files) + len(leaked)}, "
                     f"nested repositories {len(nested)}, directory symlinks {len(links)}")
            self.log(f"[dry-run] code: files skipped with secrets: {len(leaked)}")
            for _name, text in reports:
                for line in text.splitlines():
                    self.log("[dry-run] " + line)
            if (repo / "HEAD").is_file():
                self.log(f"[dry-run] code: changes ≈{self.git_status_count(repo, self.home)}")
            self.code_summary = "no changes" if (repo / "HEAD").is_file() else "first commit"
            return
        self.git_init(repo, CODE_EXCLUDES)
        git = self.git_cmd(repo, self.home)
        self.sync_index(git, self.home, files, [name for name, _text in reports])
        for name, text in reports:
            blob = self.run(git + ["hash-object", "-w", "--stdin"], input_bytes=text.encode("utf-8"),
                            cwd=self.home)[1].decode("ascii").strip()
            self.run(git + ["update-index", "--add", "--cacheinfo", f"100644,{blob},{name}"], cwd=self.home)
        self.assert_no_gitlink(git)
        self.log(f"code: files skipped with secrets: {len(leaked)}")
        count, short = self.commit_if_changed(git, self.home, "code")
        if count:
            self.log(f"code: {count} changes, commit {short}")
            self.code_summary = f"{count} changes, commit {short}"
        else:
            self.log("code: no changes")
            self.code_summary = "no changes"

    # ---- 6. graph -----------------------------------------------------------
    def step_graph(self) -> None:
        source = self.home / self.graph_db
        target = self.dest / GRAPH_COPY
        if not source.is_file():
            self.log(("[dry-run] " if self.dry else "") + f"graph: no file {source} — skipped")
            self.graph_summary = "skipped"
            return
        if self.dry:
            self.log(f"[dry-run] graph: copy {source} → {target} with sha256 verification")
            self.graph_summary = "will be copied"
            return
        temporary = self.dest / (GRAPH_COPY.name + ".tmp")
        shutil.copyfile(str(source), str(temporary))
        original, copied = sha256_file(source), sha256_file(temporary)
        if original != copied:
            temporary.unlink()
            raise BackupError(f"the graph copy does not match the original (sha256 {copied[:12]} != {original[:12]})")
        os.replace(str(temporary), str(target))
        self.log("graph: copy updated, sha256 matches")
        self.graph_summary = "updated"

    # ---- 7. full archive ---------------------------------------------------
    def full_archives(self) -> List[str]:
        if not self.dest.is_dir():
            return []
        return sorted(p.name for p in self.dest.iterdir() if p.is_file() and FULL_ARCHIVE_RE.match(p.name))

    def archive_temporaries(self) -> List[Path]:
        if not self.dest.is_dir():
            return []
        return sorted(p for p in self.dest.glob(".hermes-full-*.zip" + ARCHIVE_TMP_SUFFIX) if p.is_file())

    def step_full_archive(self) -> None:
        month = time.strftime("%Y%m")
        prefix = "[dry-run] " if self.dry else ""
        for leftover in self.archive_temporaries():          # leftover of a run killed in the middle of writing
            if self.dry:
                self.log(f"{prefix}full archive: leftover {leftover.name} will be removed")
            else:
                leftover.unlink()
                self.log(f"full archive: removed leftover {leftover.name}")
        current = [name for name in self.full_archives() if name.startswith(f"hermes-full-{month}")]
        if current:
            latest = current[-1]
            if zip_ok(self.dest / latest):
                self.log(f"{prefix}full archive: {month[:4]}-{month[4:]} already has one ({latest}, check ok)")
                self.full_summary = "already done for the month"
                return
            # "already has one" counts only for an archive that passed the check; a broken one is replaced
            self.log(f"{prefix}full archive: {latest} for {month[:4]}-{month[4:]} fails the check — "
                     f"removed and created anew")
            if not self.dry:
                (self.dest / latest).unlink()
        name = f"hermes-full-{time.strftime('%Y%m%d-%H%M')}.zip"
        if self.dry:
            self.log(f"{prefix}full archive: will be created {self.dest / name}")
            self.full_summary = "will be created"
            return
        output = self.dest / name
        temporary = self.dest / ("." + name + ARCHIVE_TMP_SUFFIX)
        if not self.hermes:
            raise BackupError("hermes binary not found — full archive not created")
        completed = False
        try:
            # into a temporary name: an incomplete archive never gets the name under which "already has one"
            self.run([self.hermes, "backup", "-o", str(temporary)], verbose=True)
            if not zip_ok(temporary):
                raise BackupError(f"full archive {name} failed the check and was removed")
            os.replace(str(temporary), str(output))
            completed = True
        finally:
            if not completed and temporary.exists():
                temporary.unlink()
        for stale in self.full_archives()[:-KEEP_FULL]:
            (self.dest / stale).unlink()
            self.log(f"full archive: removed old {stale}")
        self.log(f"full archive: created and verified {name}")
        self.full_summary = name

    # ---- 8. summary -----------------------------------------------------------
    def finish(self) -> None:
        used = dir_size(self.dest) if self.dest.is_dir() else 0
        if self.dry:
            head = f"snapshot {self.snapshot_name}" + ("" if self.snapshot_name == "none" else " will be verified")
        else:
            head = f"snapshot {self.snapshot_name} verified on {self.disk_name}"
        parts = [head, f"vault: {self.vault_summary}", f"code: {self.code_summary}",
                 f"graph: {self.graph_summary}"]
        if self.full_summary:
            parts.append(f"full archive: {self.full_summary}")
        parts.append(f"used {used / MIB:.0f} MB")
        if self.dry:
            prefix = "[dry-run] summary: " + (f"ERROR: {self.failed}; " if self.failed else "")
        else:
            prefix = f"ERROR: {self.failed}; " if self.failed else "ok: "
        self.log(prefix + "; ".join(parts))

    # ---- overlap lock ----------------------------------------------------
    def acquire_lock(self) -> Path:
        """<home>/logs/.backup.lock (O_CREAT|O_EXCL) with pid and time; exists and younger than 6 hours — BackupError."""
        path = self.home / LOCK_FILE
        path.parent.mkdir(parents=True, exist_ok=True)
        for _attempt in range(3):
            try:
                descriptor = os.open(str(path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
            except FileExistsError:
                try:
                    age = time.time() - os.stat(str(path)).st_mtime
                    words = path.read_text(encoding="utf-8", errors="replace").split()
                except OSError:
                    continue                         # the lock vanished between checks — try again
                pid = words[0] if words else "?"
                if age < LOCK_STALE_SECONDS:
                    self.log(f"already running (pid {pid}) — second run stopped")
                    raise BackupError("lock is busy", already_logged=True)
                self.log(f"lock is older than {LOCK_STALE_SECONDS // 3600} hours (pid {pid}) — "
                         f"leftover of a crashed run, overwritten")
                try:
                    os.unlink(str(path))
                except OSError:
                    pass
                continue
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write(f"{os.getpid()}\n{time.strftime('%Y-%m-%d %H:%M:%S')}\n")
            return path
        raise BackupError(f"could not acquire lock {path}")

    @staticmethod
    def release_lock(path: Path) -> None:
        try:
            os.unlink(str(path))
        except OSError:
            pass

    # ---- --check-access ----------------------------------------------------
    def probe(self, label: str, action: Callable[[], Optional[str]]) -> bool:
        try:
            detail = action()
        except OSError as exc:
            self.log(f"{label}: DENIED: {type(exc).__name__} (errno {exc.errno}: {exc.strerror})")
            return False
        self.log(f"{label}: OK" + (f" — {detail}" if detail else ""))
        return True

    def check_access(self) -> int:
        """Rights of this interpreter without a backup: 0 — everything is accessible, 1 — something is missing,
        2 — the disk is not mounted."""
        self.log("access check (--check-access): snapshot and integrity are not run")
        self.log(f"interpreter: {sys.executable}")
        self.log(f"process: pid {os.getpid()}, uid {os.getuid()}, parent pid {os.getppid()}")

        def read_vault() -> str:
            path = probe_file(self.vault, self.vault_probe_file)
            with open(path, "rb") as handle:
                handle.read(64)
            return str(path)

        def write_disk() -> str:
            self.dest.mkdir(parents=True, exist_ok=True)
            path = self.dest / f".tcc-probe-{os.getpid()}.tmp"
            with open(path, "wb") as handle:
                handle.write(b"probe")
            with open(path, "rb") as handle:
                handle.read()
            os.remove(str(path))
            return str(path)

        code = 0
        if self.vault is None:
            self.log("vault: not configured — skipped")
        elif not self.probe(f"vault, read ({self.vault})", read_vault):
            code = 1
        if self.mount_check and not os.path.ismount(str(self.mount_point)):
            self.log(f"removable disk: NOT MOUNTED ({self.mount_point})")
            code = code or 2
        elif not self.probe(f"disk, write and read ({self.dest})", write_disk):
            code = 1
        self.log(f"result: code {code}")
        return code


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="lim_backup.py",
        description="Scheduled multi-stage backup of a Hermes Agent home to a removable disk.",
        epilog="Options marked [config] may also be set in the JSON file given with --config "
               "(same name, dashes as underscores); an explicit command-line value wins over the file.")
    parser.add_argument("--config", type=path_arg, default=None, metavar="FILE",
                        help="JSON file with the [config] options below; unknown keys are an error")
    parser.add_argument("--home", type=path_arg, default=default_home(),
                        help="Hermes home [config] (default: $HERMES_HOME, otherwise ~/.hermes)")
    parser.add_argument("--dest", type=path_arg, default=None,
                        help="backup directory on the disk [config]; required")
    parser.add_argument("--vault", type=path_arg, default=None,
                        help="notes vault mirrored into vault.git [config]; the stage is skipped when not set")
    parser.add_argument("--log", type=path_arg, default=None,
                        help="log file [config] (default: <home>/logs/backup.log)")
    parser.add_argument("--mount-point", type=path_arg, default=None,
                        help="mount point of the removable disk [config]; required unless --no-mount-check")
    parser.add_argument("--min-free-gb", type=float, default=2.0,
                        help="minimum free space on the disk, GiB [config] (default: %(default)s)")
    parser.add_argument("--keep-absent-days", type=float, default=KEEP_ABSENT_DAYS,
                        help="generations on the disk without a local pair younger than N days are kept "
                             "[config] (default: %(default)s)")
    parser.add_argument("--no-mount-check", action="store_true",
                        help="do not verify that the disk is mounted [config] (tests only)")
    parser.add_argument("--integrity-script", type=path_arg, default=None,
                        help="integrity script, run as \"<script> verify\" [config]; the stage is skipped when not set")
    parser.add_argument("--secret-detector", type=path_arg, default=None,
                        help="directory put on sys.path to import the secret detector [config]; "
                             "without a detector the code repository is not updated")
    parser.add_argument("--secret-detector-module", default=None,
                        help="module name inside --secret-detector exposing find_secrets [config] "
                             "(required together with --secret-detector)")
    parser.add_argument("--graph-db", default=str(GRAPH_DB),
                        help="association graph database relative to the home [config] (default: %(default)s)")
    parser.add_argument("--vault-probe-file", default="README.md",
                        help="vault file tried first by --check-access, relative to the vault "
                             "[config] (default: %(default)s)")
    parser.add_argument("--dry-run", action="store_true",
                        help="compute and print everything, write and delete nothing")
    parser.add_argument("--print", action="store_true",
                        help="repeat the log lines on stdout even when it is not a terminal "
                             "(--dry-run and --check-access always print)")
    parser.add_argument("--check-access", action="store_true",
                        help="only verify that this Python can reach the vault and the disk")
    args = parser.parse_args(argv)
    apply_config(parser, args, load_config(parser, args.config), args.config)
    if args.log is None:
        args.log = args.home / "logs" / "backup.log"
    if args.dest is None:
        parser.error("--dest is required: pass --dest DIR or set \"dest\" in the config file")
    if not args.no_mount_check and args.mount_point is None:
        parser.error("--mount-point is required unless --no-mount-check is given: "
                     "pass --mount-point PATH or set \"mount_point\" in the config file")
    if (args.secret_detector is None) != (args.secret_detector_module is None):
        parser.error("--secret-detector and --secret-detector-module must be given together")
    return args


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    backup = Backup(args)
    lock: Optional[Path] = None
    try:
        if not args.dry_run and not args.check_access:   # dry-run and --check-access take no lock
            lock = backup.acquire_lock()
        if args.check_access:
            return backup.check_access()
        backup.run_step("integrity", backup.step_integrity)
        backup.run_step("snapshot", backup.step_snapshot)
        if not backup.run_step("disk", backup.step_disk):
            return 1 if backup.failed else 0
        backup.run_step("state snapshots", backup.step_mirror_snapshots)
        backup.run_step("vault", backup.step_vault_git)
        backup.run_step("code", backup.step_code_git)
        backup.run_step("full fsck", backup.step_full_fsck)
        backup.run_step("graph", backup.step_graph)
        backup.run_step("full archive", backup.step_full_archive)
        backup.finish()
        return 1 if backup.failed else 0
    except BackupError as exc:
        if not exc.already_logged:
            backup.log(f"ERROR: {exc.step}: {exc}")
        return 1
    except Exception as exc:  # noqa: BLE001 — unattended night run: any error becomes one log line
        backup.log(f"ERROR: unexpected error: {type(exc).__name__}: {exc}")
        return 1
    finally:
        if lock is not None:
            backup.release_lock(lock)


if __name__ == "__main__":
    sys.exit(main())
