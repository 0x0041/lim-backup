"""Tests for lim_backup.py and examples/lim-backup.sh.

Run from the repository root:  python3 -B -m unittest discover -s tests
(-B keeps __pycache__ out of the tree; nothing else is written outside a temporary directory)

In a temporary home: a fake hermes (a shell script → fake_hermes.py) that on `backup --quick` creates a
generation directory with two real sqlite databases and on `backup -o <file>` writes a real zip; a
fake "disk" — a temporary directory with --no-mount-check; a fake secret detector (a small package
with the same interface as a real one). The real hermes, a real disk and live files are never used.
"""
import importlib.util
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SCRIPT = ROOT / "lim_backup.py"
WRAPPER = ROOT / "examples" / "lim-backup.sh"

FAKE_HERMES = '''\
import os
import sqlite3
import sys
import time
import zipfile
from pathlib import Path


def unique_name(root):
    # monotonic: the name never repeats, even if a generation was removed and the clock did not move
    marker = root.parent / ".fake-hermes-stamp"
    moment = time.time()
    if marker.exists():
        try:
            moment = max(moment, float(marker.read_text()) + 1)
        except ValueError:
            pass
    marker.write_text(str(moment))
    return time.strftime("%Y%m%d-%H%M%S", time.localtime(moment))


def quick_snapshot(home):
    if os.environ.get("FAKE_HERMES_SKIP_SNAPSHOT"):
        print("quick snapshot: nothing to do")
        return 0
    root = home / "state-snapshots"
    root.mkdir(parents=True, exist_ok=True)
    target = root / unique_name(root)
    target.mkdir()
    for db in ("state.db", "memory_store.db"):
        path = target / db
        if db == "state.db" and os.environ.get("FAKE_HERMES_CORRUPT_DB"):
            path.write_bytes(b"this is not a sqlite database " * 64)
            continue
        connection = sqlite3.connect(str(path))
        connection.execute("create table t (x integer)")
        connection.execute("insert into t values (42)")
        connection.commit()
        connection.close()
        if db == "state.db" and os.environ.get("FAKE_HERMES_CORRUPT_FREELIST"):
            # the database opens, but is logically broken: a freelist counter without a trunk → quick_check ≠ ok
            connection = sqlite3.connect(str(path))
            connection.executemany("insert into t values (?)",
                                   [("row-%d-" % i + "z" * 200,) for i in range(60)])
            connection.commit()
            connection.close()
            raw = bytearray(path.read_bytes())
            raw[36:40] = b"\\x00\\x00\\x00\\x01"
            path.write_bytes(raw)
    print("quick snapshot: " + str(target))
    return 0


def full_archive(args):
    output = Path(args[args.index("-o") + 1])
    output.parent.mkdir(parents=True, exist_ok=True)
    mode = os.environ.get("FAKE_HERMES_ARCHIVE", "ok")
    if mode == "partial":                       # hermes died in the middle of writing: an incomplete zip and code 1
        with zipfile.ZipFile(str(output), "w") as archive:
            archive.writestr("state.db", b"x" * 4000)
        with open(str(output), "r+b") as handle:
            handle.truncate(150)
        print("fake hermes: archive interrupted", file=sys.stderr)
        return 1
    if mode == "badcrc":                        # the zip is intact, but the CRC of a member is broken
        with zipfile.ZipFile(str(output), "w", zipfile.ZIP_STORED) as archive:
            archive.writestr("state.db", b"fake-state-payload-0123456789")
        raw = bytearray(output.read_bytes())
        index = raw.find(b"payload")
        raw[index + 3] = ord("e")
        output.write_bytes(raw)
        print("archive: " + str(output))
        return 0
    with zipfile.ZipFile(str(output), "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("state.db", b"fake-state")
        archive.writestr("config.yaml", "debug: false\\n")
    print("archive: " + str(output))
    return 0


def main():
    args = sys.argv[1:]
    home = Path(os.environ.get("HERMES_HOME", Path.home() / ".hermes"))
    if args[:1] == ["backup"] and "--quick" in args:
        return quick_snapshot(home)
    if args[:1] == ["backup"] and "-o" in args:
        return full_archive(args)
    print("fake hermes: unexpected arguments " + repr(args), file=sys.stderr)
    return 64


if __name__ == "__main__":
    sys.exit(main())
'''

FAKE_INTEGRITY = '''\
import os
import sys
print("fake integrity: check done")
sys.exit(int(os.environ.get("FAKE_INTEGRITY_MODE", "0")))
'''

# Same interface as a real detector: HIGH, and find_secrets(text) → findings with .type, .confidence, .line.
# The token form and the assignment are assembled from parts so that no scanner sees a credential here.
FAKE_DETECTOR = '''\
import re

HIGH = "high"
MEDIUM = "medium"
_HIGH = re.compile(r"[0-9]{10}:[A-Za-z]{35}")
_MEDIUM = re.compile("(?i)pass" + "word" + r"\\s*=\\s*\\S+")


class Finding:
    def __init__(self, type, confidence, line):
        self.type = type
        self.confidence = confidence
        self.line = line


def find_secrets(text, allow=()):
    findings = []
    for number, line in enumerate(text.splitlines(), 1):
        if _HIGH.search(line):
            findings.append(Finding("telegram-bot-token", HIGH, number))
        elif _MEDIUM.search(line):
            findings.append(Finding("credential", MEDIUM, number))
    return findings
'''
DETECTOR_MODULE = "fakedet.secrets"


class BackupCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="lim-backup-test-"))
        self.home = self.tmp / "home" / ".hermes"
        (self.home / "logs").mkdir(parents=True)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        self.dest = self.tmp / "dest"
        self.dest.mkdir()
        self.vault = self.tmp / "vault"
        self.vault.mkdir()
        self.log = self.home / "logs" / "backup.log"
        fake_dir = self.tmp / "fake"
        fake_dir.mkdir()
        (fake_dir / "fake_hermes.py").write_text(FAKE_HERMES, encoding="utf-8")
        hermes = self.bin / "hermes"
        hermes.write_text("#!/bin/sh\nexec " + shlex.quote(sys.executable) + " "
                          + shlex.quote(str(fake_dir / "fake_hermes.py")) + ' "$@"\n', encoding="utf-8")
        hermes.chmod(0o755)
        self.detector = self.tmp / "detector"                 # the detector "is available", finds nothing by default
        package = self.detector / DETECTOR_MODULE.split(".")[0]
        package.mkdir(parents=True)
        (package / "__init__.py").write_text("", encoding="utf-8")
        (package / "secrets.py").write_text(FAKE_DETECTOR, encoding="utf-8")
        self.env = dict(os.environ)
        self.env["HOME"] = str(self.tmp / "home")
        self.env["HERMES_HOME"] = str(self.home)
        self.env["PATH"] = str(self.bin) + os.pathsep + self.env.get("PATH", "")
        for key in list(self.env):
            if key.startswith("FAKE_") or key in ("GIT_CONFIG_GLOBAL",):
                self.env.pop(key)

    def tearDown(self):
        shutil.rmtree(str(self.tmp), ignore_errors=True)

    # ---- helpers --------------------------------------------------
    def write_home(self, relative, text):
        path = self.home / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def detector_args(self, directory=None):
        return ["--secret-detector", str(directory or self.detector), "--secret-detector-module", DETECTOR_MODULE]

    def run_backup(self, *extra, env_extra=None, mount_check=False, printed=True, detector=True, vault=True):
        cmd = [sys.executable, str(SCRIPT), "--home", str(self.home), "--dest", str(self.dest),
               "--log", str(self.log)]
        if vault:
            cmd.extend(["--vault", str(self.vault)])
        if detector:
            cmd.extend(self.detector_args())
        if not mount_check:
            cmd.append("--no-mount-check")
        if printed:
            cmd.append("--print")                       # stdout under the tests is not a terminal
        cmd.extend(extra)
        env = dict(self.env)
        if env_extra:
            env.update(env_extra)
        return subprocess.run(cmd, capture_output=True, text=True, env=env)

    def log_text(self):
        return self.log.read_text(encoding="utf-8") if self.log.exists() else ""

    def final_line(self, result):
        """The summary line of a run without the time stamp."""
        finals = [line for line in result.stdout.splitlines() if " ok: " in line or "ERROR: " in line]
        return finals[-1][17:] if finals else ""     # without the "YYYY-MM-DD HH:MM " stamp

    def git_env(self):
        env = dict(self.env)
        env["GIT_OPTIONAL_LOCKS"] = "0"
        return env

    def git(self, *args):
        return subprocess.run(("git",) + args, capture_output=True, text=True, env=self.git_env())

    def git_out(self, repo, *args):
        return self.git("--git-dir", str(repo), *args).stdout

    def ls_files(self, repo):
        return [line for line in self.git_out(repo, "ls-files").splitlines() if line]

    def local_generations(self):
        return sorted(p.name for p in (self.home / "state-snapshots").iterdir())

    def full_names(self):
        return sorted(p.name for p in self.dest.iterdir() if p.name.startswith("hermes-full-"))

    def tree_state(self):
        state = {}
        for root in (self.home, self.dest):
            for dirpath, dirnames, filenames in os.walk(str(root)):
                for name in dirnames + filenames:
                    path = Path(dirpath) / name
                    info = path.lstat()
                    state[str(path)] = (info.st_size, info.st_mtime_ns)
        return state

    # ---- disk ---------------------------------------------------------------
    def test_disk_not_mounted_skips_mirror_with_code_0(self):
        missing = self.tmp / "nope" / "DISK"
        result = self.run_backup("--mount-point", str(missing), mount_check=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        text = self.log_text()
        self.assertIn("DISK is not mounted — mirror skipped (local snapshot ", text)
        self.assertIn(" is ready)", text)
        self.assertEqual(len(self.local_generations()), 1)        # the local snapshot is made
        self.assertEqual(list(self.dest.iterdir()), [])           # the mirror was not started
        self.assertNotIn("ERROR", text)

    def test_low_free_space_is_error_before_any_copy(self):
        result = self.run_backup("--min-free-gb", "1000000")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        text = self.log_text()
        self.assertIn("ERROR: dest has ", text)                   # no mount point: the disk is named by --dest
        self.assertIn(", at least ", text)
        self.assertIn(" needed", text)
        self.assertFalse((self.dest / "state-snapshots").exists())
        self.assertFalse((self.dest / "vault.git").exists())

    # ---- snapshot -------------------------------------------------------------
    def test_no_new_snapshot_is_warning_and_error(self):
        (self.vault / "a.md").write_text("a\n", encoding="utf-8")
        first = self.run_backup()
        self.assertEqual(first.returncode, 0, first.stdout + first.stderr)
        (self.vault / "b.md").write_text("b\n", encoding="utf-8")
        result = self.run_backup(env_extra={"FAKE_HERMES_SKIP_SNAPSHOT": "1"})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("WARNING: no new snapshot created (latest ", result.stdout)
        final = self.final_line(result)
        self.assertTrue(final.startswith("ERROR: snapshot: no new snapshot created (latest "), final)
        self.assertIn("; vault: 1 changes, commit ", final)       # the other stages ran
        self.assertIn("; graph: skipped; ", final)
        self.assertNotIn(" ok: ", result.stdout)

    # ---- state snapshots ---------------------------------------------------
    def test_mirror_copies_new_and_changed_and_removes_stale(self):
        stale = self.dest / "state-snapshots" / "20260101-000000"
        stale.mkdir(parents=True)
        (stale / "state.db").write_bytes(b"old")
        (stale / "memory_store.db").write_bytes(b"old")
        (self.dest / "state-snapshots" / "notes.txt").write_text("not a generation", encoding="utf-8")
        (self.dest / "state-snapshots" / "stray").mkdir()
        leftover = self.dest / "state-snapshots" / "20260102-000000.partial"
        leftover.mkdir()
        (leftover / "state.db").write_bytes(b"half")

        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("ok: snapshot ", self.log_text())
        self.assertIn(" verified on dest; vault: ", self.log_text())
        self.assertFalse(stale.exists())                                    # older than 30 days without a pair — removed
        self.assertFalse(leftover.exists())                                 # leftover of an interrupted copy removed
        self.assertIn("removed leftover of an interrupted copy 20260102-000000.partial", result.stdout)
        self.assertTrue((self.dest / "state-snapshots" / "notes.txt").exists())
        self.assertTrue((self.dest / "state-snapshots" / "stray").is_dir())  # junk is untouched
        first = self.local_generations()[0]
        copied = self.dest / "state-snapshots" / first
        self.assertTrue((copied / "state.db").is_file())
        self.assertTrue((copied / "memory_store.db").is_file())
        self.assertIn("state snapshots: copied " + first, self.log_text())
        self.assertEqual(sorted(p.name for p in (self.dest / "state-snapshots").iterdir()),
                         sorted([first, "notes.txt", "stray"]))

        # the copy is damaged — the next run copies it anew, a new generation is added
        (copied / "state.db").write_bytes(b"broken copy")
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.dest / "state-snapshots" / first / "state.db").read_bytes(),
                         (self.home / "state-snapshots" / first / "state.db").read_bytes())
        self.assertEqual(len(self.local_generations()), 2)
        self.assertEqual(sorted(p.name for p in self.dest.joinpath("state-snapshots").glob("2*/")),
                         sorted(p.name for p in self.home.joinpath("state-snapshots").glob("2*/")))
        # the third run: only the new generation is copied, the former ones are not touched
        before = set(self.local_generations())
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        transferred = [line for line in result.stdout.splitlines() if "state snapshots: copied " in line]
        self.assertEqual(len(transferred), 1, result.stdout)
        new_names = set(self.local_generations()) - before
        self.assertEqual(len(new_names), 1)
        self.assertIn(new_names.pop(), transferred[0])
        for old_name in before:
            self.assertNotIn(old_name, transferred[0])
        self.assertFalse(list((self.dest / "state-snapshots").glob("*.partial")))

        # a generation that is no longer local and younger than 30 days — retained on the disk
        shutil.rmtree(str(self.home / "state-snapshots" / first))
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue((self.dest / "state-snapshots" / first).exists(), result.stdout)
        self.assertIn("state snapshots: retained 1 generations on disk that are absent locally", result.stdout)
        self.assertIn("; graph: skipped; ", self.final_line(result))
        # older than the threshold (--keep-absent-days 0) — removed
        result = self.run_backup("--keep-absent-days", "0")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse((self.dest / "state-snapshots" / first).exists(), result.stdout)
        self.assertIn("state snapshots: removed old " + first, result.stdout)

    def test_corrupt_database_copy_is_error(self):
        result = self.run_backup(env_extra={"FAKE_HERMES_CORRUPT_DB": "1"})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("ERROR: state snapshots: ", self.log_text())
        self.assertIn("/state.db", self.log_text())
        self.assertNotIn("\nok: ", "\n" + self.log_text())

    def test_logically_corrupt_database_copy_is_error(self):
        # the database opens (the header is intact), but quick_check ≠ ok — an error too
        result = self.run_backup(env_extra={"FAKE_HERMES_CORRUPT_FREELIST": "1"})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("ERROR: state snapshots: copy ", result.stdout)
        self.assertIn("/state.db failed quick_check: ", result.stdout)
        self.assertNotIn(" ok: ", result.stdout)

    # ---- vault ----------------------------------------------------------
    def test_vault_first_run_commits_all_and_honors_excludes(self):
        (self.vault / "a.md").write_text("first\n", encoding="utf-8")
        (self.vault / "b.md").write_text("second\n", encoding="utf-8")
        (self.vault / ".DS_Store").write_text("junk", encoding="utf-8")
        (self.vault / ".obsidian").mkdir()
        (self.vault / ".obsidian" / "app.json").write_text("{}", encoding="utf-8")
        (self.vault / ".obsidian" / "workspace.json").write_text("{}", encoding="utf-8")
        (self.vault / ".obsidian" / "workspace-mobile.json").write_text("{}", encoding="utf-8")
        (self.vault / ".obsidian" / "cache").mkdir()
        (self.vault / ".obsidian" / "cache" / "data").write_text("x", encoding="utf-8")
        (self.vault / "note.tmp").write_text("tmp", encoding="utf-8")
        (self.vault / "sub").mkdir()
        (self.vault / "sub" / "note.tmp").write_text("tmp", encoding="utf-8")
        (self.vault / ".trash").mkdir()
        (self.vault / ".trash" / "old.md").write_text("old", encoding="utf-8")
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("vault: 3 changes, commit ", self.log_text())
        repo = self.dest / "vault.git"
        self.assertEqual(sorted(self.ls_files(repo)), [".obsidian/app.json", "a.md", "b.md"])
        self.assertEqual(self.git_out(repo, "config", "--get", "core.autocrlf").strip(), "false")
        self.assertEqual(self.git_out(repo, "config", "--get", "core.quotepath").strip(), "false")
        self.assertEqual(self.git_out(repo, "config", "--get", "user.name").strip(), "lim-backup")
        self.assertEqual(self.git_out(repo, "config", "--get", "user.email").strip(), "lim-backup@local")
        self.assertEqual(self.git_out(repo, "config", "--get", "gc.auto").strip(), "0")
        self.assertEqual(self.git_out(self.dest / "hermes-code.git", "config", "--get", "gc.auto").strip(), "0")
        self.assertIn(".trash/", (repo / "info" / "exclude").read_text(encoding="utf-8"))
        # the second run — no changes, the history does not grow
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("vault: no changes", result.stdout)
        self.assertEqual(self.git_out(repo, "rev-list", "--count", "HEAD").strip(), "1")
        self.assertEqual(self.git_out(repo, "fsck", "--connectivity-only").strip(), "")
        # a file that became excluded leaves the index
        (self.vault / "a.md").unlink()
        (self.vault / "a.md.tmp").write_text("renamed\n", encoding="utf-8")
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(sorted(self.ls_files(repo)), [".obsidian/app.json", "b.md"])

    def test_vault_not_configured_is_skipped(self):
        result = self.run_backup(vault=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("vault: not configured — skipped", result.stdout)
        self.assertIn("; vault: skipped; ", self.final_line(result))
        self.assertFalse((self.dest / "vault.git").exists())

    def test_vault_change_creates_commit_and_keeps_both_versions(self):
        (self.vault / "a.md").write_text("version one\n", encoding="utf-8")
        (self.vault / "b.md").write_text("b\n", encoding="utf-8")
        self.run_backup()
        (self.vault / "a.md").write_text("version two\n", encoding="utf-8")
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("vault: 1 changes, commit ", result.stdout)
        repo = self.dest / "vault.git"
        self.assertEqual(self.git_out(repo, "rev-list", "--count", "HEAD").strip(), "2")
        self.assertEqual(self.git_out(repo, "show", "HEAD~1:a.md"), "version one\n")
        self.assertEqual(self.git_out(repo, "show", "HEAD:a.md"), "version two\n")
        self.assertIn("files changed: 1", self.git_out(repo, "log", "-1", "--format=%s"))
        # a deletion and an addition count as changes
        (self.vault / "b.md").unlink()
        (self.vault / "c.md").write_text("c\n", encoding="utf-8")
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("vault: 2 changes, commit ", result.stdout)
        self.assertEqual(sorted(self.ls_files(repo)), ["a.md", "c.md"])

    def test_vault_ignores_own_gitignore_global_excludes_and_keeps_nested_repo_files(self):
        # the vault's .gitignore and the user's global excludes do not affect the backup
        (self.vault / "a.md").write_text("a\n", encoding="utf-8")
        (self.vault / "private").mkdir()
        (self.vault / "private" / "note.md").write_text("personal\n", encoding="utf-8")
        (self.vault / ".gitignore").write_text("private/\n*.md\n", encoding="utf-8")
        global_config = self.tmp / "gitconfig"
        global_excludes = self.tmp / "global-excludes"
        global_excludes.write_text("a.md\n", encoding="utf-8")
        global_config.write_text("[core]\n\texcludesFile = " + str(global_excludes) + "\n", encoding="utf-8")
        # a nested repository and the vault's own .git: the files are indexed, .git is not
        nested = self.vault / "sub"
        nested.mkdir()
        (nested / "b.md").write_text("b\n", encoding="utf-8")
        self.git("init", "-q", str(nested)).check_returncode()
        self.git("-C", str(nested), "add", "b.md").check_returncode()
        self.git("-C", str(nested), "-c", "user.name=t", "-c", "user.email=t@t",
                 "commit", "-q", "-m", "init").check_returncode()
        (self.vault / ".git").mkdir()
        (self.vault / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        result = self.run_backup(env_extra={"GIT_CONFIG_GLOBAL": str(global_config)})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        files = sorted(self.ls_files(self.dest / "vault.git"))
        self.assertEqual(files, [".gitignore", "a.md", "private/note.md", "sub/b.md"])
        self.assertNotIn("160000", self.git_out(self.dest / "vault.git", "ls-files", "-s"))
        self.assertEqual((self.vault / ".git" / "HEAD").read_text(), "ref: refs/heads/main\n")

    # ---- Hermes code and settings --------------------------------------------
    def test_hermes_code_whitelist_and_secrets_never_in_index_or_history(self):
        def write(relative, text):
            path = self.home / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")

        # the white list
        write("plugins/x/plugin.yaml", "name: x\n")
        write("plugins/x/code.py", "print('x')\n")
        write("plugins/x/__pycache__/code.pyc", "pyc")
        write("skills/s/SKILL.md", "# skill\n")
        write("skills/.hub/index-cache/hermes-index.json", "{}")
        write("scripts/sample/sample.py", "# code\n")
        write("memories/MEMORY.md", "memory\n")
        write("SOUL.md", "soul\n")
        write("config.yaml", "debug: false\n")
        write("profiles/p2/config.yaml", "p2\n")
        write("lim-graph/reviewed.json", "{}")
        write("lim-graph/graph.db", "sqlite")
        write("lim-graph/baseline/a.json", "{}")
        # secrets — at different levels
        write(".env", "TOKEN=1\n")
        write(".env.bak-20261212", "TOKEN=1\n")
        write("auth.json", "{}\n")
        write("plugins/x/.env", "TOKEN=1\n")
        write("plugins/x/.env.local", "TOKEN=1\n")
        write("plugins/x/auth.json", "{}\n")
        write("plugins/x/server.pem", "key")
        write("plugins/x/id.key", "key")
        write("plugins/x/.git-credentials", "placeholder-secret")   # a git credential
        write("plugins/x/.netrc", "machine example.com\n")
        write("plugins/x/id_ed25519", "key")
        write("plugins/x/id_rsa_backup", "key")
        write("plugins/x/cert.p12", "pkcs12")
        write("plugins/x/site.pfx", "pfx")
        write("plugins/x/db.kdbx", "kdbx")
        # outside the white list
        write("state.db", "sqlite")
        write("tools/python-3.9/bin/python3.9", "#!/bin/sh\n")
        write("cache/junk", "x")
        write("hermes-agent/README.md", "x")
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("code: ", self.log_text())
        repo = self.dest / "hermes-code.git"
        files = set(self.ls_files(repo))
        expected = {"plugins/x/plugin.yaml", "plugins/x/code.py", "skills/s/SKILL.md",
                    "scripts/sample/sample.py", "memories/MEMORY.md", "SOUL.md",
                    "config.yaml", "profiles/p2/config.yaml", "lim-graph/reviewed.json",
                    "nested-repos.txt", "secrets-skipped.txt"}
        self.assertEqual(files, expected, files ^ expected)
        forbidden = {".env", ".env.bak-20261212", "auth.json", "plugins/x/.env", "plugins/x/.env.local",
                     "plugins/x/auth.json", "plugins/x/server.pem", "plugins/x/id.key",
                     "plugins/x/.git-credentials", "plugins/x/.env.production",
                     "plugins/x/.netrc", "plugins/x/id_ed25519", "plugins/x/id_rsa_backup",
                     "plugins/x/cert.p12", "plugins/x/site.pfx", "plugins/x/db.kdbx",
                     "skills/.hub/index-cache/hermes-index.json",
                     "state.db", "lim-graph/graph.db", "lim-graph/baseline/a.json",
                     "plugins/x/__pycache__/code.pyc", "tools/python-3.9/bin/python3.9",
                     "cache/junk", "hermes-agent/README.md"}
        self.assertFalse(files & forbidden, files & forbidden)
        self.assertIn("/skills/.hub/index-cache/", (repo / "info" / "exclude").read_text(encoding="utf-8"))
        # the second commit: one file changed, a secret added — no secrets in any revision of the history
        write("memories/MEMORY.md", "memory 2\n")
        write("plugins/x/.env.production", "TOKEN=1\n")
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("code: 1 changes, commit ", result.stdout)
        revisions = self.git_out(repo, "rev-list", "--all").split()
        self.assertEqual(len(revisions), 2)
        for revision in revisions:
            tree = set(self.git_out(repo, "ls-tree", "-r", "--name-only", revision).splitlines())
            self.assertFalse(tree & forbidden, (revision, tree & forbidden))
            self.assertIn("nested-repos.txt", tree)
        self.assertNotIn("160000", self.git_out(repo, "ls-files", "-s"))
        self.assertEqual(self.git_out(repo, "show", "HEAD:memories/MEMORY.md"), "memory 2\n")

    def test_hermes_code_nested_repo_files_indexed_and_provenance_recorded(self):
        holo = self.home / "plugins" / "holo"
        holo.mkdir(parents=True)
        (holo / "a.py").write_text("print('holo')\n", encoding="utf-8")
        self.git("init", "-q", str(holo)).check_returncode()
        self.git("-C", str(holo), "add", "a.py").check_returncode()
        self.git("-C", str(holo), "-c", "user.name=t", "-c", "user.email=t@t",
                 "commit", "-q", "-m", "init").check_returncode()
        self.git("-C", str(holo), "remote", "add", "origin", "https://example.com/holo.git").check_returncode()
        (holo / "a.py").write_text("print('holo, changed, not committed')\n", encoding="utf-8")
        (holo / "dirty.txt").write_text("uncommitted\n", encoding="utf-8")
        # a second nested repository without origin and without commits
        bare = self.home / "skills" / "nested"
        bare.mkdir(parents=True)
        (bare / "b.md").write_text("b\n", encoding="utf-8")
        self.git("init", "-q", str(bare)).check_returncode()
        (self.home / "memories").mkdir()
        (self.home / "memories" / "MEMORY.md").write_text("memory\n", encoding="utf-8")
        # a directory symlink inside the white list: no content, named in the report
        target = self.tmp / "linked-target"
        target.mkdir()
        (target / "hidden.md").write_text("hidden\n", encoding="utf-8")
        (self.home / "memories" / "linked").symlink_to(target, target_is_directory=True)
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        repo = self.dest / "hermes-code.git"
        files = set(self.ls_files(repo))
        # files of nested repositories — regular index files (uncommitted ones included), .git itself — not
        self.assertEqual(files, {"nested-repos.txt", "secrets-skipped.txt", "memories/MEMORY.md",
                                 "plugins/holo/a.py", "plugins/holo/dirty.txt", "skills/nested/b.md"}, files)
        self.assertNotIn("160000", self.git_out(repo, "ls-files", "-s"))
        tree = self.git_out(repo, "ls-tree", "-r", "--name-only", "HEAD")
        for name in ("plugins/holo/a.py", "plugins/holo/dirty.txt"):
            self.assertIn(name, tree)
        self.assertNotIn(".git/", tree)
        self.assertEqual(self.git_out(repo, "show", "HEAD:plugins/holo/a.py"),
                         "print('holo, changed, not committed')\n")
        # provenance — in nested-repos.txt: path, origin, commit, uncommitted-changes flag
        report = self.git_out(repo, "show", "HEAD:nested-repos.txt")
        self.assertIn("their files are indexed as regular ones, the .git directory itself is not included", report)
        head = self.git("-C", str(holo), "rev-parse", "HEAD").stdout.strip()
        self.assertIn("plugins/holo\thttps://example.com/holo.git\t" + head + "\tyes", report)
        self.assertIn("skills/nested\t-\t-\tyes", report)
        self.assertIn("# directory symlinks (content not included)\nmemories/linked -> " + str(target), report)
        # nothing changed in the nested repository (read only)
        self.assertEqual(self.git("-C", str(holo), "status", "--porcelain").stdout.splitlines(),
                         [" M a.py", "?? dirty.txt"])
        # the changes in the nested repository are committed — the files are the same, only the provenance report changes
        self.git("-C", str(holo), "add", "-A").check_returncode()
        self.git("-C", str(holo), "-c", "user.name=t", "-c", "user.email=t@t",
                 "commit", "-q", "-m", "second").check_returncode()
        new_head = self.git("-C", str(holo), "rev-parse", "HEAD").stdout.strip()
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("code: 1 changes, commit ", result.stdout)
        self.assertIn("plugins/holo\thttps://example.com/holo.git\t" + new_head + "\tno",
                      self.git_out(repo, "show", "HEAD:nested-repos.txt"))

    def test_hermes_code_high_confidence_secret_skipped_medium_kept_unscanned_skipped(self):
        x = self.home / "plugins" / "x"
        x.mkdir(parents=True)
        leak = "1234567" + "890:" + "A" * 35            # the token form, assembled from parts
        line = "TOKEN = '" + leak + "'\n"
        (x / "leak.py").write_text(line, encoding="utf-8")
        (x / "docs.md").write_text("pass" + "word=Example" + "Value12345\n", encoding="utf-8")   # medium
        (x / "clean.py").write_text("print('ok')\n", encoding="utf-8")
        (x / "big.py").write_text("# padding\n" * 450000 + line, encoding="utf-8")  # > 4 MB, text
        (x / "nul.md").write_bytes(b"# notes\x00\n" + line.encode("utf-8"))           # NUL in the first 8 KB, under 4 MB
        (x / "utf16.md").write_bytes(line.encode("utf-16"))                           # UTF-16 with BOM
        (x / "utf16be.md").write_text("", encoding="utf-16")                           # empty after decoding
        (x / "image.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 256 + b"IEND")  # a real binary
        self.assertGreater((x / "big.py").stat().st_size, 4 * 1024 * 1024)
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("secret detector unavailable", result.stdout)
        repo = self.dest / "hermes-code.git"
        files = set(self.ls_files(repo))
        self.assertIn("plugins/x/docs.md", files)
        self.assertIn("plugins/x/clean.py", files)
        self.assertIn("plugins/x/image.png", files)              # a binary without findings is indexed
        self.assertIn("secrets-skipped.txt", files)
        for skipped in ("leak.py", "big.py", "nul.md", "utf16.md", "utf16be.md"):
            self.assertNotIn("plugins/x/" + skipped, files, skipped)
        report = self.git_out(repo, "show", "HEAD:secrets-skipped.txt")
        self.assertIn("plugins/x/leak.py\ttelegram-bot-token (line 1)", report)
        self.assertIn("plugins/x/nul.md\ttelegram-bot-token (line 2)", report)       # latin-1
        self.assertIn("plugins/x/utf16.md\ttelegram-bot-token (line 1)", report)     # decoded as UTF-16
        self.assertRegex(report, r"plugins/x/big\.py\tunscanned: larger than 4 MB \(\d+ B\)")
        self.assertIn("plugins/x/utf16be.md\tunscanned: empty after UTF-16 decoding", report)
        self.assertNotIn(leak, report)
        self.assertNotIn(leak, result.stdout + result.stderr)
        self.assertIn("code: files skipped with secrets: 5\n", result.stdout)
        for revision in self.git_out(repo, "rev-list", "--all").split():
            tree = self.git_out(repo, "ls-tree", "-r", "--name-only", revision)
            for name in ("leak.py", "big.py", "nul.md", "utf16.md", "utf16be.md"):
                self.assertNotIn("plugins/x/" + name, tree)
        # a changed file with a secret stays excluded in the second commit too
        (x / "leak.py").write_text("# " + leak + "\n", encoding="utf-8")
        (x / "clean.py").write_text("print('ok2')\n", encoding="utf-8")
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("code: 1 changes, commit ", result.stdout)
        self.assertNotIn("plugins/x/leak.py", set(self.ls_files(repo)))

    def test_hermes_code_detector_unavailable_fails_closed(self):
        self.write_home("plugins/x/code.py", "print('x')\n")
        self.write_home("plugins/x/leak.py", "print('x')\n")
        (self.vault / "a.md").write_text("a\n", encoding="utf-8")
        result = self.run_backup(detector=False)                # the detector is not configured at all
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("WARNING: secret detector unavailable (not configured", result.stdout)
        self.assertIn("ERROR: code: secret detector unavailable — code repository not updated", result.stdout)
        self.assertTrue(self.final_line(result).startswith(
            "ERROR: code: secret detector unavailable — code repository not updated; "))
        self.assertIn("; vault: 1 changes, commit ", result.stdout)       # the vault stage ran
        self.assertIn("; code: not updated; ", result.stdout)
        self.assertFalse((self.dest / "hermes-code.git").exists())              # the first commit is not made
        self.assertTrue((self.dest / "vault.git").is_dir())
        self.assertFalse((self.dest / "graph.db").exists())                   # there is no graph in the home
        self.assertNotIn(" ok: ", result.stdout)

    def test_hermes_code_detector_missing_directory_fails_closed(self):
        result = self.run_backup(*self.detector_args(self.tmp / "missing"), detector=False)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("WARNING: secret detector unavailable (no such directory " + str(self.tmp / "missing"),
                      result.stdout)
        self.assertIn("; code: not updated; ", result.stdout)
        self.assertFalse((self.dest / "hermes-code.git").exists())
        self.assertTrue((self.dest / "vault.git").is_dir())

    def test_mirror_invalid_and_future_dated_generations(self):
        (self.vault / "a.md").write_text("a\n", encoding="utf-8")
        snapshots = self.dest / "state-snapshots"
        for name in ("20261301-000000", "20991231-235959"):         # month 13; a name from the future
            snapshots.mkdir(parents=True, exist_ok=True)
            (snapshots / name).mkdir()
            (snapshots / name / "state.db").write_bytes(b"x")
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse((snapshots / "20261301-000000").exists())          # impossible date — like an absent one
        self.assertIn("WARNING: directory with an impossible date removed: 20261301-000000", result.stdout)
        self.assertTrue((snapshots / "20991231-235959").is_dir())           # from the future — under the threshold, retained
        self.assertIn("state snapshots: retained 1 generations on disk that are absent locally", result.stdout)
        self.assertIn(" ok: ", result.stdout)

    def test_hermes_code_top_level_dir_symlink_is_listed_not_indexed(self):
        real = self.home / "mem-real"
        real.mkdir()
        (real / "MEMORY.md").write_text("# memory through a symlink\n", encoding="utf-8")
        (self.home / "memories").symlink_to("mem-real", target_is_directory=True)
        self.write_home("plugins/x/a.py", "print(1)\n")
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        repo = self.dest / "hermes-code.git"
        files = set(self.ls_files(repo))
        self.assertIn("plugins/x/a.py", files)
        self.assertFalse([name for name in files if name.startswith("memories")], files)
        self.assertIn("# directory symlinks (content not included)\nmemories -> mem-real\n",
                      self.git_out(repo, "show", "HEAD:nested-repos.txt"))
        self.assertIn(" ok: ", result.stdout)

    # --- git checks ------------------------------------------------------------
    def post_commit_hook(self, repo, body):
        hook = repo / "hooks" / "post-commit"
        hook.write_text("#!/bin/sh\nR=" + shlex.quote(str(repo)) + "\n" + body, encoding="utf-8")
        hook.chmod(0o755)
        return hook

    def test_commit_check_rejects_head_not_on_previous_commit(self):
        (self.vault / "a.md").write_text("one\n", encoding="utf-8")
        self.assertEqual(self.run_backup().returncode, 0)
        repo = self.dest / "vault.git"
        # a post-commit hook replaces HEAD with a parentless commit: the "HEAD~1 == former HEAD" check must catch it
        self.post_commit_hook(repo, 'T=$(git --git-dir="$R" write-tree)\n'
                                    'C=$(git --git-dir="$R" commit-tree "$T" -m orphan)\n'
                                    'git --git-dir="$R" update-ref HEAD "$C"\n')
        (self.vault / "a.md").write_text("two\n", encoding="utf-8")
        result = self.run_backup()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("ERROR: vault: HEAD after the commit does not sit on the previous commit", result.stdout)
        self.assertNotIn(" ok: ", result.stdout)

    def test_commit_check_runs_fsck(self):
        (self.vault / "a.md").write_text("one\n", encoding="utf-8")
        self.assertEqual(self.run_backup().returncode, 0)
        repo = self.dest / "vault.git"
        # a post-commit hook deletes the blob of the new file: fsck --connectivity-only must see it
        self.post_commit_hook(repo, 'B=$(git --git-dir="$R" rev-parse HEAD:a.md)\n'
                                    'P=$(printf "%s" "$B" | cut -c1-2)\n'
                                    'S=$(printf "%s" "$B" | cut -c3-)\n'
                                    'rm -f "$R/objects/$P/$S"\n')
        (self.vault / "a.md").write_text("two\n", encoding="utf-8")
        result = self.run_backup()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("ERROR: vault: git fsck --connectivity-only returned code ", result.stdout)
        self.assertNotIn(" ok: ", result.stdout)

    def test_full_fsck_monthly_when_archive_is_due(self):
        (self.vault / "a.md").write_text("one\n", encoding="utf-8")
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("vault: full git fsck (monthly) — no errors", result.stdout)
        self.assertIn("code: full git fsck (monthly) — no errors", result.stdout)
        # on an ordinary day (the month already has an archive) the full fsck does not run
        (self.vault / "b.md").write_text("b\n", encoding="utf-8")
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("full git fsck", result.stdout)
        # the full archive day without changes in the repositories — the full fsck still runs
        for archive in self.full_names():
            (self.dest / archive).unlink()
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("vault: no changes", result.stdout)
        self.assertIn("code: no changes", result.stdout)
        self.assertIn("vault: full git fsck (monthly) — no errors", result.stdout)
        self.assertIn("code: full git fsck (monthly) — no errors", result.stdout)
        self.assertIn(" ok: ", result.stdout)
        result = self.run_backup("--dry-run")
        self.assertNotIn("full archive day", result.stdout)

    def test_full_fsck_monthly_catches_corrupt_blob_without_commit(self):
        (self.vault / "a.md").write_text("one\n", encoding="utf-8")
        self.assertEqual(self.run_backup().returncode, 0)
        repo = self.dest / "vault.git"
        blob = [line.split()[1] for line in self.git_out(repo, "ls-files", "-s").splitlines()
                if line.endswith("a.md")][0]
        os.chmod(str(repo / "objects" / blob[:2] / blob[2:]), 0o644)
        with open(str(repo / "objects" / blob[:2] / blob[2:]), "r+b") as handle:
            handle.truncate(10)                                    # a corrupted blob on disk
        for archive in self.full_names():
            (self.dest / archive).unlink()                         # "the next month has come"
        result = self.run_backup()                                 # no commit — only the archive of the day
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("ERROR: full fsck: full git fsck (monthly) returned code ", result.stdout)
        self.assertNotIn(" ok: ", result.stdout)

    def test_gitlink_in_index_is_rejected(self):
        spec = importlib.util.spec_from_file_location("lim_backup_under_test", str(SCRIPT))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        backup = module.Backup(module.parse_args(["--home", str(self.home), "--dest", str(self.dest),
                                                  "--no-mount-check"]))
        repo = self.dest / "vault.git"
        self.git("init", "-q", "--bare", str(repo)).check_returncode()
        # a gitlink — a link to a commit of another repository; the index needs only a 40-digit hash,
        # take a commit over the empty tree (4b825dc6… — git's built-in empty tree)
        commit = subprocess.run(("git", "--git-dir", str(repo), "commit-tree", "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
                                 "-m", "x"), capture_output=True, text=True, env=self.git_env())
        self.assertEqual(commit.returncode, 0, commit.stderr)
        self.git("--git-dir", str(repo), "update-index", "--add", "--cacheinfo",
                 "160000," + commit.stdout.strip() + ",plugins/linked").check_returncode()
        with self.assertRaises(module.BackupError) as caught:
            backup.assert_no_gitlink(backup.git_cmd(repo, self.vault))
        self.assertIn("the index got a nested-repository link without content: plugins/linked",
                      str(caught.exception))
        # a clean index passes
        self.git("--git-dir", str(repo), "--work-tree", str(self.vault),
                 "update-index", "--force-remove", "plugins/linked").check_returncode()
        backup.assert_no_gitlink(backup.git_cmd(repo, self.vault))

    # --- lock ------------------------------------------------------------------
    def test_lock_refuses_second_run_and_replaces_stale(self):
        (self.vault / "a.md").write_text("a\n", encoding="utf-8")
        lock = self.home / "logs" / ".backup.lock"
        lock.write_text("424242\n2026-12-13 04:00:00\n", encoding="utf-8")
        result = self.run_backup()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("already running (pid 424242)", result.stdout)
        self.assertTrue(lock.exists())                            # someone else's lock is not removed
        self.assertEqual(lock.read_text(encoding="utf-8").split()[0], "424242")
        self.assertFalse((self.home / "state-snapshots").exists())
        self.assertEqual(list(self.dest.iterdir()), [])
        # a stale lock — a leftover of a crashed run: overwritten and removed at the end
        stale = time.time() - 7 * 3600
        os.utime(str(lock), (stale, stale))
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("leftover of a crashed run", result.stdout)
        self.assertFalse(lock.exists())
        # an ordinary run releases the lock even when a stage fails
        lock.write_text("1\n\n", encoding="utf-8")
        os.utime(str(lock), (stale, stale))
        result = self.run_backup("--min-free-gb", "1000000")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertFalse(lock.exists())
        # dry-run and --check-access take no lock
        self.run_backup("--dry-run")
        self.run_backup("--check-access")
        self.assertFalse(lock.exists())

    # --- full archive --------------------------------------------------------
    def test_full_archive_monthly_and_keeps_two_newest(self):
        for name in ("hermes-full-20250101-0000.zip", "hermes-full-20250201-0000.zip",
                     "hermes-full-20250101-manual.zip", "other-backup.zip"):
            (self.dest / name).write_bytes(b"old")
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        names = self.full_names()
        self.assertEqual(len(names), 3, names)
        self.assertNotIn("hermes-full-20250101-0000.zip", names)             # older than two — removed
        self.assertIn("hermes-full-20250201-0000.zip", names)
        self.assertIn("hermes-full-20250101-manual.zip", names)               # not by pattern — intact
        self.assertTrue((self.dest / "other-backup.zip").exists())
        created = [n for n in names if n not in ("hermes-full-20250201-0000.zip", "hermes-full-20250101-manual.zip")]
        self.assertEqual(len(created), 1)
        self.assertTrue(zipfile.is_zipfile(str(self.dest / created[0])))
        self.assertEqual(sorted(p.name for p in self.dest.glob(".hermes-full-*")), [])   # no temporaries left
        self.assertIn("full archive: created and verified " + created[0], self.log_text())
        self.assertIn("; full archive: " + created[0] + "; used ", self.log_text())
        # the same calendar month — the archive is not recreated (the existing one is verified)
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("already has one (" + created[0] + ", check ok)", result.stdout)
        self.assertEqual(len(self.full_names()), 3)

    def test_partial_full_archive_is_removed_and_month_stays_open(self):
        result = self.run_backup(env_extra={"FAKE_HERMES_ARCHIVE": "partial"})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("ERROR: full archive: ", result.stdout)
        self.assertEqual(self.full_names(), [])
        self.assertEqual(sorted(p.name for p in self.dest.glob(".hermes-full-*")), [])
        # the next run of the same month creates the archive instead of saying "already has one"
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("already has one", result.stdout)
        self.assertEqual(len(self.full_names()), 1)
        self.assertTrue(zipfile.is_zipfile(str(self.dest / self.full_names()[0])))
        self.assertIn(" ok: ", result.stdout)

    def test_bad_crc_full_archive_removed_and_error(self):
        result = self.run_backup(env_extra={"FAKE_HERMES_ARCHIVE": "badcrc"})
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("ERROR: full archive: ", result.stdout)
        self.assertIn("failed the check and was removed", result.stdout)
        self.assertEqual(self.full_names(), [])
        self.assertEqual(sorted(p.name for p in self.dest.glob(".hermes-full-*")), [])

    def test_bad_existing_monthly_archive_is_replaced(self):
        month = time.strftime("%Y%m")
        bad = self.dest / f"hermes-full-{month}01-0000.zip"
        bad.write_bytes(b"not a zip")
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(bad.exists())
        names = self.full_names()
        self.assertEqual(len(names), 1)
        self.assertTrue(zipfile.is_zipfile(str(self.dest / names[0])))
        self.assertIn("fails the check — removed and created anew", result.stdout)
        self.assertIn(" ok: ", result.stdout)
        # a leftover of a killed run (a temporary name) is removed
        leftover = self.dest / ".hermes-full-20260101-0000.zip.tmp"
        leftover.write_bytes(b"half")
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(leftover.exists())
        self.assertIn("full archive: removed leftover .hermes-full-20260101-0000.zip.tmp", result.stdout)

    # --- dry-run ---------------------------------------------------------------
    def test_dry_run_writes_nothing(self):
        result = self.run_backup("--dry-run", printed=False)      # dry-run always prints
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("[dry-run] snapshot: would run ", result.stdout)
        self.assertIn(" backup --quick", result.stdout)
        self.assertIn("[dry-run] code: repository ", result.stdout)
        self.assertFalse((self.home / "state-snapshots").exists())
        self.assertEqual(list(self.dest.iterdir()), [])
        self.assertFalse(self.log.exists())
        # after a real run dry-run does not change a byte
        self.run_backup()
        before = self.tree_state()
        result = self.run_backup("--dry-run", printed=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("[dry-run] summary: snapshot ", result.stdout)
        self.assertIn("; graph: skipped; ", result.stdout)
        self.assertEqual(self.tree_state(), before)

    def test_stdout_is_silent_without_print(self):
        (self.vault / "a.md").write_text("a\n", encoding="utf-8")
        result = self.run_backup(printed=False)                   # stdout is not a terminal, no --print
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn(" ok: ", self.log_text())                   # the log is written
        result = self.run_backup("--check-access", printed=False)  # check-access always prints
        self.assertIn("result: code 0", result.stdout)

    # --- graph ------------------------------------------------------------------
    def test_graph_copy_verified(self):
        (self.home / "lim-graph").mkdir()
        (self.home / "lim-graph" / "graph.db").write_bytes(b"graph-bytes")
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.dest / "graph.db").read_bytes(), b"graph-bytes")
        self.assertFalse((self.dest / "graph.db.tmp").exists())
        self.assertIn("; graph: updated; ", self.final_line(result))

    def test_graph_db_location_is_configurable(self):
        (self.home / "data").mkdir()
        (self.home / "data" / "associations.db").write_bytes(b"other-bytes")
        result = self.run_backup("--graph-db", "data/associations.db")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.dest / "graph.db").read_bytes(), b"other-bytes")
        self.assertIn("; graph: updated; ", self.final_line(result))

    # --- integrity -----------------------------------------------------------------
    def fake_integrity(self, mode):
        script = self.tmp / "integrity.py"
        script.write_text(FAKE_INTEGRITY, encoding="utf-8")
        return ["--integrity-script", str(script)], {"FAKE_INTEGRITY_MODE": str(mode)}

    def test_integrity_mismatch_is_warning_not_error(self):
        extra, env_extra = self.fake_integrity(1)
        result = self.run_backup(*extra, env_extra=env_extra)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        integrity_log = (self.home / "logs" / "integrity.log").read_text(encoding="utf-8")
        self.assertIn(" MISMATCH:\n", integrity_log)
        self.assertIn("fake integrity: check done", integrity_log)
        self.assertIn("WARNING: integrity check found mismatches — see ", self.log_text())
        self.assertFalse((self.home / "logs" / ".integrity-nomanifest").exists())

    def test_integrity_no_manifest_flag_written_once(self):
        extra, env_extra = self.fake_integrity(2)
        result = self.run_backup(*extra, env_extra=env_extra)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        integrity_log = self.home / "logs" / "integrity.log"
        first = integrity_log.read_text(encoding="utf-8")
        self.assertIn("no integrity manifest — take one with: python3 ", first)
        self.assertEqual(len(first.strip().splitlines()), 1)
        self.assertTrue((self.home / "logs" / ".integrity-nomanifest").is_file())
        self.assertNotIn("integrity", self.log_text())
        self.run_backup(*extra, env_extra=env_extra)
        self.assertEqual(integrity_log.read_text(encoding="utf-8"), first)
        # code 0 — writes nothing
        extra, env_extra = self.fake_integrity(0)
        self.run_backup(*extra, env_extra=env_extra)
        self.assertEqual(integrity_log.read_text(encoding="utf-8"), first)

    def test_integrity_not_configured_is_skipped_with_a_log_line(self):
        result = self.run_backup()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("integrity: script not configured (--integrity-script) — skipped", result.stdout)
        self.assertFalse((self.home / "logs" / "integrity.log").exists())
        self.assertIn(" ok: ", result.stdout)

    # --- configuration file ----------------------------------------------------------
    def write_config(self, **values):
        path = self.tmp / "backup.json"
        path.write_text(json.dumps(values), encoding="utf-8")
        return path

    def run_with_config(self, config, *extra):
        cmd = [sys.executable, str(SCRIPT), "--home", str(self.home), "--config", str(config), "--print"] + list(extra)
        return subprocess.run(cmd, capture_output=True, text=True, env=dict(self.env))

    def test_config_file_supplies_options_and_command_line_wins(self):
        (self.vault / "a.md").write_text("a\n", encoding="utf-8")
        config = self.write_config(dest=str(self.dest), no_mount_check=True, vault=str(self.vault),
                                   log=str(self.log), min_free_gb=1,
                                   secret_detector=str(self.detector), secret_detector_module=DETECTOR_MODULE)
        # an explicit command-line value wins over the file
        other = self.tmp / "other-dest"
        result = self.run_with_config(config, "--dest", str(other))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue((other / "state-snapshots").is_dir())
        self.assertEqual(list(self.dest.iterdir()), [])
        self.assertIn(" ok: ", result.stdout)
        # the file alone supplies everything
        result = self.run_with_config(config)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue((self.dest / "state-snapshots").is_dir())
        self.assertTrue(self.log.is_file())

    def test_missing_required_options_are_usage_error(self):
        base = [sys.executable, str(SCRIPT), "--home", str(self.home)]
        result = subprocess.run(base, capture_output=True, text=True, env=dict(self.env))
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("--dest is required", result.stderr)
        result = subprocess.run(base + ["--dest", str(self.dest)], capture_output=True, text=True, env=dict(self.env))
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("--mount-point is required", result.stderr)
        result = subprocess.run(base + ["--dest", str(self.dest), "--no-mount-check",
                                        "--secret-detector", str(self.detector)],
                                capture_output=True, text=True, env=dict(self.env))
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("--secret-detector and --secret-detector-module must be given together", result.stderr)
        self.assertFalse((self.home / "logs" / ".backup.lock").exists())

    def test_config_file_errors_are_usage_error(self):
        result = self.run_with_config(self.write_config(dest=str(self.dest), bogus=1))
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("unknown keys in config file", result.stderr)
        self.assertIn("bogus", result.stderr)
        result = self.run_with_config(self.write_config(dest="relative/path", no_mount_check="yes"))
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("no_mount_check", result.stderr)
        self.assertIn("expected true or false", result.stderr)
        result = self.run_with_config(self.tmp / "missing.json")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("cannot read config file", result.stderr)

    # --- --check-access ------------------------------------------------------------
    def test_check_access_reports_and_exit_codes(self):
        (self.vault / "README.md").write_text("# notes vault\n", encoding="utf-8")
        result = self.run_backup("--check-access")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        text = self.log_text()
        self.assertRegex(text, r"interpreter: \S*python3(\.\d+)?\n")
        self.assertRegex(text, r"process: pid \d+, uid \d+, parent pid \d+")
        self.assertIn("vault, read (", text)
        self.assertIn("): OK — " + str(self.vault / "README.md"), text)
        self.assertIn("disk, write and read (" + str(self.dest), text)
        self.assertIn(".tcc-probe-", text)
        self.assertIn("result: code 0", text)
        self.assertEqual(list(self.dest.glob(".tcc-probe-*")), [])
        self.assertFalse((self.home / "state-snapshots").exists())     # no snapshot was made
        self.assertNotIn("WARNING", text)                             # integrity did not run
        # the vault is inaccessible — code 1
        result = self.run_backup("--check-access", "--vault", str(self.tmp / "missing"))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("DENIED: FileNotFoundError (errno 2", result.stdout)
        self.assertIn("result: code 1", result.stdout)
        # the disk is not mounted — code 2, no write probe
        result = self.run_backup("--check-access", "--mount-point", str(self.tmp / "nope"), mount_check=True)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("NOT MOUNTED", result.stdout)
        self.assertIn("result: code 2", result.stdout)
        self.assertNotIn("write and read", result.stdout)

    # --- wrapper ----------------------------------------------------------------------
    def copy_wrapper(self):
        scripts = self.tmp / "scripts"
        scripts.mkdir(exist_ok=True)
        shutil.copy(str(WRAPPER), str(scripts / "lim-backup.sh"))
        shutil.copy(str(SCRIPT), str(scripts / "lim_backup.py"))
        return scripts

    def test_wrapper_selects_newest_stable_python_and_passes_arguments(self):
        scripts = self.copy_wrapper()
        tools = self.tmp / "home" / ".hermes" / "tools"

        def fake_python(directory, name, body):
            target = tools / directory / "bin"
            target.mkdir(parents=True, exist_ok=True)
            (target / name).write_text(body, encoding="utf-8")
            (target / name).chmod(0o755)

        fake_python("python-3.9", "python3.9", "#!/bin/sh\necho OLD\nexit 99\n")
        fake_python("python-3.14.9+20260101-darwin-arm64", "python3.14",
                    '#!/bin/sh\nfor a in "$@"; do echo "ARG:$a"; done\nexit 7\n')
        fake_python("python-3.14.9+20260101-darwin-arm64", "python3.14-config",
                    "#!/bin/sh\necho CONFIG\nexit 99\n")
        fake_python("python-3.14.9rc1", "python3.14", "#!/bin/sh\necho RC\nexit 99\n")   # the same number, a pre-release
        (tools / "python-3.20" / "bin").mkdir(parents=True)        # without an executable
        (tools / "python-3.15" / "bin").mkdir(parents=True)
        (tools / "python-3.15" / "bin" / "python3.15-config").write_text("#!/bin/sh\necho CONFIG15\nexit 99\n")
        (tools / "python-3.15" / "bin" / "python3.15-config").chmod(0o755)
        env = dict(os.environ)
        env["HOME"] = str(self.tmp / "home")
        env.pop("HERMES_HOME", None)
        result = subprocess.run(("sh", str(scripts / "lim-backup.sh"), "--dry-run", "--dest", "X Y"),
                                capture_output=True, text=True, env=env)
        self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
        for noise in ("OLD", "CONFIG", "RC"):
            self.assertNotIn(noise, result.stdout)
        self.assertIn("ARG:" + str(scripts / "lim_backup.py"), result.stdout)
        self.assertIn("ARG:--dry-run", result.stdout)
        self.assertIn("ARG:--dest", result.stdout)
        self.assertIn("ARG:X Y", result.stdout)

    def test_wrapper_prefers_last_name_when_only_prereleases(self):
        scripts = self.copy_wrapper()
        tools = self.tmp / "home" / ".hermes" / "tools"
        for directory, marker in (("python-3.15.0rc1", "RC1"), ("python-3.15.0rc2", "RC2")):
            target = tools / directory / "bin"
            target.mkdir(parents=True)
            (target / "python3.15").write_text("#!/bin/sh\necho " + marker + "\nexit 7\n", encoding="utf-8")
            (target / "python3.15").chmod(0o755)
        env = dict(os.environ)
        env["HOME"] = str(self.tmp / "home")
        env.pop("HERMES_HOME", None)
        result = subprocess.run(("sh", str(scripts / "lim-backup.sh")), capture_output=True, text=True, env=env)
        self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
        self.assertEqual(result.stdout.strip().splitlines()[0], "RC2")     # the last by name

    def test_wrapper_without_python_logs_one_line_and_exits_1(self):
        scripts = self.copy_wrapper()
        env = dict(os.environ)
        env["HOME"] = str(self.tmp / "home")
        env.pop("HERMES_HOME", None)
        result = subprocess.run(("sh", str(scripts / "lim-backup.sh")), capture_output=True, text=True, env=env)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        log = self.tmp / "home" / ".hermes" / "logs" / "backup.log"
        self.assertTrue(log.is_file())
        lines = log.read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(lines), 1, lines)
        self.assertRegex(lines[0], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2} ERROR: Hermes Python not found \(")
        self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
