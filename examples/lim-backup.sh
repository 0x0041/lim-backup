#!/bin/sh
# lim-backup.sh — wrapper for lim_backup.py: starts it with the Hermes Python.
#
# The Hermes Python (~/.hermes/tools/python-*/bin/python3.*) is the only interpreter that macOS has
# allowed to reach the removable disk and the Documents folder; system utilities started from launchd
# have no such rights. The newest directory by version number is taken (compared as a tuple of
# numbers); with an equal number a stable release is preferred over rc/a/b, otherwise the last by
# name. Exit code — that of lim_backup.py; no Python found — one line in logs/backup.log and exit 1.
#
# HERMES_HOME overrides the Hermes home (default: $HOME/.hermes). All arguments are passed through.
set -u
PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
export PATH

HOME_DIR="${HERMES_HOME:-$HOME/.hermes}"
LOG="$HOME_DIR/logs/backup.log"
HERE=$(cd "$(dirname "$0")" && pwd)
SCRIPT=""
for candidate in "$HERE/lim_backup.py" "$HERE/../lim_backup.py"; do
  if [ -f "$candidate" ]; then
    SCRIPT=$candidate
    break
  fi
done

# Version of the directory name: VKEY — the leading numeric components ("3.14.9+20260101-darwin-arm64" -> 3 14 9),
# each number zero-padded to 12 digits (such keys compare correctly as strings);
# VTAIL — the rest after them ("+202****0101-darwin-arm64", "rc1").
version_parts() {
  v=$1
  VKEY=""
  while :; do
    case "$v" in
      "" | [!0-9]*) break ;;
    esac
    n=${v%%[!0-9]*}
    VKEY="$VKEY$(printf '%012d' "$n")"
    v=${v#"$n"}
    case "$v" in
      .*) v=${v#.} ;;
      *) break ;;
    esac
  done
  VTAIL=$v
}

# One line "key<tab>stability<tab>directory<tab>executable" per directory with a Python.
# Stability: 1 — a regular release, 0 — a pre-release (rc1, a1, b2); with an equal key the sort puts the
# stable one last, which is the one tail takes.
list_pythons() {
  tools=$1
  [ -d "$tools" ] || return 0
  for d in "$tools"/python-*/; do
    [ -d "$d" ] || continue
    d=${d%/}
    name=${d##*/}
    version_parts "${name#python-}"
    [ -n "$VKEY" ] || continue
    case "$VTAIL" in
      rc[0-9]* | [ab][0-9]*) stable=0 ;;
      *) stable=1 ;;
    esac
    for p in "$d"/bin/python3.*; do
      case "$p" in *-config) continue ;; esac
      if [ -f "$p" ] && [ -x "$p" ]; then
        printf '%s\t%s\t%s\t%s\n' "$VKEY" "$stable" "$name" "$p"
        break
      fi
    done
  done
}

PYTHON=$(list_pythons "$HOME_DIR/tools" | LC_ALL=C sort | tail -n 1 | cut -f4)

if [ -z "$PYTHON" ]; then
  mkdir -p "$HOME_DIR/logs"
  echo "$(date '+%Y-%m-%d %H:%M') ERROR: Hermes Python not found ($HOME_DIR/tools/python-*/bin/python3.*) — backup not started" >> "$LOG"
  exit 1
fi
if [ -z "$SCRIPT" ]; then
  mkdir -p "$HOME_DIR/logs"
  echo "$(date '+%Y-%m-%d %H:%M') ERROR: lim_backup.py not found next to $0 — backup not started" >> "$LOG"
  exit 1
fi

exec "$PYTHON" "$SCRIPT" "$@"
