#!/usr/bin/env bash
# Raygent's key round-trip against a real, disposable Sol node running the real Raypass app and
# a SYNTHETIC vault. Raygent (internal/cli/raypass.go) stores a model key with
# `sol do raypass.add` (type login, name, pass, folder "Raygent", urls) and reads it back with
# `sol do raypass.list` {query:name} -> the row whose name matches -> `sol do raypass.get` {id}
# -> .pass. This script makes exactly those calls (args on stdin, never argv, like Raygent) and
# checks: the read-back equals what was stored; while locked the read fails with an error
# containing "locked" and returns nothing; after unlock it works again.
#
#   SOL_BIN=/path/to/sol scripts/raygent-roundtrip.sh      (or: scripts/raygent-roundtrip.sh /path/to/sol)
#
# Needs bash, go and python3. Everything (HOME, node, ports) is in a temporary directory that is
# removed at the end (KEEP=1 keeps it); it never touches ~/.local/share/sol or port 7777. Only
# made-up values are used. Exits non-zero on the first failed check.
set -euo pipefail

SOL_BIN=${1:-${SOL_BIN:-}}
[ -n "$SOL_BIN" ] && [ -x "$SOL_BIN" ] || { echo "usage: SOL_BIN=/path/to/sol $0" >&2; exit 2; }
SOL_BIN=$(cd "$(dirname "$SOL_BIN")" && pwd)/$(basename "$SOL_BIN")
ROOT=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d "${TMPDIR:-/tmp}/raypass-raygent.XXXXXX")
P=$((20000 + RANDOM % 5000))
# Build with the real Go cache first; only then point HOME at the temporary directory.
(cd "$ROOT" && make -s package >/dev/null) || { echo "build failed" >&2; exit 1; }

cleanup() { "$SOL_BIN" stop >/dev/null 2>&1 || true; if [ "${KEEP:-}" = 1 ]; then echo "kept $T"; else chmod -R u+w "$T" 2>/dev/null; rm -rf "$T"; fi; }
trap cleanup EXIT

die() { echo "FAIL $*" >&2; exit 1; }
ok() { echo "ok   $*"; }
sol() { "$SOL_BIN" "$@"; }
# do_ ACTION JSON: like Raygent's solDo. Output in $out, exit status in $rc.
do_() { set +e; out=$(printf '%s' "$2" | sol do "$1" --json --args - 2>&1); rc=$?; set -e; }
# field JSON KEY: value of a top-level key (after Raygent's unwrap of result/output/data).
field() { python3 -I -c 'import json,sys
v=json.loads(sys.argv[1])
if isinstance(v,dict):
    for k in ("result","output","data"):
        if k in v: v=v[k]; break
print(v.get(sys.argv[2],"") if isinstance(v,dict) else "")' "$1" "$2"; }
# idof JSON NAME: id of the row named NAME (EqualFold, like Raygent), "" if none.
idof() { python3 -I -c 'import json,sys
v=json.loads(sys.argv[1])
if isinstance(v,dict):
    for k in ("result","output","data"):
        if k in v: v=v[k]; break
print(next((r["id"] for r in v if r.get("name","").lower()==sys.argv[2].lower()),""))' "$1" "$2"; }

echo "== start a throwaway node (:$P)"
export SOL_NO_BROWSER=1 SOL_NOTIFY=off HOME=$T/home SOL_DIR=$T/node
mkdir -p "$HOME"
sol init --name synth-test --device d1 --transport direct --listen 127.0.0.1:0 --ui 127.0.0.1:$P --files "$T/files" >/dev/null
sol run >"$T/node.log" 2>&1 &
for _ in $(seq 30); do sol status >/dev/null 2>&1 && break; sleep 1; done
sol status >/dev/null 2>&1 || die "node did not start"
sol app install "$ROOT/build/raypass-app" >/dev/null
for _ in $(seq 30); do sol apps | grep -q '^raypass .*true' && break; sleep 1; done
sol apps | grep -q '^raypass .*true' || die "raypass not running"

NAME="Synthetic Model Key"; KEY="sk-synthetic-test"; PW="synthetic master 1"
do_ raypass.setup "{\"password\":\"$PW\"}"; [ $rc = 0 ] || die "setup: $out"

echo "== store the way Raygent does (SaveKeyInRaypass)"
do_ raypass.add "{\"type\":\"login\",\"name\":\"$NAME\",\"pass\":\"$KEY\",\"folder\":\"Raygent\",\"urls\":[\"https://api.synthetic.invalid\"]}"
[ $rc = 0 ] || die "add: $out"; ok "raypass.add"

read_back() { # RaypassKey: list {query} -> id -> get -> pass. Sets $rb (key) and $rbrc.
	rb=; rbrc=0
	do_ raypass.list "{\"query\":\"$NAME\"}"; [ $rc = 0 ] || { rbrc=1; rb=$out; return; }
	local id; id=$(idof "$out" "$NAME"); [ -n "$id" ] || { rbrc=2; rb="no item named"; return; }
	do_ raypass.get "{\"id\":\"$id\"}"; [ $rc = 0 ] || { rbrc=1; rb=$out; return; }
	rb=$(field "$out" pass)
}

echo "== read back while unlocked (RaypassKey)"
read_back; [ $rbrc = 0 ] && [ "$rb" = "$KEY" ] || die "unlocked read: rc=$rbrc"; ok "list+get returns the stored key as .pass"

echo "== locked"
do_ raypass.lock '{}'; [ $rc = 0 ] || die "lock: $out"
read_back
[ $rbrc = 1 ] || die "locked read did not fail (rc=$rbrc)"
case "$(tr 'A-Z' 'a-z' <<<"$rb")" in *locked*) ;; *) die "locked error lacks the word locked: $rb" ;; esac
case "$rb" in *"$KEY"*|*"$NAME"*) die "locked answer leaked content: $rb" ;; esac
ok "locked: list fails with an error containing 'locked', nothing returned: $rb"
do_ raypass.get '{"id":"anything"}'
[ $rc != 0 ] && case "$out" in *locked*) ;; *) die "get while locked: $out" ;; esac; case "$out" in *"$KEY"*) die "leak: $out" ;; esac
ok "locked: get fails too"

echo "== unlock again"
do_ raypass.unlock "{\"password\":\"$PW\"}"; [ $rc = 0 ] || die "unlock: $out"
read_back; [ $rbrc = 0 ] && [ "$rb" = "$KEY" ] || die "read after unlock: rc=$rbrc"
ok "after unlock the read works again"
echo "PASS raygent round-trip"
