#!/usr/bin/env bash
set -euo pipefail
usage() {
    cat <<'HELP'
Usage: scripts/install.sh [OPTIONS]
  --prefix DIR       Install in DIR/bin and DIR/share/rattle-anything (default ~/.local)
  --workers-dir DIR  Install or replace both pinned sibling workers from DIR
  --no-workers       Preserve valid workers; smoke with Rust, not changing CLI defaults
  --offline          Require a provisioned Cargo cache
  --target-dir DIR   Override CARGO_TARGET_DIR for the release build
  --skip-smoke       Skip post-install checks only
  -h, --help         Show help
By default both pinned workers must already be installed.
HELP
}
die() { echo "install: $*" >&2; exit 1; }
invalid() { echo "install: $*" >&2; exit 2; }
orig=$(pwd -P)
absolute() { if [[ $1 = /* ]]; then printf '%s' "$1"; else printf '%s/%s' "$orig" "$1"; fi; }
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
prefix=${HOME:+$HOME/.local}
workers=''
no_workers=false
smoke=pass
offline=()
target=${CARGO_TARGET_DIR:-$root/target}
while (($#)); do
    case $1 in
        --prefix|--workers-dir|--target-dir)
            [[ -n ${2:-} ]] || invalid "missing value for $1"
            case $1 in
                --prefix) prefix=$2 ;;
                --workers-dir) workers=$(absolute "$2") ;;
                --target-dir) target=$2 ;;
            esac
            shift ;;
        --no-workers) no_workers=true ;;
        --offline) offline=(--offline) ;;
        --skip-smoke) smoke=skipped ;;
        -h|--help) usage; exit 0 ;;
        *) invalid "unknown option: $1" ;;
    esac
    shift
done
[[ -z $workers || $no_workers == false ]] || invalid 'choose either --workers-dir or --no-workers'
[[ -n $prefix ]] || invalid 'set HOME or supply --prefix'
py=(/usr/bin/python3 -I -S -B)
prefix=$("${py[@]}" -c 'import os,sys; print(os.path.normpath("/" + sys.argv[1].lstrip("/")))' "$(absolute "$prefix")")
[[ -n $prefix && $prefix != / ]] || invalid 'unsafe prefix'
target=$(absolute "$target")
for f in Cargo.toml Cargo.lock build.rs src/main.rs; do
    [[ -f $root/$f ]] || die "missing $f"
done
bin=$prefix/bin
share=$prefix/share/rattle-anything
cli=$bin/rattle-anything
dirs=("$prefix" "$bin" "$prefix/share" "$share")
exists() { [[ -e $1 || -L $1 ]]; }
check_dir() { [[ -d $1 && ! -L $1 ]] || die "not a real directory: $1"; }
for dir in "${dirs[@]}"; do
    if exists "$dir"; then check_dir "$dir"; fi
done
names=(rattle-difference rattle-budget)
pins=(f417feb516b7b0877a7590ce0ce5a883e9be6779d1e57d6e1e5da497ba4df921
      4e28422bf6e55ecb71a27c2825bf976fff87e9b247ff042d281240b067c133ad)
regular() { [[ -f $1 && ! -L $1 && -x $1 ]] || die "expected regular executable: $1"; }
verify_worker() {
    regular "$1"
    [[ $(sha256sum < "$1") == "$2  -" ]] || die "worker digest mismatch: $1"
}
for path in "$cli" "$bin/${names[0]}" "$bin/${names[1]}"; do
    [[ ! -d $path || -L $path ]] || die "directory destination: $path"
done
cli_action=installed
if exists "$cli"; then cli_action=replaced; fi
workers_action=installed
count=0
for i in "${!names[@]}"; do
    path=$bin/${names[i]}
    if [[ -n $workers ]]; then
        verify_worker "$workers/${names[i]}" "${pins[i]}"
        if exists "$path"; then workers_action=replaced; fi
    elif exists "$path"; then
        verify_worker "$path" "${pins[i]}"
        count=$((count+1))
    fi
done
ready=true
engine=()
if $no_workers; then
    engine=(--engine rust)
    case $count in
        0) workers_action=none; ready=false ;;
        1) workers_action=preserved-partial; ready=false ;;
        2) workers_action=preserved ;;
    esac
elif [[ -z $workers ]]; then
    [[ $count == 2 ]] || die 'both pinned workers required; use --workers-dir or --no-workers'
    workers_action=reused
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/rattle-install.XXXXXXXX")
stage=''
cleanup() {
    if [[ -n $stage ]]; then rm -rf -- "$stage"; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
(cd "$root" && CARGO_TARGET_DIR="$target" cargo build --locked --release --message-format=json-render-diagnostics "${offline[@]}") > "$work/build"
built=$("${py[@]}" - "$work/build" <<'PY'
import json, sys
with open(sys.argv[1]) as stream:
    paths = {m['executable'] for m in map(json.loads, stream)
             if m['reason'] == 'compiler-artifact' and m['target']['name'] == 'rattle-anything'
             and 'bin' in m['target']['kind'] and isinstance(m.get('executable'), str) and m['executable']}
if len(paths) != 1:
    sys.exit('expected one rattle-anything binary from Cargo')
print(paths.pop())
PY
)
regular "$built"
"$built" doctor --json | "${py[@]}" -c '
import json, sys
workers = json.load(sys.stdin)["workers"]
for name, pin in zip(("rattle-difference", "rattle-budget"), sys.argv[1:], strict=True):
    assert workers[name]["expected_sha256"] == pin, name' "${pins[@]}"

if [[ ! -d $(dirname "$prefix") ]]; then mkdir -p -- "$(dirname "$prefix")"; fi
for dir in "${dirs[@]}"; do
    if ! exists "$dir"; then mkdir -m 0755 -- "$dir"; fi
    check_dir "$dir"
done
stage=$(mktemp -d "$bin/.rattle-anything-stage.XXXXXX")
chmod 0700 "$stage"
install -m 0755 "$built" "$stage/rattle-anything"
regular "$stage/rattle-anything"
if [[ -n $workers ]]; then
    for i in "${!names[@]}"; do
        name=${names[i]}
        install -m 0755 "$workers/$name" "$stage/$name"
        verify_worker "$stage/$name" "${pins[i]}"
    done
fi
if ! "$stage/rattle-anything" assets install "$share" --json > "$work/install" 2> "$work/error"; then
    sed 's/; inspect or remove it before reinstalling$//' "$work/error" >&2
    die 'check the asset prefix and rerun with trusted inputs'
fi
"$stage/rattle-anything" assets verify "$share" --json > "$work/verify"
metadata=$("${py[@]}" - "$work" "$share" <<'PY'
import json, sys
from pathlib import Path
work, root = map(Path, sys.argv[1:])
a, b = (json.loads((work / key).read_text()) for key in ('install', 'verify'))
assert a['status'] in ('installed', 'already_installed') and b['status'] == 'ok'
assert a['files'] == b['files'] == 78
for key in ('bundle_id', 'bundle_digest'):
    assert a[key] and a[key] == b[key]
for report in (a, b):
    path = Path(report['path']).resolve(strict=True)
    assert path.parent == root.resolve(strict=True) and path.name == a['bundle_id']
print(a['status'], a['bundle_id'], a['bundle_digest'])
PY
)
read -r assets_status bundle_id digest <<< "$metadata"
# Atomic per file, not across bin and share. Publish the CLI last.
if [[ -n $workers ]]; then
    for name in "${names[@]}"; do mv -fT "$stage/$name" "$bin/$name"; done
fi
mv -fT "$stage/rattle-anything" "$cli"
rmdir "$stage"
stage=''
if [[ $smoke == pass ]]; then
    (cd "$work" && env -i PATH=/usr/bin:/bin HOME="$PWD" TMPDIR="$PWD" XDG_CACHE_HOME="$PWD/cache" \
        XDG_CONFIG_HOME="$PWD/config" XDG_DATA_HOME="$PWD/data" XDG_STATE_HOME="$PWD/state" \
        "${py[@]}" - "$cli" "$ready" "$bundle_id" "$digest" "${engine[@]}" <<'PY'
import json, subprocess, sys
from pathlib import Path
cli, ready, bundle, digest, *engine = sys.argv[1:]
def run(*args):
    return json.loads(subprocess.check_output([cli, *args, '--json']))

subprocess.run([cli, '--version'], check=True, stdout=sys.stderr)
a = run('assets', 'verify')
assert a['status'] == 'ok' and a['source'] == 'installed'
assert a['bundle_id'] == bundle and a['bundle_digest'] == digest
d = run('doctor')
assert d['checks']['helper-assets'] and d['assets_source'] == 'installed'
assert d['workers_ready'] is (ready == 'true')
crate = Path.cwd() / 'sample'
(crate / 'src').mkdir(parents=True)
(crate / 'Cargo.toml').write_text('[package]\nname="sample"\nversion="0.1.0"\nedition="2024"\n')
lib = crate / 'src/lib.rs'
source = ('pub fn leaf(x: u8) -> u8 { if x > 10 { 10 } else { x } }\n'
          'pub fn caller(x: u8) -> u8 { leaf(x) }\n')
lib.write_text(source)
snap = Path.cwd() / 'snap.json'
snap.write_text(json.dumps(run('plan', crate)))
lib.write_text(source.replace('10', '9'))
post = run('plan', crate, '--since', snap, *engine)
inv = post['plan']['invalidation']
assert inv['scope'] == 'callers' and inv['changed'] == ['sample::leaf'], inv
assert inv['invalidated'] == ['sample::caller', 'sample::leaf'], inv
routes = Path.cwd() / 'routes.json'
routes.write_text(json.dumps(dict(revision=post['revision'], feature_id=post['feature_id'],
    measurements={'sample::leaf': dict(route='process', qualified=True, cost_ns=100,
                                       calls_per_second=1, budget_ns_per_second=500)})))
plan = run('plan', crate, '--routes', routes, *engine)['plan']
assert plan['switch_order'] == ['sample::leaf'], plan
assert plan['switch_cost_ns_per_second'] == {'sample::leaf': 100}, plan
src = Path.cwd() / 'sample.py'
src.write_text("def id_u8(x: 'u8') -> 'u8': return x\n")
result = run('adapter', 'analyze', 'python-pure', src, '--unit', 'id_u8')
assert result['status'] == 'pass' and result['analysis']['unit'] == 'python::id_u8', result
PY
    )
fi
printf '%s\n' "prefix=$prefix" "cli_action=$cli_action" "workers_action=$workers_action" \
    "assets_status=$assets_status" "bundle_id=$bundle_id" "workers_ready=$ready" "smoke=$smoke"
