#!/usr/bin/env bash
# Only touch disposable projects, never a caller's quickstart volume.
set -euo pipefail
dir=$(cd "$(dirname "$0")" && pwd)
export SC_FORGE_IMAGE=${1:?usage: rehearse.sh IMAGE [PREVIOUS_IMAGE]}
previous=${2:-$SC_FORGE_IMAGE}
project=sc-rehearsal-$(openssl rand -hex 12)
export SC_FORGE_PROJECT=$project
SC_FORGE_PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
export SC_FORGE_PORT
base=http://127.0.0.1:$SC_FORGE_PORT
work=$(mktemp -d)
cleanup() {
    for p in "$project" "$project-rollback" "$project-native"; do
        docker compose --env-file /dev/null -f "$dir/compose.yaml" -p "$p" down -v
    done
    rm -rf -- "$work"
    test ! -e "$work"
}
trap cleanup EXIT
quick() { bash "$dir/quickstart.sh" "$@"; }
git_http() {
    HOME=$work GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=1 \
        GIT_CONFIG_KEY_0=http.extraHeader GIT_CONFIG_VALUE_0="Authorization: Basic $basic" git "$@"
}

openssl rand -hex 32 | SC_FORGE_IMAGE=$previous quick bootstrap
token=$(SC_FORGE_IMAGE=$previous quick token rehearsal)
printf 'Authorization: token %s\n' "$token" | curl --noproxy '*' -fsS -H @- -H 'Content-Type: application/json' \
    -d '{"name":"sample","private":true,"auto_init":true,"default_branch":"main"}' "$base/api/v1/user/repos" >/dev/null
basic=$(printf 'siteadmin:%s' "$token" | openssl base64 -A)
url=$base/siteadmin/sample.git
git_http clone -q "$url" "$work/before"
tip=$(git -C "$work/before" rev-parse HEAD)

quick backup "$work/backup"
quick up
# Check the upgraded image against the matching checkout, even when the previous image had no UI.
curl --noproxy '*' -fsS "$base/" | cmp "$dir/../ui/index.html" -
for asset in ui.js ui.css; do
    curl --noproxy '*' -fsS "$base/$asset" | cmp "$dir/../ui/$asset" -
done
git_http -C "$work/before" push -q origin HEAD:refs/heads/probe
native=$base/api/v1/repos/siteadmin/sample/sc/native/6d616e6966657374
native_request() {
    printf 'Authorization: token %s\n' "$token" | curl --noproxy '*' -fsS -H @- "$@" "$native"
}
native_request -X PUT --data-binary "$tip"
quick stop
quick up
git_http clone -q "$url" "$work/upgraded"
test "$(git -C "$work/upgraded" rev-parse origin/probe)" = "$tip"
quick backup "$work/native"
grep -q '/.sc-native/' "$work/native/refs"
export SC_FORGE_PROJECT=$project-native
quick restore "$work/native"
quick up
test "$(native_request)" = "$tip"
quick stop

export SC_FORGE_PROJECT=$project-rollback
cp "$work/backup/refs" "$work/original"
echo invalid >> "$work/backup/refs"
if quick restore "$work/backup" >"$work/refusal" 2>&1; then exit 1; fi
mv "$work/original" "$work/backup/refs"
quick restore "$work/backup"
if quick restore "$work/backup" >"$work/refusal" 2>&1; then exit 1; fi
grep -q 'Restore requires an empty volume' "$work/refusal"
SC_FORGE_IMAGE=$previous quick up
git_http clone -q "$url" "$work/restored"
test "$(git -C "$work/restored" rev-parse HEAD)" = "$tip"
cmp "$work/before/README.md" "$work/restored/README.md"
test -z "$(git -C "$work/restored" branch -r --list origin/probe)"
echo "Upgrade, restart and stopped backup restore passed"
