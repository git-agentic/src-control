#!/usr/bin/env bash
# Run from anywhere with sc and jq on PATH: bash demo/run_agent_demo.sh
# Linux, GNU tar, local Docker Engine (cgroup v2), preloaded BusyBox (ADR-0062).
set -euo pipefail
umask 077
image=busybox@sha256:a46257e06c82ad85242d0d38077d0a52d9896389ca60a1a59d3463db586e5fa4
if ! /usr/bin/docker --config /sys --host unix:///var/run/docker.sock image inspect "$image" >/dev/null; then
    echo "Check local Docker access and preload the demo image with: docker pull $image" >&2
    exit 1
fi
cli=$(type -P sc) || { echo "Add the sc executable to PATH" >&2; exit 1; }
cli=$(realpath "$cli")
command -v jq >/dev/null || { echo "Install jq to read the demo reports" >&2; exit 1; }
root=$(mktemp -d /tmp/sc-agent-demo.XXXXXXXX)
trap 'rm -rf -- "$root"; test ! -e "$root"' EXIT
export HOME="$root" TMPDIR="$root" SC_AUTHOR=demo SC_IDENTITY="$root/runner.key"
mkdir "$root/repo"
cd "$root/repo"

echo "1. Create a private source shared by a disposable runner and reviewer."
"$cli" keygen --out "$SC_IDENTITY" >/dev/null
reviewer=$("$cli" keygen --out "$root/reviewer.key" | awk '/^public key:/ {print $3}')
"$cli" init
printf '[recipients]\nreviewer = "%s"\n' "$reviewer" > .sc/recipients.toml
echo public > counter
"$cli" commit -m base
"$cli" branch draft --private --to reviewer
"$cli" switch draft
printf 0 > counter
"$cli" commit -m 'Private counter'

echo "2. Approve two fixed demo jobs that can propose edits only to counter."
agent=("$cli" agent --plan "$root/plan.json")
batch=$("${agent[@]}" setup --reviewer "$reviewer" --image "$image" --write counter \
    --job 'test "$(cat counter)" = 0 && echo "{\"counter\":\"1\"}"' \
    --job 'test "$(cat counter)" = 0 && echo "{\"counter\":\"2\"}"' | jq -er .batch)
# Only this disposable fixture auto-approves. Inspect real plans before running.
"${agent[@]}" run --approve-plan "$batch"
"${agent[@]}" status | jq -e '.agents | length == 2 and all(.state == "verified")' >/dev/null

echo "3. Compare both signed proposals as the reviewer."
export SC_IDENTITY="$root/reviewer.key"
report=$("${agent[@]}" review --compare)
jq '{originals, proposals: [.agents[].files], conflicts}' <<< "$report"
digest=$(jq -er 'select(.originals == {"counter":"0"} and .conflicts.counter == [1,2]
    and [.agents[].files] == [{"counter":"1"},{"counter":"2"}]) | .agents[0].digest' <<< "$report")

echo "4. Accept only the first receipt onto a separate private branch."
branch=$("${agent[@]}" accept "$digest" | jq -er .branch)
if SC_IDENTITY="$root/runner.key" "$cli" switch "$branch" 2>/dev/null; then
    echo "Runner unexpectedly opened the reviewer's private branch" >&2
    exit 1
fi
test "$(<counter)" = 0
"$cli" switch "$branch"
test "$(<counter)" = 1
echo "Draft kept 0. Accepted counter is 1. Removing the temporary repository and keys."
