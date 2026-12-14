#!/usr/bin/env bash
# Install the staged executable into a disposable prefix, outside the checkout.
set -euo pipefail
root=$(mktemp -d)
trap 'rm -rf "$root"; test ! -e "$root"' EXIT
install -m755 "$1" "$root/sc"
mkdir "$root/home" "$root/tmp" "$root/work"
cd "$root/work"
sc() {
    env -i HOME="$root/home" TMPDIR="$root/tmp" PATH=/usr/bin:/bin SC_AUTHOR=smoke "$root/sc" "$@"
}
test "$(sc --version)" = "sc $2"
sc demo --checkout --agents 4 --budget-mb 4 --spill | tee "$root/demo.log"
grep -q 'agent-.*checkout=true' "$root/demo.log"
residue=$(find . ../home ../tmp -mindepth 1 -print -quit)
test -z "$residue"

sc init
echo original > sample
sc commit -m initial
sc branch saved
echo updated > sample
sc commit -m updated
sc switch saved
test "$(cat sample)" = original
sc switch main
test "$(cat sample)" = updated
