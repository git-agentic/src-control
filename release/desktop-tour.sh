#!/usr/bin/env bash
# Populate disposable, real repositories for the interactive packaged-app gate.
set -euo pipefail
sc=$(realpath "$1")
root=$(mktemp -d)
trap 'chmod -R u+w "$root"; rm -rf "$root"; test ! -e "$root"' EXIT
export HOME="$root" SC_AUTHOR=smoke
unset SC_IDENTITY
cd "$root"
mkdir history
cd history
"$sc" init
mkdir src
echo excluded > outside.txt
for i in {1..1000}; do
    echo "$i" > src/counter
    "$sc" commit -m "snapshot $i" >/dev/null
done
cd ..
"$sc" clone --filter src/ history partial
"$sc" clone history readonly
chmod -R a-w readonly

mkdir sealed
cd sealed
"$sc" init
pk=$("$sc" keygen --out "$root/fixture.key" | awk '/public key:/{print $3}')
printf '[recipients]\nalice = "%s"\n' "$pk" > .sc/recipients.toml
"$sc" protect locked/ --to alice
mkdir locked
echo 'protected marker' > locked/note
"$sc" commit -m protected
"$sc" branch embargo --private --to alice --identity "$root/fixture.key"
"$sc" switch embargo --identity "$root/fixture.key"
echo 'private marker' > embargo.txt
"$sc" commit -m 'private message' --identity "$root/fixture.key"
"$sc" switch main --identity "$root/fixture.key"
cd ..
echo "Open $root/{history,partial,readonly,sealed} per release/README.md"
scl-desktop
