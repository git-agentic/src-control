#!/usr/bin/env bash
# Run from a trusted local Git mirror. Only the archive crosses into the job.
set -euo pipefail
if [[ $# -lt 3 || ! $1 =~ ^[0-9a-f]{40}$ || $2 == -* ]]; then
    echo "usage: check.sh SHA IMAGE COMMAND [ARG...]" >&2
    exit 2
fi
sha=$1 image=$2
shift 2
token=${SC_FORGE_TOKEN:?}
unset SC_FORGE_TOKEN
report() {
    SC_FORGE_TOKEN=$token sc forge set_status \
        "{\"sha\":\"$sha\",\"context\":\"sc/isolated\",\"state\":\"$1\"}" >/dev/null
}
[[ $(git --no-replace-objects cat-file -t "$sha") == commit ]]
tmp=$(mktemp -d)
cleanup() {
    if [[ -s $tmp/cid ]]; then
        docker rm -f "$(cat "$tmp/cid")" >/dev/null 2>&1 || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT
report pending
state=error
if git --no-replace-objects archive --format=tar "$sha" |
    timeout -k 10s 600s docker run --pull=never --rm -i --cidfile "$tmp/cid" \
        --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
        --user 65534:65534 --memory 1g --cpus 1 --pids-limit 128 \
        --tmpfs /work:rw,nosuid,nodev,size=512m,mode=1777 --workdir /work \
        --entrypoint /bin/sh "$image" -ec 'tar xf - && exec "$@"' sh "$@"; then
    state=success
else
    codes=("${PIPESTATUS[@]}")
    if (( codes[0] == 0 && codes[1] < 124 )); then state=failure; fi
fi
report "$state"
[[ $state == success ]]
