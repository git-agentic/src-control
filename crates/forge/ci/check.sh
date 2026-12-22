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
stop_container() {
    if [[ -s $tmp/cid ]]; then
        docker rm -f "$(cat "$tmp/cid")" >/dev/null 2>&1 || true
    fi
}
cleanup() {
    stop_container
    rm -rf "$tmp"
}
trap cleanup EXIT
head_cmd=
for candidate in ghead head; do
    if command -v "$candidate" >/dev/null 2>&1; then
        version=$("$candidate" --version 2>/dev/null || true)
        if [[ $version == *"GNU coreutils"* ]]; then
            head_cmd=$candidate
            break
        fi
    fi
done
if [[ -z $head_cmd ]]; then
    echo "check.sh requires GNU head (install coreutils; macOS provides ghead)" >&2
    exit 2
fi
output_limit=$((1024 * 1024))
limit_output() {
    # Forward the allowance, then consume one sentinel byte to detect overflow.
    if ! "$head_cmd" -c "$output_limit"; then
        stop_container
        echo "failed to forward check output" >&2
        return 125
    fi
    if ! "$head_cmd" -c 1 >"$tmp/output-overflow"; then
        stop_container
        echo "failed to inspect check output limit" >&2
        return 125
    fi
    if [[ -s $tmp/output-overflow ]]; then
        stop_container
        echo "check output exceeded $output_limit bytes" >&2
        # Keep an output-policy abort distinct from an ordinary check failure.
        return 125
    fi
}
report pending
state=error
if git --no-replace-objects archive --format=tar "$sha" |
    timeout -k 10s 600s docker run --pull=never --rm -i --cidfile "$tmp/cid" \
        --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
        --log-driver=none \
        --user 65534:65534 --memory 1g --cpus 1 --pids-limit 128 \
        --tmpfs /work:rw,nosuid,nodev,size=512m,mode=1777 --workdir /work \
        --entrypoint /bin/sh "$image" -ec 'tar xf - && exec "$@"' sh "$@" 2>&1 |
    limit_output; then
    state=success
else
    codes=("${PIPESTATUS[@]}")
    if (( codes[0] == 0 && codes[1] < 124 && codes[2] == 0 )); then state=failure; fi
fi
report "$state"
[[ $state == success ]]
