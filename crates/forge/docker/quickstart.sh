#!/usr/bin/env bash
# Single-host developer preview. See docs/FORGE-OPERATIONS.md.
set -euo pipefail
umask 077
dir=$(cd "$(dirname "$0")" && pwd)
project=${SC_FORGE_PROJECT:-sc-forge}
port=${SC_FORGE_PORT:-3000}
[[ $port =~ ^[1-9][0-9]{0,4}$ && $port -le 65535 ]] || { echo "Invalid port" >&2; exit 1; }
compose() { docker compose --env-file /dev/null -f "$dir/compose.yaml" -p "$project" "$@"; }
admin() { compose run --rm -T forge admin user "$@" --username siteadmin --data-dir /data; }

start() {
    compose up -d forge
    # Docker can reset connections while the listener is still starting.
    curl --noproxy '*' -fs --retry 20 --retry-all-errors --retry-delay 1 --max-time 3 \
        "http://127.0.0.1:$port/api/healthz" || { compose logs forge >&2; exit 1; }
}

# Keep the server out while reading a stopped generation. Admin writers must also stay stopped.
inventory() {
    compose run --rm -T --entrypoint flock forge -n /data/.lock sh -ec '
        cd /data
        checks=$(sqlite3 -readonly forge.db "PRAGMA integrity_check; PRAGMA foreign_key_check;")
        test "$checks" = ok || { echo "$checks" >&2; exit 1; }
        sqlite3 -readonly forge.db "PRAGMA user_version" > /tmp/refs
        ids=$(sqlite3 -readonly forge.db "SELECT id FROM repos WHERE state = '\''live'\'' ORDER BY id")
        for id in $ids; do
            echo "repo $id"
            git -C "repos/$id.git" fsck --full >&2
            git -C "repos/$id.git" for-each-ref
            for object in "repos/$id.git/.sc-native/"*; do
                [ -f "$object" ] || continue
                sha256sum "$object"
            done
        done >> /tmp/refs
        if [ "$1" = backup ]; then
            tar -czf - -C /tmp refs -C /data .
        else
            cat /tmp/refs
        fi' sh "$1"
}

case ${1:-} in
    bootstrap)
        if [[ -t 0 ]]; then
            IFS= read -rs -p 'New siteadmin password: ' password
            echo >&2
            printf '%s\n' "$password"
        else
            cat
        fi | admin create --password-stdin --email admin@example.invalid --admin --must-change-password=false
        start
        ;;
    token) admin generate-access-token --token-name "${2:?token name required}" --scopes "${3-all}" --raw ;;
    up) start ;;
    stop) compose stop forge ;;
    backup)
        dest=${2:?new backup directory required}
        mkdir -- "$dest"
        compose stop forge
        test "$(docker inspect -f '{{.State.Status}}:{{.State.ExitCode}}' "$(compose ps -aq forge)")" = exited:0
        inventory backup > "$dest/data.tgz"
        tar -xOzf "$dest/data.tgz" --occurrence=1 refs > "$dest/refs"
        (cd "$dest" && sha256sum data.tgz refs > SHA256SUMS)
        ;;
    restore)
        src=${2:?trusted backup directory required}
        (cd "$src" && sha256sum data.tgz refs | cmp SHA256SUMS -)
        compose run --rm -T --entrypoint sh forge -ec '
            cd /data
            test -z "$(ls -A)" || { echo "Restore requires an empty volume" >&2; exit 1; }
            tar -xzpf - ./' < "$src/data.tgz"
        inventory verify | diff -u "$src/refs" -
        ;;
    rehearse) exec bash "$dir/rehearse.sh" "${@:2}" ;;
    *) echo "Usage: $0 bootstrap | token NAME [SCOPES] | up | stop | backup DIR | restore DIR | rehearse IMAGE [PREVIOUS_IMAGE]" >&2; exit 1 ;;
esac
