#!/usr/bin/env bash
# Run under xvfb-run on a disposable host after installing the candidate deb.
set -euo pipefail
scl-desktop &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
window=$(xdotool search --sync --onlyvisible --name '^src-control$' | head -1)
xdotool windowfocus --sync "$window"
# React autofocus happens after the native window appears.
for _ in {1..30}; do
    kill -0 "$pid"
    xdotool key Return
    sleep 0.5
    if picker=$(xdotool search --onlyvisible --name '^Open src-control repository$'); then
        break
    fi
done
test -n "$picker"
xdotool windowfocus --sync "$picker" key Escape
while xdotool search --onlyvisible --name '^Open src-control repository$'; do sleep 0.1; done
xdotool windowfocus --sync "$window"
kill -0 "$pid"
