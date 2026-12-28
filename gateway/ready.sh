#!/bin/sh
# Check readiness and report how many visitor requests nginx has finished. nginx counts
# them in memory, apart from the event socket, so the collector can tell what it missed.
url=http://127.0.0.1:8090
state=/tmp/waf-probes

# The start time identifies this nginx process. Its counter starts at zero each time.
read -r _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ epoch _ < /proc/1/stat
read -r known probes 2>/dev/null < "$state" || known=
[ "$known" = "$epoch" ] || probes=0

query=
if status=$(curl -fsS --max-time 0.5 "$url/status"); then
    # Active connections: n server accepts handled requests a h r Reading: n Writing: n ...
    # shellcheck disable=SC2086
    set -- $status
    # Leave out these probes and every request that is still open.
    if [ $# -ge 14 ]; then
        query="?requests=$((${10} - probes - ${12} - ${14}))&epoch=$epoch"
        echo "$epoch $((probes + 2))" > "$state"
    fi
fi
exec curl -fsS --max-time 1 "$url/ready$query"
