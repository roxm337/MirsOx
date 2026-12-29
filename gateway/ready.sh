#!/bin/sh
# Check readiness and report how many visitor requests nginx has finished. nginx counts
# them in memory, apart from the event socket, so the collector can tell what it missed.
url=http://127.0.0.1:8090
state=/tmp/waf-probes

# The start time identifies this nginx process. Its counter starts at zero each time.
read -r _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ epoch _ < /proc/1/stat
read -r known probes 2>/dev/null < "$state" || known=
[ "$known" = "$epoch" ] || probes=0

save() { echo "$epoch $1" > "$state"; }

# During a stall, nginx answers too late for curl and still counts the request. Expect that
# before asking, because Docker can also stop this script halfway.
query=
if save $((probes + 1)); then
    status=$(curl -fsS --max-time 0.5 "$url/status")
    result=$?
    # Active connections: n server accepts handled requests a h r Reading: n Writing: n ...
    # shellcheck disable=SC2086
    set -- $status
    if [ $result = 0 ] && [ $# -ge 14 ]; then
        # Leave out these probes and every request that is still open.
        query="?requests=$((${10} - probes - ${12} - ${14}))&epoch=$epoch"
        save $((probes + 2))
    elif [ $result != 28 ]; then
        # Not a timeout, so the status page did not count this request.
        save "$probes"
    fi
fi
# nginx names the CRS exceptions that it runs. rules.sh compares them with the wanted ones.
exec curl -fsS --max-time 1 -o /dev/null -w '%header{x-waf-rules}\n' "$url/ready$query" \
    > /tmp/waf-rules-loaded
