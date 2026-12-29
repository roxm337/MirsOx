#!/bin/sh
# Load the CRS exceptions that the policy agent writes. nginx tests every version first,
# and rules that it refuses never replace the working ones. Without any, CRS blocks as usual.
shared=/run/waf/crs
folder=/tmp/mirsox-rules
rules=/etc/modsecurity.d/owasp-crs/rules
# The health check writes the version here that nginx reports about itself. See ready.sh.
state=/tmp/waf-rules-loaded
# Open WebSockets keep an old worker alive, so do not reload more often than this.
pause=10
retry=30

wanted() {
    version=
    read -r version 2>/dev/null < "$shared/current"
    case $version in '' | *[!0-9a-f]*) return 1 ;; esac
}

# Switch in one step to a private copy, which the agent cannot remove during a restart.
use() {
    if [ "$1" != none ] && [ ! -d "$folder/$1" ]; then
        rm -rf "$folder/draft"
        # The agent can remove a folder during the copy. A damaged one can name another
        # version, which nginx would then report for ever.
        cp -R "$shared/$1" "$folder/draft" 2>/dev/null &&
            diff -r "$shared/$1" "$folder/draft" > /dev/null 2>&1 &&
            grep -qs "default $1;" "$folder/draft/version.inc" || return 1
        unknown=
        # shellcheck disable=SC2013
        for id in $(sed -n 's/.*ruleRemoveTargetById=\([0-9]*\).*/\1/p' "$folder"/draft/*.conf 2>/dev/null | sort -u); do
            grep -qs "\"\\{0,1\\}id:$id," "$rules"/*.conf || unknown="$unknown $id"
        done
        # shellcheck disable=SC2016
        printf 'map "" $waf_unknown_rules {\n    default "%s";\n}\n' "${unknown# }" > "$folder/draft/unknown.inc"
        mv "$folder/draft" "$folder/$1" || return 1
    fi
    ln -sfn "$1" "$folder/next" && mv -fT "$folder/next" "$folder/active"
}

# Configuration errors name files and rules, never a visitor.
accepted() { errors=$(nginx -t 2>&1) || { echo "$errors" | grep -F '[emerg]' >&2; return 1; }; }

clean() {
    for old in "$folder"/*; do
        case ${old##*/} in active | none | "$1") ;; *) rm -rf "$old" ;; esac
    done
}

start() {
    mkdir -p "$folder/none"
    rm -f "$state"
    last=$(readlink "$folder/active")
    wanted
    for candidate in "$version" "$last" none; do
        [ -n "$candidate" ] && use "$candidate" && accepted && break
        [ -z "$candidate" ] || echo "CRS exceptions $candidate not loaded" >&2
    done
    active=$candidate
}

refused() {
    curl -s -o /dev/null --max-time 1 --unix-socket /run/waf/agent.sock -X POST \
        -H "X-Waf-Rules: $1" http://agent/internal/v1/refused
}

follow() {
    changed=0 failed='' again=0 shown='' good=''
    # If this loop was interrupted, the link can name a version that nginx never tested.
    read -r good 2>/dev/null < "$state"
    [ -n "$good" ] && [ -d "$folder/$good" ] && use "$good"
    active=$(readlink "$folder/active") good=$active
    while sleep 1; do
        wanted || continue
        wait=$pause
        if [ "$version" = "$active" ]; then
            running=
            read -r running 2>/dev/null < "$state"
            [ -n "$running" ] || continue
            if [ "$running" = "$active" ]; then
                [ "$shown" = "$active" ] || { clean "$active"; echo "CRS exceptions $active loaded"; }
                shown=$active good=$active
                continue
            fi
            # nginx can refuse a reload that passed the test, such as when the name of an
            # origin stops resolving in between. It then still reports the former version.
            wait=$retry
        fi
        now=$(date +%s)
        [ $((now - changed)) -ge $wait ] || continue
        [ "$version" != "$failed" ] || [ "$now" -ge "$again" ] || continue
        if [ "$version" = "$active" ] && [ "$changed" != 0 ]; then
            echo "nginx did not load CRS exceptions $version. The former ones still apply" >&2
            refused "$version"
        fi
        changed=$now
        if use "$version" && accepted && nginx -s reload 2>/dev/null; then
            active=$version failed=
        else
            use "$good" && active=$good
            [ "$version" = "$good" ] || rm -rf "${folder:?}/$version"
            failed=$version again=$((now + retry))
            echo "nginx refused CRS exceptions $version. The former ones still apply" >&2
            refused "$version"
        fi
    done
}

start
# Start again if anything ends the loop. Without it, changes would wait for a restart.
while :; do
    (follow)
    sleep 1
done < /dev/null &
