#!/bin/sh
# Tell the policy agent when the certificate of each site ends. This asks nginx, because a
# file that was replaced without a reload does not reach visitors.
sites=/rendered/sites.conf
stamp=/tmp/waf-certificates

ends() {
    end=$(timeout 5 openssl s_client -connect 127.0.0.1:8443 -servername "$1" < /dev/null 2>/dev/null |
        openssl x509 -noout -enddate 2>/dev/null)
    [ -n "$end" ] && date -d "${end#*=}" +%s
}

report() {
    list=
    # Each server block names its host first and then its certificate file.
    while IFS=';' read -r host file _; do
        id=${file##*/}
        when=$(ends "$host") && list="$list,\"${id%.crt}\":$when"
    done <<LIST
$(awk '$1 == "server_name" { host = $2 } $1 == "ssl_certificate" { print host $2 }' "$sites")
LIST
    [ -n "$list" ] && curl -fsS -o /dev/null --max-time 2 --unix-socket /run/waf/agent.sock \
        -H 'Content-Type: application/json' -d "{${list#,}}" \
        http://agent/internal/v1/certificates 2>/dev/null
}

follow() {
    last=0
    while sleep 5; do
        now=$(date +%s)
        # Every ten minutes, and soon after a certificate changes.
        [ $((now - last)) -ge 600 ] ||
            [ -n "$(find /certs -name '*.crt' -newer "$stamp" 2>/dev/null)" ] || continue
        touch "$stamp"
        # nginx needs a moment to show a certificate that was just installed.
        sleep 2
        report && last=$now
    done
}

while :; do
    (follow)
    sleep 5
done < /dev/null &
