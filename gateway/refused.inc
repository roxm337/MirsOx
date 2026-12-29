location @refused {
    modsecurity off;
    add_header Retry-After $retry_seconds always;
    add_header Cache-Control no-store always;
    include /etc/waf/challenge.inc;
    if ($decision = path) { return 400; }
    if ($decision = quota) { return 429; }
    if ($decision = unavailable) { return 503; }
    return 403;
}
location @unavailable {
    modsecurity off;
    add_header Cache-Control no-store always;
    return 503;
}
# The verification endpoint. Both refusals look alike. One by CRS becomes an event. For a
# refused ticket, the agent has answered, and the collector only needs the ID.
location @unverified {
    modsecurity off;
    access_log /dev/stdout decisions if=$refused_by_inspection;
    access_log syslog:server=unix:/telemetry/edge.sock,nohostname,tag=edge event if=$refused_by_inspection;
    access_log syslog:server=unix:/telemetry/edge.sock,nohostname,tag=verify verification if=$upstream_status;
    add_header Cache-Control no-store always;
    return 403;
}
