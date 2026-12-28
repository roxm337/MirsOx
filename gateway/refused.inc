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
