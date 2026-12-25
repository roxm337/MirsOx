#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
umask 077
mkdir -p .runtime/certs
chmod 700 .runtime
for name in db_password admin_token viewer_token; do
    path=".runtime/$name"
    if [ ! -e "$path" ]; then
        openssl rand -hex 32 > "$path"
    fi
    # Compose mounts individual files into non-root containers.
    chmod 444 "$path"
done
python3 demo/service_secrets.py
for site in shop community; do
    file=".runtime/certs/$site"
    if [ ! -f "$file.key" ] || ! openssl x509 -in "$file.crt" -noout -checkend 86400 >/dev/null 2>&1; then
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
            -keyout "$file.key" -out "$file.crt" -days 30 -subj "/CN=$site.test" \
            -addext "subjectAltName=DNS:$site.test"
    fi
    chmod 444 "$file.crt" "$file.key"
done
chmod 755 .runtime/certs
cat .runtime/certs/*.crt > .runtime/demo-ca.pem
