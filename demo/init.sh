#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
umask 077
# Never follow a link while creating credentials or changing their permissions.
for path in .env .runtime .runtime/* .runtime/metrics/* .runtime/certs/*; do
    if [ -L "$path" ]; then
        echo "Refusing a symbolic link during setup: $path" >&2
        exit 1
    fi
done
mkdir -p .runtime/certs
chmod 700 .runtime
shared=${WAF_SHARED_TOKENS:-$(sed -n 's/^WAF_SHARED_TOKENS=//p' .env 2>/dev/null | tail -n 1 | tr -d "\"'" | cut -c1)}
# Docker creates a missing mount source as root. Replace it while it is still empty.
if [ -d .runtime/metrics ] && [ ! -w .runtime/metrics ]; then
    rmdir .runtime/metrics
fi
mkdir -p .runtime/metrics
chmod 755 .runtime/metrics
for name in db_password admin_token viewer_token metrics/token; do
    path=".runtime/$name"
    case $name in
        admin_token | viewer_token)
            # Compose needs both files. They stay empty while shared tokens are off.
            if [ "${shared:-1}" != 1 ]; then
                [ -e "$path" ] || : > "$path"
            elif [ ! -s "$path" ]; then
                rm -f "$path"
            fi
            ;;
    esac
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
