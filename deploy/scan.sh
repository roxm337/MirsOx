#!/bin/sh
# Scan our own image and write its list of parts. Fails if a high or critical problem has a
# fix that we did not take. Problems without a fix are listed and do not fail.
# Usage: ./deploy/scan.sh docker:mirsox-agent:dev | registry:ghcr.io/owner/mirsox@sha256:...
set -eu
cd "$(dirname "$0")/.."
image=$1
platform=${2:-}
name=${3:-mirsox}
grype=ghcr.io/anchore/grype:v0.124.0@sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77
syft=ghcr.io/anchore/syft:v1.58.0@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03
# The vulnerability database takes several gigabytes. A full disk stops Docker for everyone.
free=$(($(df -Pk . | awk 'END { print $4 }') / 1048576))
if [ "$free" -lt 15 ]; then
    echo "This scan needs 15 GB of free disk space. Only $free GB are free" >&2
    exit 1
fi
mkdir -p dist
login=${DOCKER_CONFIG:-$HOME/.docker}/config.json
[ -f "$login" ] || login=/dev/null

tool() {
    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
        -v "$login:/login/config.json:ro" -e DOCKER_CONFIG=/login "$@"
}

tool "$syft" scan "$image" ${platform:+--platform "$platform"} -q -o spdx-json \
    > "dist/$name.spdx.json"
# A parts list without our own libraries would hide problems in them.
grep -q '"name": *"tokio"' "dist/$name.spdx.json" || {
    echo "The list of parts misses the Rust libraries" >&2
    exit 1
}
tool "$grype" "$image" ${platform:+--platform "$platform"} -q --only-fixed --fail-on high
echo "No high or critical problem with an available fix"
tool "$grype" "$image" ${platform:+--platform "$platform"} -q --only-notfixed
