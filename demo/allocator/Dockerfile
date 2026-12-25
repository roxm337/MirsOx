FROM owasp/modsecurity-crs:4.25.2-nginx-202612090212-lts
USER root
RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources \
    && apt-get update \
    && apt-get install -y --no-install-recommends libtcmalloc-minimal4t64 \
    && rm -rf /var/lib/apt/lists/*
COPY --chmod=755 nginx /usr/local/bin/nginx
USER nginx
