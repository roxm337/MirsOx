FROM owasp/modsecurity-crs:4.25-nginx-202612290212-lts@sha256:ec8e998a8974e6d0f529090b3bc1419cd9e02cbfc896eb0485f20dbe0b7ae66d
USER root
RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources && apt-get update && apt-get install -y --no-install-recommends libgoogle-perftools4t64 google-perftools binutils && rm -rf /var/lib/apt/lists/*
USER nginx
COPY --chmod=755 nginx /usr/local/bin/nginx
