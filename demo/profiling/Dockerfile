FROM owasp/modsecurity-crs:4.25-nginx-202612220412-lts@sha256:c304e1dcd7f64a910090df174f05cac7db7ecdd53d7571d4d59589353f8e3f0f
USER root
RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources && apt-get update && apt-get install -y --no-install-recommends libgoogle-perftools4t64 google-perftools binutils && rm -rf /var/lib/apt/lists/*
USER nginx
COPY --chmod=755 nginx /usr/local/bin/nginx
