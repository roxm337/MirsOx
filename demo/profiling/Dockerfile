FROM owasp/modsecurity-crs:4.25.2-nginx-202612090212-lts
USER root
RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources && apt-get update && apt-get install -y --no-install-recommends libgoogle-perftools4t64 google-perftools binutils && rm -rf /var/lib/apt/lists/*
USER nginx
COPY --chmod=755 nginx /usr/local/bin/nginx
