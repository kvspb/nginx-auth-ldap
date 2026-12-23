# The official nginx image with this module as a dynamic module, loaded
# from nginx.conf. Built from the repository root:
#
#   docker build -f packaging/docker/Dockerfile --build-arg NGINX_VERSION=1.30.9 .
#
# The same recipe as in README.md ("Docker").
ARG NGINX_VERSION=1.30.9

FROM nginx:${NGINX_VERSION} AS build
ARG NGINX_VERSION
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl gcc gnupg libc6-dev libldap-dev libpcre2-dev libssl-dev make zlib1g-dev
COPY config LICENSE /src/nginx-auth-ldap/
COPY src /src/nginx-auth-ldap/src
COPY packaging/docker/nginx-keys.asc /src/nginx-auth-ldap/packaging/docker/
WORKDIR /src
# The compiler and linker options are the hardening ones of the image's nginx.
RUN archive="nginx-${NGINX_VERSION}.tar.gz" \
    && curl -fsSL --remote-name-all "https://nginx.org/download/${archive}" \
        "https://nginx.org/download/${archive}.asc" \
    && gpg --batch --import nginx-auth-ldap/packaging/docker/nginx-keys.asc \
    && gpg --batch --verify "${archive}.asc" "${archive}" \
    && tar -xzf "${archive}" \
    && cd "nginx-${NGINX_VERSION}" \
    && ./configure --with-compat --with-http_ssl_module \
        --with-cc-opt="-O2 -fstack-protector-strong -fstack-clash-protection -D_FORTIFY_SOURCE=2" \
        --with-ld-opt="-Wl,-z,relro -Wl,-z,now" \
        --add-dynamic-module=/src/nginx-auth-ldap \
    && make modules

FROM nginx:${NGINX_VERSION}
RUN apt-get update \
    && apt-get install -y --no-install-recommends libldap2 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/nginx-*/objs/ngx_http_auth_ldap_module.so /usr/lib/nginx/modules/
COPY LICENSE README.md CHANGELOG.md example.conf /usr/share/doc/nginx-auth-ldap/
RUN sed -i '1i load_module modules/ngx_http_auth_ldap_module.so;' /etc/nginx/nginx.conf
LABEL org.opencontainers.image.title="nginx with nginx-auth-ldap" \
      org.opencontainers.image.description="nginx with the LDAP authentication module loaded" \
      org.opencontainers.image.source="https://github.com/kvspb/nginx-auth-ldap" \
      org.opencontainers.image.licenses="BSD-2-Clause"
