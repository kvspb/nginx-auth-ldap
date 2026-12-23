#!/bin/sh
# Compares the stable and the mainline nginx the project is tested and its
# images are built with (NGINX_VERSIONS in the Makefile) with the current
# releases of nginx.org (see "make check-nginx"). Exits with 1 when one is
# behind, with 2 when the versions cannot be read.
set -eu

cd "$(dirname "$0")/.."

page=$(curl -fsSL https://nginx.org/en/download.html)
# The first archive after each heading: "Mainline version", "Stable version".
current() {
    echo "${page}" | grep -oE '(Mainline|Stable) version|nginx-[0-9]+\.[0-9]+\.[0-9]+' \
        | sed -n "/^$1 version\$/{n;s/^nginx-//p;q;}"
}
# The oldest supported release, stable, mainline.
ours=$(sed -n 's/^NGINX_VERSIONS ?= //p' Makefile)

status=0
check() {
    if [ -z "$2" ] || [ -z "$3" ]; then
        echo "check-nginx: cannot read the $1 version (ours \"$2\", nginx.org \"$3\")" >&2
        exit 2
    fi
    if [ "$2" = "$3" ]; then
        echo "check-nginx: $1 $2 is current"
    else
        echo "check-nginx: $1 is $3 on nginx.org, the project uses $2:" \
            "see https://nginx.org/en/CHANGES and security_advisories.html" >&2
        status=1
    fi
}
check stable "$(echo "${ours}" | cut -s -d' ' -f2)" "$(current Stable)"
check mainline "$(echo "${ours}" | cut -s -d' ' -f3)" "$(current Mainline)"
exit "${status}"
