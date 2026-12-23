# LDAP authentication module for nginx

`ngx_http_auth_ldap_module` protects nginx locations with HTTP Basic
authentication and checks the credentials against one or more LDAP servers.
It finds the user's entry with a search (or builds its DN from a template),
checks optional user and group rules, and verifies the password by binding
as that entry. All LDAP traffic is asynchronous, runs over a pool of
persistent connections per worker, and never blocks the nginx event loop.

- [How a request is checked](#how-a-request-is-checked)
- [Build and install](#build-and-install)
- [Quick start](#quick-start)
- [Directive reference](#directive-reference)
- [Examples](#examples)
- [Behaviour notes](#behaviour-notes)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Testing](#testing)
- [Changes](#changes)
- [Credits and license](#credits-and-license)

## How a request is checked

A location is protected when it has [`auth_ldap`](#auth_ldap) with a realm
and [`auth_ldap_servers`](#auth_ldap_servers) with the names of one or more
[`ldap_server`](#ldap_server) blocks. For each request the module:

1. Reads the `Authorization: Basic` header. Without one, or with an empty
   password, it answers `401 Unauthorized` with
   `WWW-Authenticate: Basic realm="...", charset="UTF-8"` and does not
   contact LDAP.
2. Tries the servers of the location in the order they are listed. For each
   server:
   1. **Cache.** With [`auth_ldap_cache_enabled on`](#auth_ldap_cache_enabled),
      an allow cached by any server of the location admits the user at once.
      A cached deny for this server skips to the next server.
   2. **Search.** On a pooled connection, which is bound as
      [`binddn`](#binddn) (or anonymously), the module searches below the
      base DN of the [`url`](#url) for
      `(&<url filter>(<login attribute>=<login>))`, with the login escaped.
      The search must find exactly one entry; its DN is the user DN. With
      [`require valid_user <template>`](#require) there is no search: the
      template gives the user DN.
   3. **`require user`.** Each [`require user`](#require) DN is compared with
      the user DN as a DN.
   4. **`require group`.** For each [`require group`](#require) DN the module
      reads the group entry with the filter `(<group_attribute>=<value>)`,
      where the value is the user DN with
      [`group_attribute_is_dn on`](#group_attribute_is_dn) or the login
      otherwise. The group matches when its entry is returned.
   5. **Decision.** With [`satisfy any`](#satisfy) (the default) one matching
      `require user` or `require group` rule is enough; with `satisfy all`
      every rule must match. A server without such rules accepts every user
      it finds.
   6. **Bind.** The module binds as the user DN with the password. Even when
      the rules matched, a wrong password denies the user.
   7. **Rebind.** The connection binds as `binddn` again before it serves the
      next request.
3. Allows the request as soon as one server allows it. A server that cannot
   decide is left for the next one: it has no connection bound as `binddn`
   and its last connection attempt failed (unless it is the last server; a
   server that is still connecting is waited for), it does not finish
   within its
   [`request_timeout`](#request_timeout), the connection broke, or it
   answered busy, unavailable or over a limit, or with a referral. When every server denies the
   user, the answer is `401`; when a server could not decide and no later
   server allows, it is `503 Service Unavailable`, as the credentials may be
   right.

Each nginx worker opens [`connections`](#connections) connections to every
`ldap_server` when it starts, keeps them open, and reconnects them after
[`reconnect_timeout`](#reconnect_timeout) when they fail. A request that
finds every connection of a server busy waits for one.

## Build and install

### Packages

Every release carries packages for the `nginx` package of these
distributions, for amd64 and arm64, on its
[release page](https://github.com/kvspb/nginx-auth-ldap/releases):

| Distribution | Its nginx | Package |
|---|---|---|
| Debian 12 (bookworm) | 1.22.1 | `libnginx-mod-http-auth-ldap` |
| Debian 13 (trixie) | 1.26.3 | `libnginx-mod-http-auth-ldap` |
| Ubuntu 24.04 (noble) | 1.24.0 | `libnginx-mod-http-auth-ldap` |
| Fedora 43 | 1.30.6 | `nginx-mod-http-auth-ldap` |
| Fedora 44 | 1.30.9 | `nginx-mod-http-auth-ldap` |
| AlmaLinux, Rocky Linux, RHEL 10 | 1.26.3 | `nginx-mod-http-auth-ldap` |

The package enables the module (`/etc/nginx/modules-enabled` on Debian and
Ubuntu, `/usr/share/nginx/modules` on the others); reload nginx after
installing it:

```sh
apt install ./libnginx-mod-http-auth-ldap_1.4.1-1+deb12_amd64.deb
dnf install ./nginx-mod-http-auth-ldap-1.4.1-1.fc44.x86_64.rpm
```

A package depends on the exact build of nginx it was made for
(`nginx-abi-1.22.1-7`, `nginx(abi) = 1.30.9`), so the package manager
refuses a module that nginx would not load. When the distribution moves
`nginx` to another version, take the package of a newer release of this
module or a rebuilt one of the same release (a higher revision, `1.4.1-2`),
or build it as below. Ubuntu 22.04 (nginx 1.18) and Enterprise
Linux 9 (nginx 1.20 by default) are older than this module supports.

The release also has the source archive and `SHA256SUMS`. Every file is
attested by the GitHub build that made it; check one with
`sha256sum -c SHA256SUMS --ignore-missing` or
`gh attestation verify <file> --repo kvspb/nginx-auth-ldap`.

### From source

Requirements:

- nginx 1.22 or newer, built from source.
- The OpenLDAP client library and its headers (`libldap`, `liblber`): the
  module uses OpenLDAP-specific calls, so other LDAP SDKs do not work.
  Debian and Ubuntu: `libldap-dev` (`libldap2-dev` on older releases);
  Fedora, RHEL: `openldap-devel`; Alpine: `openldap-dev`; FreeBSD:
  `net/openldap26-client`. `./configure` looks for it in the default paths
  and under `/usr/local`, `/usr/pkg`, `/opt/local` and Homebrew's
  `openldap`, and stops with an error when it is missing; for another
  place, pass `--with-cc-opt=-I<dir>/include --with-ld-opt=-L<dir>/lib`.
- OpenSSL 1.1 or 3 and its headers, for `ldaps://` and certificate checks.
  nginx must be built with OpenSSL (for example with
  `--with-http_ssl_module`); otherwise `ldaps://` URLs are rejected.

Get the source, from git or as the archive of a release:

```sh
git clone https://github.com/kvspb/nginx-auth-ldap.git
curl -fsSL https://github.com/kvspb/nginx-auth-ldap/archive/refs/tags/v1.4.1.tar.gz | tar -xz
```

### Static module

Build it into the nginx binary from the nginx source directory:

```sh
./configure --with-http_ssl_module --add-module=/path/to/nginx-auth-ldap
make
make install
```

### Dynamic module

Build it as a loadable module. It must be built against the same nginx
version as the binary that loads it, with compatible configure arguments
(`--with-compat`, or the arguments of that binary shown by `nginx -V`).
Keep `--with-http_ssl_module`: without it the module is built without TLS
and rejects `ldaps://` urls and `starttls`.

```sh
./configure --with-compat --with-http_ssl_module \
    --add-dynamic-module=/path/to/nginx-auth-ldap
make modules
cp objs/ngx_http_auth_ldap_module.so /usr/lib/nginx/modules/
```

Load it at the top of `nginx.conf`, in the main context:

```nginx
load_module modules/ngx_http_auth_ldap_module.so;

events {
}

http {
    ldap_server directory {
        url "ldap://ldap.example.com/ou=people,dc=example,dc=com?uid?sub?(objectClass=inetOrgPerson)";
    }
}
```

The path is relative to the nginx prefix; use the directory where your
distribution keeps modules. Without `load_module`, nginx rejects the
configuration with `unknown directive "ldap_server"`.

### Debian and Ubuntu

A dynamic module for the `nginx` package of the distribution (Debian 12
and 13, Ubuntu 24.04), built from the nginx.org source of the same
version. The `nginx` of these distributions is configured with
`--with-compat`, so its other arguments need not be repeated:

```sh
apt-get install nginx curl gcc make libc6-dev libldap-dev libssl-dev libpcre2-dev zlib1g-dev
v=$(nginx -v 2>&1 | grep -o '[0-9]*\.[0-9]*\.[0-9]*')
curl -fsSL "https://nginx.org/download/nginx-${v}.tar.gz" | tar -xz
curl -fsSL https://github.com/kvspb/nginx-auth-ldap/archive/refs/tags/v1.4.1.tar.gz | tar -xz
cd "nginx-${v}"
./configure --with-compat --with-http_ssl_module \
    --add-dynamic-module=../nginx-auth-ldap-1.4.1
make modules
install -m 644 objs/ngx_http_auth_ldap_module.so /usr/lib/nginx/modules/
echo 'load_module modules/ngx_http_auth_ldap_module.so;' \
    > /etc/nginx/modules-enabled/50-mod-http-auth-ldap.conf
nginx -t && systemctl reload nginx
```

Rebuild the module whenever the `nginx` package moves to another nginx
version: nginx refuses to load a module built for another version. On a
machine that only runs the module, the build packages are not needed, only
the OpenLDAP library: `libldap-2.5-0` on Debian 12, `libldap2` on Debian 13
and Ubuntu 24.04.

### Docker

Ready images, the official nginx image with the module loaded, for amd64
and arm64:

| Image | nginx |
|---|---|
| `ghcr.io/kvspb/nginx-auth-ldap:latest`, `:1.4.1` | current stable |
| `ghcr.io/kvspb/nginx-auth-ldap:mainline` | current mainline |
| `ghcr.io/kvspb/nginx-auth-ldap:1.4.1-nginx1.30.9` | that version |

Check one with
`gh attestation verify oci://ghcr.io/kvspb/nginx-auth-ldap:1.4.1 --repo kvspb/nginx-auth-ldap`.

To build such an image yourself, add the module as a dynamic module built
against the nginx source of the same version. Run it from a directory that
holds this repository as `nginx-auth-ldap/`:

```dockerfile
ARG NGINX_VERSION=1.30.9

FROM nginx:${NGINX_VERSION} AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl gcc gnupg libc6-dev libldap-dev libpcre2-dev libssl-dev make zlib1g-dev
COPY nginx-auth-ldap /src/nginx-auth-ldap
WORKDIR /src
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
RUN sed -i '1i load_module modules/ngx_http_auth_ldap_module.so;' /etc/nginx/nginx.conf
```

Put the `ldap_server` blocks and the protected locations into
`/etc/nginx/conf.d/*.conf`, which the image includes in its `http` block.
`NGINX_VERSION` must name a tag of the image and a release on nginx.org,
whose signature is checked with the keys in `nginx-keys.asc`;
`libldap2` is the OpenLDAP library of the Debian release under the image.

## Quick start

A complete `nginx.conf` that admits every user of `ou=people` who gives the
right password:

```nginx
events {
}

http {
    ldap_server directory {
        url "ldap://ldap.example.com/ou=people,dc=example,dc=com?uid?sub?(objectClass=inetOrgPerson)";
        binddn "cn=nginx,ou=services,dc=example,dc=com";
        binddn_passwd "service-account-password";
        require valid_user;
    }

    server {
        listen 80;

        location / {
            auth_ldap "Restricted";
            auth_ldap_servers directory;
            root /var/www/html;
        }
    }
}
```

Check it with `nginx -t`, reload, and try it:

```sh
curl -i -u alice http://localhost/
```

## Directive reference

Time values use the nginx units (`ms`, `s`, `m`, `h`, ...); a number
without a unit is seconds.

### http level

#### ldap_server

```text
Syntax:  ldap_server name { ... }
Default: -
Context: http
```

Defines an LDAP server under a name that [`auth_ldap_servers`](#auth_ldap_servers)
refers to. The block takes the directives listed under
[ldap_server block](#ldap_server-block); [`url`](#url) is required. A block
must appear before every `auth_ldap_servers` that names it.

#### auth_ldap_cache_enabled

```text
Syntax:  auth_ldap_cache_enabled on | off;
Default: auth_ldap_cache_enabled off;
Context: http
```

Caches the outcome of each check in the memory of each worker. A cache entry
is keyed on the login, the password, the server and every `require` value as
the request expands it. Allows and denies are cached; errors and timeouts are
not. See [the cache notes](#cache).

#### auth_ldap_cache_expiration_time

```text
Syntax:  auth_ldap_cache_expiration_time time;
Default: auth_ldap_cache_expiration_time 10s;
Context: http
```

How long a cached outcome is used. At least `1s`; a smaller value fails the
configuration check. Checked only when the cache is enabled.

#### auth_ldap_cache_size

```text
Syntax:  auth_ldap_cache_size number;
Default: auth_ldap_cache_size 100;
Context: http
```

Number of cache entries per worker, at least 100. Entries are kept in
buckets of 8, so the number is rounded up to a multiple of 8; each takes
40 bytes, and an allowed login also keeps its DN and the values of
[`user_attributes`](#user_attributes) for the [variables](#variables).
When a bucket is full the oldest entry is replaced.

#### auth_ldap_servers_size

```text
Syntax:  auth_ldap_servers_size number;
Default: -
Context: http
```

Has no effect and is accepted only so that old configurations still load:
any number of `ldap_server` blocks can be defined. It used to set the
room allocated for them at first.

### location level

#### auth_ldap

```text
Syntax:  auth_ldap realm | off;
Default: auth_ldap off;
Context: http, server, location, limit_except
```

Turns LDAP authentication on with the given realm, which is sent in
`WWW-Authenticate: Basic realm="realm", charset="UTF-8"`, or off. The realm
may contain variables, and when it expands to `off` the check is off for
that request, as with `auth_basic`; quotes and backslashes in it are escaped.
The charset asks the browser to send the login and password in UTF-8
(RFC 7617), as the directory stores them; a client that sends ISO-8859-1
anyway cannot log in with a password that is not ASCII. Levels without
`auth_ldap` inherit it. `auth_ldap` without servers rejects every request
with `401` and logs
`"auth_ldap" requires one or more "auth_ldap_servers" in the same location`.

A `geo` or `map` variable turns the check off per client or per request,
without `if`:

```nginx
ldap_server corp {
    url "ldap://ldap.example.com/ou=people,dc=example,dc=com?uid?sub?(objectClass=inetOrgPerson)";
    include /etc/nginx/ldap/bind.conf;
}

geo $ldap_realm {
    default      "Restricted";
    192.0.2.0/24 off;
}

server {
    listen 80;

    location / {
        auth_ldap $ldap_realm;
        auth_ldap_servers corp;
        root /var/www/html;
    }
}
```

#### auth_ldap_servers

```text
Syntax:  auth_ldap_servers name ...;
Default: -
Context: http, server, location, limit_except
```

The `ldap_server` blocks to check, in order. The directive may be repeated;
the names add up in order. A level with its own `auth_ldap_servers` replaces
the list it would inherit. Every name must be defined by an earlier
`ldap_server` block. Without `auth_ldap` the list has no effect.

### ldap_server block

Every directive in the block except `require` takes exactly one value. An
unknown directive or a value of the wrong form fails the configuration check,
and so does a second `url`, a second `require valid_user` template, or a
second `ldap_server` block with the same name.

Older articles show directives such as `auth_ldap_url`, `auth_ldap_binddn`
or `auth_ldap_require`. They belong to version 0.1 (2011) and were replaced
in 2013 by the `ldap_server` blocks: their settings are now `url`, `binddn`
and `require` in an `ldap_server` block, and a location chooses the blocks
with `auth_ldap_servers`. For different
requirements per location, define one `ldap_server` block for each.
The cache directives belong to the `http` level, not to `ldap_server`.

#### url

```text
Syntax:  url ldap[s]://host[:port]/base_dn?attribute[,...]?scope?filter;
         url ldapi://socket_path/base_dn?attribute[,...]?scope?filter;
Default: -
```

Where and how to search for users (an RFC 4516 LDAP URL). Required.

- `ldap://` or `ldaps://` (LDAP over TLS 1.2 or 1.3). For StartTLS on
  `ldap://`, see `starttls`.
- `ldapi://`: LDAP over a Unix socket on the same host, as in ldap.conf(5).
  The host is the absolute path of the socket with every `/` written as
  `%2F`, for example `ldapi://%2Frun%2Fslapd%2Fldapi/dc=example,dc=com?uid?sub`.
  The path is required: the default of libldap is built into it and
  unknown to nginx. The nginx workers need write access to the socket.
  The module binds with `binddn` and `binddn_passwd` (or anonymously) and
  checks passwords with simple binds, as over TCP: SASL EXTERNAL, which
  ldapi setups often use for local root, is not supported. `starttls`,
  the `ssl_*` directives and `so_keepalive` do not apply.
- `host`: a host name, an IPv4 address, or an IPv6 address in brackets, for
  example `ldaps://[2001:db8::10]/...`. A host name is resolved once, when
  nginx reads the configuration; with several addresses each connection
  picks one at random. A name that does not resolve fails the check. To
  follow DNS changes without a reload, see [`resolve`](#resolve).
- `port`: defaults to 389 for `ldap://` and 636 for `ldaps://`.
- `base_dn`: the search base.
- `attribute`: the attribute that holds the login, for example `uid` or
  `sAMAccountName`. Required unless [`user_filter`](#user_filter) is set.
  Only the first attribute of a list is used, and `nginx -t` warns about
  the others: to find users by one of several attributes, use
  `user_filter`.
- `scope`: `base`, `one` or `sub` (also `onelevel`, `subtree`, `children`).
  The default is `base`, which only finds an entry that is the base DN
  itself: set `sub` or `one`.
- `filter`: an extra filter that every user entry must match, in
  parentheses, for example `(objectClass=inetOrgPerson)` or
  `(&(objectClass=person)(!(loginDisabled=TRUE)))`. It must be one balanced,
  parenthesized filter. Default `(objectClass=*)`.

Quote the value, and percent-encode characters that are special in a URL,
for example a space as `%20` and `?` as `%3F`.

#### user_filter

```text
Syntax:  user_filter filter;
Default: - (the attribute of the url)
```

The filter that finds the user by the login, instead of the attribute of
the `url`. `$remote_user` (or `${remote_user}`) stands for the login and
may appear several times; it is escaped as a filter value (RFC 4515), so a
login cannot change the filter. No other variable is allowed: write a
literal `$` as `\24`. The filter of the `url` still applies, and a login
that finds more than one entry is still refused. For example, log in with
the user name or the e-mail address:

```nginx
ldap_server corp {
    url "ldap://ldap.example.com/ou=people,dc=example,dc=com??sub?(objectClass=inetOrgPerson)";
    user_filter "(|(uid=$remote_user)(mail=$remote_user))";
    require valid_user;
}
```

Not together with a [`require valid_user`](#require) template, which builds
the DN without a search.

#### user_attributes

```text
Syntax:  user_attributes name ...;
Default: -
```

Attributes of the user entry that the user search fetches, for the
variables `$ldap_attr_<name>` (see [Variables](#variables)). A name is
letters and digits, starting with a letter, as an nginx variable name must
be; the case does not matter. Not together with a
[`require valid_user`](#require) template, which skips the search.

#### resolve

```text
Syntax:  resolve on | off;
Default: resolve off;
```

Resolves the host name of the `url` at run time, through the
[`resolver`](https://nginx.org/en/docs/http/ngx_http_core_module.html#resolver)
of the `http` block, before every connection to the server, instead of
once when nginx reads the configuration. The resolver keeps an answer for
its TTL, or for `valid=`. With several addresses each connection picks one
at random. A changed record is used when a connection is opened again:
connections are kept open, so a server that still answers at its old
address keeps them until they break or nginx reloads. A name that does not
resolve, or a resolver that does not answer within `resolver_timeout`,
makes the server unable to decide, like an unreachable one: the next
server is asked, or the answer is `503`. `nginx -t` then needs a
`resolver` in the `http` block, and no longer resolves the name itself.
Not for `ldapi://` urls, and not needed for an address in the `url`.

```nginx
resolver 127.0.0.53 valid=30s;

ldap_server corp {
    url "ldaps://ldap.example.com/ou=people,dc=example,dc=com?uid?sub";
    resolve on;
    require valid_user;
}
```

The certificate of an `ldaps://` server is still checked against the host
name of the `url`.

#### binddn

```text
Syntax:  binddn dn;
Default: - (anonymous bind)
```

The DN of the account that the module binds as to search for users and
groups. Use an account that can only read. Without `binddn` the connections
bind anonymously. With `binddn`, a password is required
(`binddn_passwd` or `binddn_passwd_file`).

#### binddn_passwd

```text
Syntax:  binddn_passwd password;
Default: -
```

The password of `binddn`. It is never logged. Keep it in a file that only
root can read, see [`include`](#include), or use `binddn_passwd_file`.

#### binddn_passwd_file

```text
Syntax:  binddn_passwd_file file;
Default: -
```

Reads the password of `binddn` from a file that holds only the password,
such as a Docker or Kubernetes secret or a systemd credential. A relative
path is relative to the directory of `nginx.conf`. The file is read when
nginx reads the configuration (by the master, as root), so a changed
password takes effect on the next reload. One line; a final newline is
dropped. A missing, unreadable or empty file, a file of more than one line
and a block with both `binddn_passwd` and `binddn_passwd_file` fail the
configuration check.

#### require

```text
Syntax:  require valid_user;
         require valid_user dn_template;
         require user dn;
         require group dn;
```

- `require valid_user` adds no rule: every user who is found and binds is
  accepted unless other `require` rules say otherwise. It may be left out.
- `require valid_user dn_template` builds the user DN from the template
  instead of searching, for example
  `require valid_user "uid=$remote_user,ou=people,dc=example,dc=com";`.
  `$remote_user` expands to the login escaped as an RDN value (RFC 4514), so
  a login cannot add RDNs or leave the template. A variable copied from the
  login by `set` or `map` is not escaped; the DN built from the template must
  still have the RDNs of the template, or the user is denied. Allowed once
  per block. The
  `url` is still required, with a login attribute, but no search is made
  with it.
- `require user dn` admits the user whose DN equals `dn`. May be repeated.
- `require group dn` admits members of the group `dn`, see
  [`group_attribute`](#group_attribute). May be repeated.

The values may contain nginx variables. They are expanded for each request;
a variable taken from the request lets the client choose the DN that is
required.

#### satisfy

```text
Syntax:  satisfy all | any;
Default: satisfy any;
```

With `any` one `require user` or `require group` rule must match; with `all`
every one must. This is not the nginx core
[`satisfy`](https://nginx.org/en/docs/http/ngx_http_core_module.html#satisfy)
directive, which combines access modules (see
[the example](#combining-with-satisfy-any-and-allowdeny)).

#### group_attribute

```text
Syntax:  group_attribute attribute;
Default: -
```

The attribute of a group entry that lists its members, for example `member`,
`uniqueMember` or `memberUid`. Required with `require group`.

#### group_attribute_is_dn

```text
Syntax:  group_attribute_is_dn on | off;
Default: group_attribute_is_dn off;
```

`on`: the group attribute holds member DNs (`member`, `uniqueMember`), so the
user DN is looked for. `off`: it holds logins (`memberUid`), so the login
from the request is looked for.

#### connections

```text
Syntax:  connections number;
Default: connections 1;
```

Number of connections each worker keeps open to the server, at least 1. A
request waits while every connection is busy, so raise it for busy sites.
The server sees `worker_processes` times this number of connections, for
each `ldap_server` that names it, and the old workers of a reload keep
theirs until they exit. A connection serves one request at a time, for
its search, bind and rebind (and group searches), so size it to the
number of uncached requests a worker checks at the same time; with the
cache on, most requests need no connection.

#### so_keepalive

```text
Syntax:  so_keepalive on | off | [idle]:[interval]:[count];
Default: so_keepalive 60s:10s:3;
```

TCP keepalive on the connections to the server. A firewall or NAT that
forgets an idle connection drops its packets without a word, and the next
request on it would wait for `request_timeout`. Keepalive probes find such
a connection while it is idle, and it is opened again. By default the first
probe goes out after 60 seconds without traffic, then every 10 seconds; after
3 unanswered probes the connection is given up. `on` keeps the timings of
the system (on Linux the first probe after 2 hours), `off` sends no probes.
As for the `so_keepalive` parameter of `listen`, a part left empty keeps the
system value, for example `so_keepalive 5m::;`. The timings need a system
that can set them per socket (Linux, FreeBSD); elsewhere only `on` and `off`
are accepted.

#### max_down_retries

```text
Syntax:  max_down_retries number;
Default: max_down_retries 0;
```

When a connection breaks while a request is using it (`ldap_result() failed
(-1: Can't contact LDAP server)`), reconnect at once instead of after
`reconnect_timeout`, up to this many times in a row. The count starts again
after a successful bind as `binddn`.

An idle connection that the server or a firewall closes (Active Directory
does after 15 minutes by default) is always opened again at once, at most
once per `reconnect_timeout`, and only logged at the `info` level:
`Server "..." closed the idle connection`.

#### connect_timeout

```text
Syntax:  connect_timeout time;
Default: connect_timeout 10s;
```

Timeout for opening a connection, including the TLS handshake for
`ldaps://`. Must be greater than 0.

#### bind_timeout

```text
Syntax:  bind_timeout time;
Default: bind_timeout 5s;
```

Timeout for the bind as `binddn` on a new connection. Must be greater than 0.

#### reconnect_timeout

```text
Syntax:  reconnect_timeout time;
Default: reconnect_timeout 10s;
```

How long to wait before a failed or closed connection is opened again. Must
be greater than 0. A connection closed while idle, or closed together with
a request that timed out, is opened again at once instead.

#### request_timeout

```text
Syntax:  request_timeout time;
Default: request_timeout 10s;
```

Time a request may spend on this server, including the wait for a free
connection, the searches and the binds. When it expires the request goes on
to the next server in `auth_ldap_servers`, with that server's
`request_timeout`; after the last server it is answered with
`503 Service Unavailable`. When only the bind back as `binddn` is not
answered in time, the answer to the user bind stands. Must be greater than 0.

#### starttls

```text
Syntax:  starttls on | off;
Default: starttls off;
```

For `ldap://`: ask for TLS with the StartTLS extended operation (RFC 4511,
section 4.14) right after connecting, and send the bind as `binddn` and
every search and user bind only over TLS. A server that refuses StartTLS or
does not complete the TLS handshake is treated as unreachable: the module
never falls back to plain LDAP. `ssl_check_cert`, `ssl_ca_file` and
`ssl_ca_dir` apply as for `ldaps://`. With an `ldaps://` url, `starttls on`
fails the configuration check.

#### ssl_check_cert

```text
Syntax:  ssl_check_cert on | off;
Default: ssl_check_cert off;
```

For `ldaps://` and `starttls on`: verify the server certificate. The chain
must lead to a trusted CA, and the certificate must name the host of the
`url`: a host name in a DNS subjectAltName, an address in an IP
subjectAltName. An IP subjectAltName does not match a host name, even one
that resolves to that address, and the subject CN is not used. With `off`
any certificate is accepted, which exposes passwords to a man in the
middle; nginx warns about a server that uses TLS and leaves
`ssl_check_cert` out when it reads the configuration.

#### ssl_ca_file

```text
Syntax:  ssl_ca_file file;
Default: -
```

Trust the CA certificates in this PEM file for `ssl_check_cert`. Use an
absolute path. With `ssl_ca_file` or `ssl_ca_dir` set, only these CAs are
trusted; without both, the default CA store of OpenSSL is used. A file that
cannot be loaded fails the configuration check. Only read for `ldaps://` or
`starttls on`, with `ssl_check_cert on`.

#### ssl_ca_dir

```text
Syntax:  ssl_ca_dir directory;
Default: -
```

Trust the CA certificates in this directory, which needs the hash links made
by `openssl rehash` (or `c_rehash`). Otherwise as `ssl_ca_file`; both may be
set.

#### referral

```text
Syntax:  referral on | off;
Default: -
```

Accepted for compatibility and ignored: referrals are never followed.
Following one made the LDAP library connect to any host a server named with
a blocking connect, outside the nginx event loop. A search answered with a
referral (the base DN is on another server) is answered with `503` and logged
as `Server "..." referred the user search to "..."`. Search references next
to the entries are skipped; when the user is not found, the first one is
logged: `User "..." not found on server "...", which referred to "..."`. With
Active Directory both usually mean that the `url` should point at the Global
Catalog (port 3268).

#### include

```text
Syntax:  include file | mask;
Default: -
```

Reads `ldap_server` directives from another file, for example the bind
credentials. A relative path is relative to the directory of `nginx.conf`.

### Variables

Once LDAP allowed the request, also from the cache:

- `$ldap_user_dn`: the DN of the user;
- `$ldap_attr_<name>`: the first value of an attribute named in
  [`user_attributes`](#user_attributes) of the server that allowed the
  request, for example `$ldap_attr_mail` or `$ldap_attr_displayName`. An
  attribute with several values gives the first one the server returns.

They are empty before the access phase (in `set` or `rewrite`), when the
request was not allowed by LDAP or `auth_ldap` is `off`, and for an
attribute that the entry does not have. Control characters in a value, CR
and LF among them, are written as `\xNN`, so a value cannot add a header.
Subrequests see the values of their main request. `$remote_user` stays the
login as the client sent it.

## Examples

Every example below is a complete `http` block body (or a complete
`nginx.conf`), and the test suite checks each one with `nginx -t`. Host
names, DNs and passwords are placeholders.

### Basic OpenLDAP

```nginx
ldap_server openldap {
    url "ldap://ldap.example.com/ou=people,dc=example,dc=com?uid?sub?(objectClass=inetOrgPerson)";
    binddn "cn=nginx,ou=services,dc=example,dc=com";
    binddn_passwd "service-account-password";
}

server {
    listen 80;

    location /private/ {
        auth_ldap "Private area";
        auth_ldap_servers openldap;
        root /var/www;
    }
}
```

### Active Directory

Search the Global Catalog (port 3268) by `sAMAccountName`. The bind account
may be given as a DN or as a user principal name. `\\` inside double quotes
is one backslash, so `"EXAMPLE\\nginx"` would also work.

```nginx
ldap_server ad {
    url "ldap://dc1.example.com:3268/dc=example,dc=com?sAMAccountName?sub?(&(objectCategory=person)(objectClass=user))";
    binddn "nginx@example.com";
    binddn_passwd "service-account-password";
    group_attribute member;
    group_attribute_is_dn on;
    require group "CN=Web Admins,OU=Groups,DC=example,DC=com";
}

server {
    listen 80;

    location / {
        auth_ldap "Example Corp";
        auth_ldap_servers ad;
        root /var/www/html;
    }
}
```

Ports and names:

| Port | Searches | TLS |
| --- | --- | --- |
| 389 | one domain | StartTLS (`starttls on`) |
| 636 | one domain | `ldaps://` |
| 3268 | the whole forest (Global Catalog) | StartTLS |
| 3269 | the whole forest (Global Catalog) | `ldaps://` |

- The base DN is the DN of the domain, most specific part first:
  `dc=corp,dc=example,dc=com` for `corp.example.com`. A base DN in another
  order names no entry, and the search finds nobody.
- On 389 and 636 a search of the domain also returns references to other
  partitions and domains. The module never follows them; a user from another
  domain is not found, and the log says where the server pointed (see
  [Troubleshooting](#troubleshooting)). Search the Global Catalog to find
  users of every domain.
- Login attribute: `sAMAccountName` for `jdoe`, or `userPrincipalName` for
  `jdoe@example.com`.
- `binddn` may be a DN, a user principal name (`nginx@example.com`) or a
  down-level name (`EXAMPLE\\nginx`).
- The Global Catalog only has complete `member` values for universal groups;
  to check global or domain local groups, use port 389 or 636 of a domain
  controller.

Nested groups: Active Directory resolves them with the matching rule
`LDAP_MATCHING_RULE_IN_CHAIN` (`1.2.840.113556.1.4.1941`). Either put it into
the filter of the `url`, so that only members of the group, directly or
through other groups, are found (the space is percent-encoded, as in any
`url`):

```nginx
ldap_server ad_nested {
    url "ldap://dc1.example.com:389/dc=example,dc=com?sAMAccountName?sub?(memberOf:1.2.840.113556.1.4.1941:=CN=Web%20Admins,OU=Groups,DC=example,DC=com)";
    binddn "nginx@example.com";
    binddn_passwd "service-account-password";
}
```

or use it as the group attribute, which keeps one `require group` line per
group:

```nginx
ldap_server ad_nested_groups {
    url "ldap://dc1.example.com:389/dc=example,dc=com?sAMAccountName?sub?(objectClass=user)";
    binddn "nginx@example.com";
    binddn_passwd "service-account-password";
    group_attribute "member:1.2.840.113556.1.4.1941:";
    group_attribute_is_dn on;
    require group "CN=Web Admins,OU=Groups,DC=example,DC=com";
}
```

The rule is specific to Active Directory; the test suite runs against
OpenLDAP and does not cover it.

### Groups

Groups that list member DNs (`groupOfNames` with `member`, `groupOfUniqueNames`
with `uniqueMember`), here with `satisfy all`: the user must be in both
groups.

```nginx
ldap_server staff {
    url "ldap://ldap.example.com/ou=people,dc=example,dc=com?uid?sub?(objectClass=inetOrgPerson)";
    binddn "cn=nginx,ou=services,dc=example,dc=com";
    binddn_passwd "service-account-password";
    group_attribute member;
    group_attribute_is_dn on;
    satisfy all;
    require group "cn=developers,ou=groups,dc=example,dc=com";
    require group "cn=vpn-users,ou=groups,dc=example,dc=com";
}

server {
    listen 80;

    location / {
        auth_ldap "Developers";
        auth_ldap_servers staff;
        root /var/www/html;
    }
}
```

POSIX groups (`posixGroup` with `memberUid`) list logins: one of the groups
is enough with the default `satisfy any`, and `alice` is admitted by name.

```nginx
ldap_server posix {
    url "ldap://ldap.example.com/ou=people,dc=example,dc=com?uid?sub?(objectClass=posixAccount)";
    binddn "cn=nginx,ou=services,dc=example,dc=com";
    binddn_passwd "service-account-password";
    group_attribute memberUid;
    group_attribute_is_dn off;
    require group "cn=admins,ou=groups,dc=example,dc=com";
    require group "cn=operators,ou=groups,dc=example,dc=com";
    require user "uid=alice,ou=people,dc=example,dc=com";
}

server {
    listen 80;

    location /admin/ {
        auth_ldap "Administration";
        auth_ldap_servers posix;
        root /var/www;
    }
}
```

FreeIPA keeps users under `cn=users,cn=accounts` and groups under
`cn=groups,cn=accounts`, with member DNs in `member`; its CA certificate is
`/etc/ipa/ca.crt` on an enrolled host:

```nginx
ldap_server ipa {
    url "ldaps://ipa.example.com/cn=users,cn=accounts,dc=example,dc=com?uid?sub?(objectClass=person)";
    binddn "uid=nginx,cn=sysaccounts,cn=etc,dc=example,dc=com";
    binddn_passwd "service-account-password";
    ssl_check_cert on;
    ssl_ca_file /etc/nginx/ldap/ca.pem;
    group_attribute member;
    group_attribute_is_dn on;
    require group "cn=web-admins,cn=groups,cn=accounts,dc=example,dc=com";
}
```

The module checks group entries, not a `memberOf` attribute of the user.
Nested groups are only resolved by Active Directory (see above).

### ldaps with certificate verification

The bind credentials come from a file that only root can read (the nginx
master process reads the configuration as root):

```nginx
# /etc/nginx/ldap/bind.conf
binddn "cn=nginx,ou=services,dc=example,dc=com";
binddn_passwd "service-account-password";
```

```nginx
ldap_server secure {
    url "ldaps://ldap.example.com/ou=people,dc=example,dc=com?uid?sub?(objectClass=inetOrgPerson)";
    include /etc/nginx/ldap/bind.conf;
    ssl_check_cert on;
    ssl_ca_file /etc/nginx/ldap/ca.pem;
}

ldap_server secure_ipv6 {
    url "ldaps://[2001:db8::10]:636/ou=people,dc=example,dc=com?uid?sub?(objectClass=inetOrgPerson)";
    include /etc/nginx/ldap/bind.conf;
    ssl_check_cert on;
    ssl_ca_dir /etc/nginx/ldap/certs;
}

server {
    listen 80;

    location / {
        auth_ldap "Restricted";
        auth_ldap_servers secure;
        root /var/www/html;
    }

    location /v6/ {
        auth_ldap "Restricted";
        auth_ldap_servers secure_ipv6;
        root /var/www;
    }
}
```

For an address in the `url`, the certificate needs that address as an IP
subjectAltName.

### StartTLS

The same verification on port 389, for servers that offer StartTLS instead
of ldaps:

```nginx
ldap_server starttls {
    url "ldap://ldap.example.com/ou=people,dc=example,dc=com?uid?sub?(objectClass=inetOrgPerson)";
    include /etc/nginx/ldap/bind.conf;
    starttls on;
    ssl_check_cert on;
    ssl_ca_file /etc/nginx/ldap/ca.pem;
}

server {
    listen 80;

    location / {
        auth_ldap "Restricted";
        auth_ldap_servers starttls;
        root /var/www/html;
    }
}
```

### Passing the user to the application

Users log in with their user name or e-mail address; the application gets
the canonical user name, the display name and the address.

```nginx
ldap_server corp {
    url "ldap://ldap.example.com/ou=people,dc=example,dc=com??sub?(objectClass=inetOrgPerson)";
    user_filter "(|(uid=$remote_user)(mail=$remote_user))";
    user_attributes uid displayName mail;
    require valid_user;
}

server {
    listen 80;

    location / {
        auth_ldap "Restricted";
        auth_ldap_servers corp;
        proxy_set_header X-Remote-User  $ldap_attr_uid;
        proxy_set_header X-Remote-Name  $ldap_attr_displayName;
        proxy_set_header X-Remote-Email $ldap_attr_mail;
        proxy_set_header Authorization  "";
        proxy_pass http://127.0.0.1:8080;
    }
}
```

`proxy_set_header Authorization ""` keeps the password from the
application. Values that the application must trust have to come from
nginx only: `proxy_set_header` replaces a header of the same name that the
client sent.

### Several servers

The servers are tried in order. A user who is not found, does not match the
rules or gives a wrong password on the first server is checked on the
second. This combines directories, and gives failover between replicas of
one directory:

```nginx
ldap_server primary {
    url "ldap://ldap1.example.com/ou=people,dc=example,dc=com?uid?sub?(objectClass=inetOrgPerson)";
    binddn "cn=nginx,ou=services,dc=example,dc=com";
    binddn_passwd "service-account-password";
    connections 4;
    request_timeout 3s;
}

ldap_server replica {
    url "ldap://ldap2.example.com/ou=people,dc=example,dc=com?uid?sub?(objectClass=inetOrgPerson)";
    binddn "cn=nginx,ou=services,dc=example,dc=com";
    binddn_passwd "service-account-password";
    connections 4;
    request_timeout 3s;
}

server {
    listen 80;

    location / {
        auth_ldap "Restricted";
        auth_ldap_servers primary replica;
        root /var/www/html;
    }
}
```

When the first server is unreachable or rejects `binddn`, a worker has no
connection to it and sends requests to the second server at once. When it
accepts connections but does not answer, each request waits for its
`request_timeout` before the second server is tried: keep it short. While a
server cannot decide and no later server allows, the answer is `503`, not
`401`, even when a later server denies the user: the unavailable server may
know them. As an alternative for a
replicated directory, a single `url` whose host name resolves to every
replica may suit better: each connection picks one of the addresses at
random whenever it connects, and a request uses any connection that is up.

### Cache

```nginx
auth_ldap_cache_enabled on;
auth_ldap_cache_expiration_time 5m;
auth_ldap_cache_size 1000;

ldap_server cached {
    url "ldap://ldap.example.com/ou=people,dc=example,dc=com?uid?sub?(objectClass=inetOrgPerson)";
    binddn "cn=nginx,ou=services,dc=example,dc=com";
    binddn_passwd "service-account-password";
}

server {
    listen 80;

    location / {
        auth_ldap "Restricted";
        auth_ldap_servers cached;
        root /var/www/html;
    }
}
```

### require valid_user with a DN template

No search and no service account: the user DN is built from the login.

```nginx
ldap_server template {
    url "ldap://ldap.example.com/ou=people,dc=example,dc=com?uid?sub";
    require valid_user "uid=$remote_user,ou=people,dc=example,dc=com";
}

server {
    listen 80;

    location / {
        auth_ldap "Restricted";
        auth_ldap_servers template;
        root /var/www/html;
    }
}
```

### Combining with satisfy any and allow/deny

Clients from the office network get in without credentials, everyone else
needs an LDAP login. `/public/` needs nothing.

```nginx
ldap_server corp {
    url "ldap://ldap.example.com/ou=people,dc=example,dc=com?uid?sub?(objectClass=inetOrgPerson)";
    binddn "cn=nginx,ou=services,dc=example,dc=com";
    binddn_passwd "service-account-password";
}

server {
    listen 80;
    root /var/www/html;

    auth_ldap "Corp";
    auth_ldap_servers corp;

    location / {
        satisfy any;
        allow 192.0.2.0/24;
        deny all;
    }

    location /public/ {
        auth_ldap off;
    }
}
```

The module runs after the other access modules of nginx (`allow`/`deny`,
`auth_basic`, `auth_request`): a client they admit under `satisfy any` costs
no LDAP request. With `auth_basic` and a password file next to `auth_ldap`,
users from either source get in, and the local users still do while the
directory cannot be reached:

```nginx
ldap_server corp {
    url "ldap://ldap.example.com/ou=people,dc=example,dc=com?uid?sub?(objectClass=inetOrgPerson)";
    include /etc/nginx/ldap/bind.conf;
}

server {
    listen 8080;
    root /var/www/html;

    location /admin/ {
        satisfy any;
        auth_ldap "Corp";
        auth_ldap_servers corp;
        auth_basic "Corp";
        auth_basic_user_file /etc/nginx/ldap/htpasswd;
    }
}
```

## Behaviour notes

### Responses

| Situation | Response |
| --- | --- |
| No `Authorization` header, not Basic, or empty password | `401` with `WWW-Authenticate`, LDAP is not asked |
| User not found, found twice, rules not met, wrong password, on every server | `401` with `WWW-Authenticate` |
| A server could not decide: the connection broke, or the server answered busy (51), unavailable (52), time or admin limit exceeded (3, 11), other (80) or with a referral (10); and no other server allowed | `503`, not cached |
| A server did not finish within its `request_timeout` (unreachable, every connection busy, slow) | `503` |
| Internal error, such as a failed memory allocation | `500` |

Empty passwords are rejected before LDAP is asked: many servers treat a
simple bind with an empty password as an anonymous bind that succeeds
(RFC 4513, section 5.1.2).

`error_page 401` replaces the response of the module and keeps its
`WWW-Authenticate` header. The error page is served by an internal redirect,
which runs the access phase again, so its location needs `auth_ldap off`;
otherwise it fails authentication too and nginx sends its built-in page:

```nginx
ldap_server corp {
    url "ldap://ldap.example.com/ou=people,dc=example,dc=com?uid?sub?(objectClass=inetOrgPerson)";
    include /etc/nginx/ldap/bind.conf;
}

server {
    listen 80;
    root /var/www/html;
    auth_ldap "Restricted";
    auth_ldap_servers corp;
    error_page 401 /errors/401.html;

    location /errors/ {
        auth_ldap off;
    }
}
```

Do not use `return` in a protected location: it runs in the rewrite phase,
before the access phase, so it answers without authentication. Serve content
or use `proxy_pass`, `try_files` and the like.

### Filter escaping and DN handling

- The login is escaped (RFC 4515) before it is placed into the user search
  filter, and so are the user DN or login placed into a group filter: `*`,
  `(`, `)`, `\` and NUL cannot change a filter.
- In a `require valid_user` template, `$remote_user` is escaped as an RDN
  value (RFC 4514). A login with a NUL byte is rejected. A DN built from the
  template must have as many RDNs, each with as many attribute-value pairs,
  as the template itself, so that no other variable can add one either. An
  empty DN, as from a `map` without a default, denies the user.
- `require user` DNs are compared with the user DN as DNs: both are
  normalized by OpenLDAP (spacing, escaping) and compared without regard to
  case, so `UID=alice, OU=People,DC=example,DC=com` matches
  `uid=alice,ou=people,dc=example,dc=com`.
- A `require group` value is used as the base DN of the group search. A value
  that is not a valid DN fails that server's check and is logged.
- The `url` filter comes from the configuration and is used as written; it is
  only checked to be one balanced, parenthesized filter. So is
  `user_filter`, apart from `$remote_user`, which is escaped.
- A user search that finds more than one entry is an error, not a match.

### Cache

- The cache lives in each worker; workers do not share it, and a reload
  empties it.
- A changed password or a removed account takes effect when the cached allow
  expires. A user who was denied stays denied until the cached deny expires,
  as long as the password is the same.
- The key holds an MD5 hash of the password, never the password.
- A cached allow keeps the user DN and the values of `user_attributes` from
  the time it was cached.

### What is logged

Passwords and `binddn_passwd` are never logged. At level `error` the module
logs, with the `http_auth_ldap:` prefix and the client address that nginx
adds to every line, one line for each server that denies a login:

- `User bind failed for "<login>" on server "<name>" (49: Invalid credentials)`:
  wrong password, or a locked or expired account;
- `Could not find user DN for "<login>" on server "<name>"`: no such user
  (and `User search for "<login>" returned more than one entry`);
- `User DN for "<login>" on server "<name>" is empty`: the
  `require valid_user` template gave no DN for the login;
- `User "<login>" does not meet the requirements of server "<name>"`: found,
  but not admitted by its `require user` / `require group` rules;
- `User "<login>" denied by the cache of server "<name>"`: a denial cached
  with `auth_ldap_cache_enabled on`.

In the login, and in a `require` DN that is not valid, quotes, backslashes
and control characters are written as `\xNN`, so a login cannot forge a log
line. These lines suit tools such as
fail2ban. The module also logs a group that the user is not a member of
(`ldap_search_ext() returned NULL result`, normal with `satisfy any`) and
connection, bind, TLS and certificate failures, and timeouts
(`Authentication timed out`). A successful login is not logged; the access
log has `$remote_user` for that.

nginx built with `--with-debug` and `error_log ... debug` also logs the
login, the search filters and the DNs.

### Configuration errors

`nginx -t` reports configuration errors with the `http_auth_ldap:` prefix
and refuses the configuration, for example:

- `no "url" in ldap_server "<name>"`;
- `unknown directive "<name>" in ldap_server`;
- `invalid number of arguments in "<directive>"`;
- `No user attribute specified in url of ldap_server "<name>"`,
  `No host specified in ...`, `Invalid port ... in ...`,
  `Invalid filter "..." in ...`;
- `Invalid user_filter "..."`, `only "$remote_user" can be used in
  user_filter ...`, `user_filter of ldap_server "<name>" does not use
  $remote_user`;
- `"resolve" in ldap_server "<name>" needs a "resolver" in the http block`,
  `"resolve" does not apply to the ldapi:// url of ldap_server "<name>"`;
- `invalid attribute name "..." in user_attributes`, `"user_attributes"
  need the user search, which a "require valid_user" template skips`;
- `"url" is duplicate`, `"user_filter" is duplicate`,
  `"user_attributes" is duplicate`,
  `"require valid_user" template is duplicate`,
  `duplicate ldap_server "<name>"`;
- `host not found in LDAP hostname "<host>"`;
- `invalid value "..." for require, it must be "valid_user", "user" or "group"`;
- `Server "<name>" has not been defined`, and `Using "auth_ldap_servers" when
  no "ldap_server" has been previously defined` when the order is wrong;
- `cannot load CA certificates from "<path>"`;
- `auth_ldap_cache_size cannot be smaller than 100 entries.`,
  `auth_ldap_cache_expiration_time cannot be smaller than 1000 ms.`

## Troubleshooting

The module writes to the nginx `error_log`, with the `http_auth_ldap:`
prefix; it has no log file of its own. Most messages are at the `error`
level, an idle connection that the server closed at `info`. For every step
of a request (the login, the filters, the DNs, the LDAP answers), build
nginx with `--with-debug` and set `error_log /var/log/nginx/error.log
debug;`.

Reproduce the module's search with `ldapsearch` from the nginx host:

```sh
ldapsearch -H ldap://ldap.example.com -D "cn=nginx,ou=services,dc=example,dc=com" -W \
    -b "ou=people,dc=example,dc=com" -s sub "(&(objectClass=inetOrgPerson)(uid=alice))" dn
```

| Log message | Likely cause |
| --- | --- |
| `Could not find user DN for "..."` | No such user, or a wrong base DN, scope, login attribute or filter. The scope defaults to `base`: add `?sub` to the `url`. |
| `ldap_search_ext() request failed (32: No such object)` | The base DN of the `url` names no entry; with Active Directory, check the order of the `dc=` parts. |
| `Invalid or missing scope string.` (from `nginx -t`) | The scope of the `url` is not `base`, `one` or `sub`, or a `?` of the `url` is missing or not percent-encoded. |
| `referred the user search to "..."`, `not found on server "...", which referred to "..."` | The entry is on another server, for example in another Active Directory domain: point the `url` at the Global Catalog (port 3268). |
| `User search for "..." returned more than one entry` | The login is not unique below the base DN: narrow the base or the filter. |
| `User bind failed for "..." on server "..." (49: Invalid credentials)` | Wrong password, or a locked or expired account. |
| `User "..." does not meet the requirements of server "..."` | The user is found, but not in the required groups or users of that server. |
| `Initial bind failed (49: Invalid credentials ...)` | Wrong `binddn` or `binddn_passwd`. The connection never becomes ready, so requests get `503`. |
| `Could not connect to "<address>" of ldap_server "..."`, `Unable to connect to LDAP server` | Host or port unreachable; the connection is retried every `reconnect_timeout`. |
| `Could not resolve "<host>" of ldap_server "..."` | With `resolve on`: the name does not resolve, or the `resolver` does not answer within `resolver_timeout`. The next server is asked; the name is resolved again every `reconnect_timeout`. |
| `Request timed out (state=...)` | The server accepted the connection but did not answer in time. |
| `Authentication timed out on server "..."` | The request hit that server's `request_timeout` and goes on to the next server; see the messages before it. |
| `Server "..." has no connection, trying the next server` | No connection to that server is bound as `binddn`: it is unreachable or rejects `binddn` (look for `Could not connect` or `Initial bind failed`). |
| `ldap_result() failed (-1: Can't contact LDAP server)` | A connection broke while a request was using it; the request is answered with 503. See `max_down_retries`. |
| `SSL handshake failed` | Not a TLS port, no common TLS version or cipher, or TLS on a plain `ldap://` port. |
| `Remote side presented invalid SSL certificate: error ...` | The chain does not lead to a CA in `ssl_ca_file` / `ssl_ca_dir` or the system store, for example `error 20, unable to get local issuer certificate`. The server logs the closed handshake as an unknown CA (TLS alert 48; Schannel event 36887 on Windows). |
| `... does not match address "..." ...` | The certificate does not name the host of the `url` in its subjectAltName: a host name needs a DNS entry, an address an IP entry. |
| `Incorrect group DN` | A `require group` value is not a valid DN. |
| `"auth_ldap" requires one or more "auth_ldap_servers"` | `auth_ldap` without `auth_ldap_servers` at the same or an outer level. |

If every group check fails, check that `group_attribute` is set, that
`group_attribute_is_dn` fits the attribute, and that `binddn` may read the
group entries.

The module does TLS through nginx and never follows referrals, so the
`TLS_*` and `REFERRALS` lines of the OpenLDAP client configuration
(`/etc/ldap/ldap.conf`, `/etc/openldap/ldap.conf`) do not apply to it.

A browser keeps the login and password it was given and sends them with
every request to the same site until it is closed; Basic authentication has
no logout. The module checks them on each request, so a changed password
or a removed account takes effect at once, or when the cached outcome
expires with `auth_ldap_cache_enabled on`; but the browser does not ask
again as long as they are still accepted.

## Security notes

- `ldap://` sends passwords in clear text. Use `ldaps://` with
  `ssl_check_cert on`; `ssl_check_cert` is off by default.
- Basic authentication sends the password with every request: serve
  protected locations over HTTPS.
- Bind as a service account that can only read the entries it needs, and
  keep `binddn_passwd` in an included file readable only by root.
- Logins are escaped in filters and DN templates; the `url` filter and the
  `require` values come from the configuration and are trusted. Do not put
  request variables into `require` values unless the client may choose them.
- Referrals are never followed.
- With the cache, revoking access takes up to
  `auth_ldap_cache_expiration_time`.
- Several servers in one location are alternatives: the user is admitted by
  the first one that allows, so each must be trusted as much as the others.

## Testing

The integration suite builds nginx with this module and sends real requests
against a real OpenLDAP server in Docker Compose; it needs only Docker and
`make`. See [tests/README.md](tests/README.md).

```sh
make test                                 # nginx 1.30.9
make test PYTEST_ARGS="-q -k groups"      # pytest arguments
make test NGINX_VERSION=1.22.1            # another nginx release
make test-matrix                          # 1.22.1, 1.30.9 and 1.31.11
make test-builds                          # dynamic module, Alpine (musl), OpenSSL 1.1.1
SANITIZE=1 make test                      # AddressSanitizer and UBSan build
NGINX_DEBUG=1 make test                   # --with-debug build
make coverage                             # report in tests/reports/coverage/
make mutate BASE=<git ref>                # mutation testing of the changed lines
make test-down                            # stop the LDAP server, drop the build cache
```

GitHub Actions runs the same checks on every pull request
(`.github/workflows/tests.yml`).

## Changes

See [CHANGELOG.md](CHANGELOG.md), including the notes on upgrading from
earlier versions. Releases follow [Semantic Versioning](https://semver.org/):
a release that changes how an existing configuration behaves or what it
accepts raises the major version. Each release is a `vX.Y.Z` tag, with its
source archive on the
[releases page](https://github.com/kvspb/nginx-auth-ldap/releases).

## Credits and license

Written by Valery Komarov, with contributions by Jiri Hruska, Victor Hahn
Castell and many others, upstream at
[kvspb/nginx-auth-ldap](https://github.com/kvspb/nginx-auth-ldap).

Copyright (C) 2011-2026 Valery Komarov, (C) 2013 Jiri Hruska,
(C) 2015-2016 Victor Hahn Castell. Distributed under the two-clause BSD
license, see [LICENSE](LICENSE).
