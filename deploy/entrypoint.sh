#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
set -eu
umask 077
if [ "$#" -gt 0 ]; then
    exec onexus-server "$@"
fi
state=/var/lib/onexus/state
if [ ! -f "$state/config.json" ]; then
    : "${ONEXUS_HTTPS_ORIGIN:?请设置客户端访问的 HTTPS origin}"
    set -- init --data-dir "$state" --url "$ONEXUS_HTTPS_ORIGIN"
    if [ -n "${ONEXUS_PUBLIC_IPV4:-}" ]; then
        set -- "$@" --relay-ip "$ONEXUS_PUBLIC_IPV4"
    else
        set -- "$@" --no-relay
    fi
    if [ -n "${ONEXUS_TLS_CERT:-}" ] || [ -n "${ONEXUS_TLS_KEY:-}" ]; then
        : "${ONEXUS_TLS_CERT:?缺少证书路径}"
        : "${ONEXUS_TLS_KEY:?缺少私钥路径}"
        set -- "$@" --tls-cert "$ONEXUS_TLS_CERT" --tls-key "$ONEXUS_TLS_KEY"
    fi
    onexus-server "$@"
fi
exec onexus-server serve --config "$state/config.json"
