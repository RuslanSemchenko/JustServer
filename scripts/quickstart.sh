#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

binary=${1:-build/justserver}
case "$binary" in
    /*) ;;
    *) binary="$root/$binary" ;;
esac

if [ ! -x "$binary" ]; then
    printf 'justserver executable not found: %s\nBuild it first (see docs/QUICKSTART.md).\n' \
        "$binary" >&2
    exit 1
fi

cert_dir=build/quickstart-certs
cert="$cert_dir/localhost.crt"
key="$cert_dir/localhost.key"
mkdir -p "$cert_dir"
umask 077
if [ ! -s "$cert" ] || [ ! -s "$key" ]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
        -subj '/CN=localhost' \
        -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
        -keyout "$key" -out "$cert"
fi
chmod 600 "$key"

exec "$binary" -c config/quickstart.conf