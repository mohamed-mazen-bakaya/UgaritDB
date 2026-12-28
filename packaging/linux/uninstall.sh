#!/usr/bin/env bash
set -euo pipefail

PREFIX="/usr/local"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --prefix)
            PREFIX="$2"
            shift 2
            ;;
        --prefix=*)
            PREFIX="${1#--prefix=}"
            shift
            ;;
        *)
            echo "Unknown option: $1" >&2
            echo "Usage: $0 [--prefix <dir>]" >&2
            exit 2
            ;;
    esac
done

PREFIX="$(cd "$PREFIX" && pwd)"
UNIT=/etc/systemd/system/ugarit-dbms.service
if [[ -f "$UNIT" ]] && grep -qF "ExecStart=$PREFIX/bin/ugarit-server " "$UNIT"; then
    if [[ -d /run/systemd/system ]]; then
        systemctl disable --now ugarit-dbms.service
    fi
    rm -f "$UNIT"
    if [[ -d /run/systemd/system ]]; then
        systemctl daemon-reload
    fi
    echo "Kept /etc/ugarit-dbms and /var/lib/ugarit-dbms"
fi

REGISTER="$PREFIX/share/ugarit-dbms/connectors/odbc/ugarit-odbc-register"
if [[ -f "$REGISTER" && "$(id -u)" -eq 0 ]] && command -v odbcinst >/dev/null; then
    sh "$REGISTER" remove "$PREFIX/lib/libugaritodbc.so"
fi

rm -f "$PREFIX/bin/ugarit-admin" "$PREFIX/bin/ugarit-server" "$PREFIX/bin/ugarit-cli" "$PREFIX/bin/ugarit-pgproxy" "$PREFIX/bin/ugarit-mysqlproxy"
rm -f "$PREFIX/lib/libugarit_client.so" "$PREFIX/lib/libugaritodbc.so"
rm -f "$PREFIX/lib/libugarit_dbms.a" "$PREFIX/lib/libugarit_framework.a"
rm -rf "$PREFIX/include/ugarit"
rm -rf "$PREFIX/share/ugarit-dbms" "$PREFIX/share/doc/UgaritDBMS"
echo "Uninstalled UgaritDB from $PREFIX"
