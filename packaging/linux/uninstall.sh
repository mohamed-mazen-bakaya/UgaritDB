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

rm -f "$PREFIX/bin/ugarit-admin" "$PREFIX/bin/ugarit-server" "$PREFIX/bin/ugarit-cli"
rm -f "$PREFIX/lib/libugarit_dbms.a" "$PREFIX/lib/libugarit_framework.a"
rm -rf "$PREFIX/include/ugarit"
rm -rf "$PREFIX/share/ugarit-dbms" "$PREFIX/share/doc/UgaritDBMS"
echo "Uninstalled Ugarit-DBMS from $PREFIX"
