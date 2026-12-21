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

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p "$PREFIX/bin" "$PREFIX/lib" "$PREFIX/include" "$PREFIX/share"

for sub in bin lib include share; do
    if [[ -d "$SCRIPT_DIR/$sub" ]]; then
        cp -a "$SCRIPT_DIR/$sub/." "$PREFIX/$sub/"
    fi
done

chmod 0755 "$PREFIX/bin/ugarit-admin" "$PREFIX/bin/ugarit-server" "$PREFIX/bin/ugarit-cli"
echo "Installed Ugarit-DBMS into $PREFIX"
