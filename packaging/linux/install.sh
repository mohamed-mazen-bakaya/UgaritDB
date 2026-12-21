#!/usr/bin/env bash
set -euo pipefail

PREFIX="/usr/local"
PREFIX_SET=0
NONINTERACTIVE=0
FORCE_WIZARD=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --prefix)
            PREFIX="$2"
            PREFIX_SET=1
            shift 2
            ;;
        --prefix=*)
            PREFIX="${1#--prefix=}"
            PREFIX_SET=1
            shift
            ;;
        --yes|-y)
            NONINTERACTIVE=1
            shift
            ;;
        --wizard)
            FORCE_WIZARD=1
            shift
            ;;
        *)
            echo "Unknown option: $1" >&2
            echo "Usage: $0 [--prefix <dir>] [--yes] [--wizard]" >&2
            exit 2
            ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

run_wizard() {
    echo "============================================================"
    echo " [Step 1/5] Welcome to the Ugarit-DBMS Setup Wizard"
    echo "============================================================"
    echo "This wizard installs Ugarit-DBMS (server, admin, cli, SDK)."
    echo ""

    echo " [Step 2/5] License Agreement"
    if [[ -f "$SCRIPT_DIR/share/doc/UgaritDBMS/LICENSE" ]]; then
        head -n 12 "$SCRIPT_DIR/share/doc/UgaritDBMS/LICENSE"
        echo "..."
    fi
    read -r -p "Accept the License Agreement? [y/N]: " ans
    case "${ans:-}" in
        [yY]|[yY][eE][sS]) ;;
        *) echo "Installation cancelled."; exit 1 ;;
    esac
    echo ""

    echo " [Step 3/5] Destination Directory"
    read -r -p "Install prefix [$PREFIX]: " chosen
    if [[ -n "${chosen:-}" ]]; then
        PREFIX="$chosen"
    fi
    echo ""

    echo " [Step 4/5] Ready to Install"
    echo "  Target prefix: $PREFIX"
    read -r -p "Proceed with installation? [Y/n]: " go
    case "${go:-Y}" in
        [nN]|[nN][oO]) echo "Installation cancelled."; exit 1 ;;
        *) ;;
    esac
}

if [[ "$FORCE_WIZARD" -eq 1 ]] || { [[ "$NONINTERACTIVE" -eq 0 ]] && [[ "$PREFIX_SET" -eq 0 ]] && [[ -t 0 ]]; }; then
    run_wizard
fi

mkdir -p "$PREFIX/bin" "$PREFIX/lib" "$PREFIX/include" "$PREFIX/share"
for sub in bin lib include share; do
    if [[ -d "$SCRIPT_DIR/$sub" ]]; then
        cp -a "$SCRIPT_DIR/$sub/." "$PREFIX/$sub/"
    fi
done

chmod 0755 "$PREFIX/bin/ugarit-admin" "$PREFIX/bin/ugarit-server" "$PREFIX/bin/ugarit-cli"
echo "============================================================"
echo " [Step 5/5] Ugarit-DBMS Installation Complete"
echo "============================================================"
echo "Installed to: $PREFIX"
echo "Binaries:     $PREFIX/bin/ugarit-{admin,server,cli}"
