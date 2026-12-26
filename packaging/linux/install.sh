#!/usr/bin/env bash
set -euo pipefail

PREFIX="/usr/local"
PREFIX_SET=0
NONINTERACTIVE=0
FORCE_WIZARD=0
SERVICE=0
CONNECTORS=""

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
        --service)
            SERVICE=1
            shift
            ;;
        --connectors)
            CONNECTORS="$2"
            shift 2
            ;;
        --connectors=*)
            CONNECTORS="${1#--connectors=}"
            shift
            ;;
        --wizard)
            FORCE_WIZARD=1
            shift
            ;;
        *)
            echo "Unknown option: $1" >&2
            echo "Usage: $0 [--prefix <dir>] [--yes] [--service] [--wizard] [--connectors <name,name,...|all>]" >&2
            exit 2
            ;;
    esac
done

if [[ "$SERVICE" -eq 1 && "$(id -u)" -ne 0 ]]; then
    echo "--service needs root" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# The folder of each connector has its files as they go into the prefix.
available_connectors() {
    local dir
    for dir in "$SCRIPT_DIR"/connectors/*/; do
        dir="$(basename "$dir")"
        [[ "$dir" == client || "$dir" == "*" ]] || echo "$dir"
    done
}

run_wizard() {
    echo "============================================================"
    echo " [Step 1/6] Welcome to the UgaritDB Setup Wizard"
    echo "============================================================"
    echo "This wizard installs UgaritDB (server, admin, cli, SDK)."
    echo ""

    echo " [Step 2/6] License Agreement"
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

    echo " [Step 3/6] Destination Directory"
    read -r -p "Install prefix [$PREFIX]: " chosen
    if [[ -n "${chosen:-}" ]]; then
        PREFIX="$chosen"
    fi
    echo ""

    echo " [Step 4/6] Connectors"
    for name in $(available_connectors); do
        read -r -p "Install $(cat "$SCRIPT_DIR/connectors/$name.txt")? [y/N]: " ans
        case "${ans:-}" in
            [yY]|[yY][eE][sS]) CONNECTORS="$CONNECTORS,$name" ;;
            *) ;;
        esac
    done
    echo ""

    echo " [Step 5/6] Ready to Install"
    echo "  Target prefix: $PREFIX"
    echo "  Connectors:    ${CONNECTORS#,}"
    read -r -p "Proceed with installation? [Y/n]: " go
    case "${go:-Y}" in
        [nN]|[nN][oO]) echo "Installation cancelled."; exit 1 ;;
        *) ;;
    esac
}

if [[ "$FORCE_WIZARD" -eq 1 ]] || { [[ "$NONINTERACTIVE" -eq 0 ]] && [[ "$PREFIX_SET" -eq 0 ]] && [[ -t 0 ]]; }; then
    run_wizard
fi

if [[ "$CONNECTORS" == all ]]; then
    CONNECTORS="$(available_connectors)"
fi
CONNECTORS="$(echo ${CONNECTORS//,/ })"
AVAILABLE="$(echo $(available_connectors))"
for name in $CONNECTORS; do
    if [[ " $AVAILABLE " != *" $name "* ]]; then
        echo "Unknown connector: $name. Available: $AVAILABLE" >&2
        exit 2
    fi
done

mkdir -p "$PREFIX/bin" "$PREFIX/lib" "$PREFIX/include" "$PREFIX/share"
for sub in bin lib include share; do
    if [[ -d "$SCRIPT_DIR/$sub" ]]; then
        cp -a "$SCRIPT_DIR/$sub/." "$PREFIX/$sub/"
    fi
done

for name in $CONNECTORS; do
    cp -a "$SCRIPT_DIR/connectors/$name/." "$PREFIX/"
    case "$name" in
        go|rust) cp -a "$SCRIPT_DIR/connectors/client/." "$PREFIX/" ;;
    esac
done

chmod 0755 "$PREFIX/bin/ugarit-admin" "$PREFIX/bin/ugarit-server" "$PREFIX/bin/ugarit-cli"
echo "============================================================"
echo " [Step 6/6] UgaritDB Installation Complete"
echo "============================================================"
echo "Installed to: $PREFIX"
echo "Binaries:     $PREFIX/bin/ugarit-{admin,server,cli}"
if [[ -n "$CONNECTORS" ]]; then
    PREFIX="$(cd "$PREFIX" && pwd)"
    echo "Connectors:   $CONNECTORS, see the README files in $PREFIX/share/ugarit-dbms/connectors"
    if [[ " $CONNECTORS " == *" odbc "* ]]; then
        if [[ "$(id -u)" -eq 0 ]] && command -v odbcinst >/dev/null; then
            sh "$PREFIX/share/ugarit-dbms/connectors/odbc/ugarit-odbc-register" add "$PREFIX/lib/libugaritodbc.so"
        else
            echo "ODBC driver:  not registered. Install unixODBC, then run as root:"
            echo "    sh $PREFIX/share/ugarit-dbms/connectors/odbc/ugarit-odbc-register add $PREFIX/lib/libugaritodbc.so"
        fi
    fi
fi

if [[ "$SERVICE" -eq 1 ]]; then
    # The unit names the programs of the packages. Point it at this prefix.
    PREFIX="$(cd "$PREFIX" && pwd)"
    LINUX_DIR="$SCRIPT_DIR/share/ugarit-dbms/linux"
    sh "$LINUX_DIR/ugarit-dbms-setup" "$PREFIX/bin" "$LINUX_DIR/ugarit-server.conf.example"
    mkdir -p /etc/systemd/system
    sed "s|/usr/bin/ugarit-server|$PREFIX/bin/ugarit-server|" "$LINUX_DIR/ugarit-dbms.service" \
        > /etc/systemd/system/ugarit-dbms.service
    chmod 0644 /etc/systemd/system/ugarit-dbms.service
    if [[ -d /run/systemd/system ]]; then
        systemctl daemon-reload
    fi
else
    echo "Service:      not installed. Run install.sh --service as root to add it."
fi
