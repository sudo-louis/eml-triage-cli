#!/usr/bin/env bash
set -euo pipefail

TARGET_SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")/src" && pwd)/eml_triage.py"
BIN_PATH="/usr/local/bin/eml-triage"

if [[ "${1:-}" == "--uninstall" ]]; then
    if [[ -L "$BIN_PATH" || -f "$BIN_PATH" ]]; then
        sudo rm -f "$BIN_PATH"
        echo "[+] Comando 'eml-triage' eliminado de $BIN_PATH"
    else
        echo "[!] No se encontró '$BIN_PATH'"
    fi
    exit 0
fi

if [[ ! -f "$TARGET_SCRIPT" ]]; then
    echo "[!] No se encontró $TARGET_SCRIPT" >&2
    exit 1
fi

chmod +x "$TARGET_SCRIPT"
sudo ln -sf "$TARGET_SCRIPT" "$BIN_PATH"
echo "[+] Comando 'eml-triage' instalado en $BIN_PATH apuntando a $TARGET_SCRIPT"