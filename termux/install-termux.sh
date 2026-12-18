#!/bin/sh
set -eu

PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
CONFIG_DIR="${HOME:-/data/data/com.termux/files/home}/.config/wlanctl"
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

install -d -m 0700 "$PREFIX/bin" "$CONFIG_DIR"
install -m 0755 "$SCRIPT_DIR/wlanctl.py" "$PREFIX/bin/wlanctl"

if [ ! -f "$CONFIG_DIR/config.json" ]; then
  cp "$SCRIPT_DIR/config.example.json" "$CONFIG_DIR/config.json"
  chmod 0600 "$CONFIG_DIR/config.json"
fi
