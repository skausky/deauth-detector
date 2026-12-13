#!/usr/bin/env bash
# Put a Wi-Fi adapter into monitor mode (or back) without airmon-ng.
#   sudo ./scripts/monitor-mode.sh wlan1 on [channel]
#   sudo ./scripts/monitor-mode.sh wlan1 off
set -euo pipefail

iface="${1:?usage: $0 <iface> on|off [channel]}"
action="${2:-on}"
channel="${3:-}"

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }

case "$action" in
  on)
    # NetworkManager will fight us for the interface otherwise.
    if command -v nmcli >/dev/null; then nmcli device set "$iface" managed no || true; fi
    ip link set "$iface" down
    iw dev "$iface" set type monitor
    ip link set "$iface" up
    [[ -n "$channel" ]] && iw dev "$iface" set channel "$channel"
    iw dev "$iface" info | grep -E "type|channel"
    ;;
  off)
    ip link set "$iface" down
    iw dev "$iface" set type managed
    ip link set "$iface" up
    if command -v nmcli >/dev/null; then nmcli device set "$iface" managed yes || true; fi
    echo "$iface back in managed mode"
    ;;
  *) echo "unknown action: $action" >&2; exit 1 ;;
esac
