#!/usr/bin/env bash
# Remove RustyDPI: stops the service, takes its entries out of /etc/hosts, drops its nftables table,
# and deletes /opt/rustydpi, /var/lib/rustydpi, the service, the link and the menu/autostart entries.
set -euo pipefail
pkill -u "$USER" -f '/opt/rustydpi/rustydpi --tray' 2>/dev/null || true
if [ -x /opt/rustydpi/rustydpi ]; then
  sudo /opt/rustydpi/rustydpi --uninstall
else
  echo "RustyDPI isn't installed (/opt/rustydpi/rustydpi missing)."
fi
