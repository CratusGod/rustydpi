#!/usr/bin/env bash
# Build RustyDPI and install it for the whole system: the program and zapret's nfqws in /opt/rustydpi,
# the systemd service (root: it edits /etc/hosts and adds one nftables table), /usr/local/bin/rustydpi,
# the app-menu entry and the tray at sign-in. Re-run to update.
#
#   packaging/linux/install.sh [--no-build]
#
# Building runs as you; only the install step asks for sudo. The program installs itself
# (rustydpi --install), the same code path as the Install button in its window.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD=1
while [ $# -gt 0 ]; do
  case "$1" in
    --no-build) BUILD=0; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

need() { command -v "$1" >/dev/null || { echo "missing: $1 ($2)" >&2; MISSING=1; }; }
MISSING=0
need cargo "sudo pacman -S rust"
need nft "sudo pacman -S nftables"
need curl "sudo pacman -S curl"
need bsdtar "sudo pacman -S libarchive"
[ "$MISSING" = 0 ] || exit 1
command -v zenity >/dev/null || echo "note: zenity is missing; the window's yes/no questions then answer no (sudo pacman -S zenity)"
command -v notify-send >/dev/null || echo "note: notify-send is missing; tray notices won't show (sudo pacman -S libnotify)"

if [ "$BUILD" = 1 ]; then
  echo "== fetching zapret (hash-checked)"
  "$ROOT/tools/fetch-zapret.sh"
  echo "== building"
  (cd "$ROOT" && cargo build --release)
fi
BIN="$ROOT/target/release/rustydpi"
[ -x "$BIN" ] || { echo "build first: $BIN missing" >&2; exit 1; }

echo "== installing (needs sudo)"
sudo "$BIN" --install

# The installer runs as root and can't start your tray; start it here, as you.
if [ -n "${WAYLAND_DISPLAY:-}${DISPLAY:-}" ] && ! pgrep -u "$USER" -f '/opt/rustydpi/rustydpi --tray' >/dev/null; then
  setsid -f /opt/rustydpi/rustydpi --tray >/dev/null 2>&1 || true
fi
echo
echo "Check: rustydpi --status    Window: rustydpi    Logs: journalctl -u rustydpi"
