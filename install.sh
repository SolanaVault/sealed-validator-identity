#!/usr/bin/env bash
# Install svi from this checkout. Idempotent; never overwrites your config or sealed file.
#   sudo ./install.sh        /usr/local/sbin/svi -> this checkout, /etc/svi/svi.conf skeleton
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
SRC=$(cd "$(dirname "$0")" && pwd)
for b in age age-keygen openssl python3 shred findmnt; do command -v "$b" >/dev/null || { echo "missing $b (Debian/Ubuntu: apt install $b)"; exit 1; }; done
openssl genpkey -algorithm ed25519 >/dev/null 2>&1 || { echo "this openssl has no Ed25519 (need OpenSSL 1.1.1+)"; exit 1; }
[ "$(findmnt -no FSTYPE --target /run)" = tmpfs ] || echo "WARNING: /run is not tmpfs here: set SVI_RUN to a tmpfs path"
ln -sfn "$SRC/bin/svi" /usr/local/sbin/svi
install -d -m 700 /etc/svi
[ -e /etc/svi/svi.conf ] || { install -m 600 "$SRC/config/svi.conf.example" /etc/svi/svi.conf; echo "created /etc/svi/svi.conf"; }
echo "installed: $(svi version). Next: svi init, then svi seal /path/to/identity.json"
