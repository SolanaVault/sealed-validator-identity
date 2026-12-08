#!/usr/bin/env bash
# svi-collect - lists what a server runs at boot and while you unseal, with checksums.
#
# Not installed on the server: svi-attest sends this file over ssh on every run (`sudo bash -s`).
# A copy kept on the server could be changed by whoever changed the server. svi-attest stores the
# list off the server and compares. Arguments: extra paths to include.
#
# Output, one item per line (sorted):
#   H <sha256> <path>                 regular file contents
#   M <type> <mode> <uid:gid> <path>  metadata (type f/d/l; for l also "-> target")
#   B <sha256> <what>                 raw bytes: first MiB of each disk, EFI partitions not mounted
#   E <line>                          firmware boot entries and order (efibootmgr -v)
#   K <what> <value>                  kernel: release, command line
#   X <module>                        loaded kernel modules
#   I <what> <value>                  information only, never compared (boot id, mount counts, ...)
set -uo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
[ "$(id -u)" = 0 ] || { echo "svi-collect: must run as root" >&2; exit 1; }

# What runs before or while you type the passphrase: the boot chain, every system program and
# library, configuration, root's and the login users' shell startup files and private bin folders.
TREES=(/boot /usr /etc /opt /root /var/spool/cron /var/lib/systemd/linger)
for h in /home/*; do
  [ -d "$h" ] || continue
  for f in .bashrc .bash_profile .bash_login .bash_logout .profile .bash_aliases .inputrc .pam_environment \
           .ssh/authorized_keys .ssh/authorized_keys2 .ssh/rc .ssh/environment .config/systemd bin .local/bin; do
    [ -e "$h/$f" ] || [ -L "$h/$f" ] && TREES+=("$h/$f")
  done
done
TREES+=("$@")

# Files vkt guards against reading (its password hash): listed with owner and mode, not opened
# (opening it would raise a vkt alarm on every check).
NOREAD='^/etc/vkt/passphrase$'
# Files that change by themselves and run nothing (shell history, caches, editor state).
SKIP='(/\.git/|/\.cache/|/__pycache__/|_history$|/\.lesshst$|/\.viminfo$|/\.wget-hsts$|/\.ssh/known_hosts|^/etc/adjtime$|^/root/\.config/)'

covered(){ local p=$1 t
  for t in "${TREES[@]}"; do case "$p" in "$t"|"$t"/*) return 0 ;; esac; done
  return 1; }
add(){ local p n
  for p in "$@"; do
    p=$(readlink -f -- "$p" 2>/dev/null) || continue
    case "$p" in /|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/run|/run/*|/tmp|/tmp/*|/var/tmp|/var/tmp/*) continue ;; esac
    covered "$p" && continue
    if [ -f "$p" ]; then
      [ "$ADD_ANY" = 1 ] || [ -x "$p" ] || [ "$(head -c 2 "$p" 2>/dev/null)" = '#!' ] || continue
    elif [ -d "$p" ]; then           # a linked folder: take it unless it is data (a ledger, a disk)
      n=$(find "$p" -xdev -type f 2>/dev/null | head -50001 | wc -l)
      [ "$n" -le 50000 ] || { echo "I skipped-large $p" >> "$NOTES"; continue; }
    else continue; fi
    TREES+=("$p")
  done; }
NOTES=$(mktemp); trap 'rm -f "$NOTES"' EXIT
# Programs that run from elsewhere: targets of links in the trees (e.g. /opt/ods -> a checkout),
# programs and scripts named by services, timers and cron jobs.
ADD_ANY=1; mapfile -t links < <(find "${TREES[@]}" -type l 2>/dev/null)
add "${links[@]}"
# (from here only programs: a service's state file or a job's log is named too, and is no program)
ADD_ANY=0
# (transient units - systemd-run, login sessions - are gone after a reboot: not part of booting)
mapfile -t ex < <(systemctl show --all '*' -p Transient -p ExecStart -p ExecStartPre -p ExecStartPost -p ExecReload \
                  -p ExecStop -p ExecStopPost -p ExecCondition 2>/dev/null \
                  | awk 'BEGIN { RS = ""; FS = "\n" } !/(^|\n)Transient=yes/' | grep -E '^Exec' \
                  | grep -oE '/[^ ;"'\'']+' | sort -u)
add "${ex[@]}"
mapfile -t cr < <(cat /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* 2>/dev/null | grep -v '^[[:space:]]*#' \
                  | grep -oE '/[^ ;"'\''|&<>]+' | sort -u)
add "${cr[@]}"
# a link target added above may itself hold links
ADD_ANY=1; mapfile -t links < <(find "${TREES[@]}" -type l 2>/dev/null)
add "${links[@]}"

{
  find "${TREES[@]}" \( -type f -o -type d -o -type l \) -printf '%y %m %U:%G %p\t%l\n' 2>/dev/null \
    | awk -F'\t' '{ if (substr($1, 1, 1) == "l") print "M " $1 " -> " $2; else print "M " $1 }' \
    | grep -vE "$SKIP"
  find "${TREES[@]}" -type f -print0 2>/dev/null | grep -zvE "$SKIP" | grep -zvE "$NOREAD" \
    | xargs -0 -r -P"$(nproc)" -n 256 sha256sum 2>/dev/null | sed 's/^\\\?\([0-9a-f]\{64\}\)  /H \1 /'

  # raw bytes outside any filesystem: where firmware looks for something to boot
  for d in /sys/block/*; do
    n=${d##*/}; case "$n" in loop*|ram*|zram*|md*|dm-*|sr*) continue ;; esac
    [ -b "/dev/$n" ] || continue
    # only disks with a partition table: firmware boots nothing else, and a filesystem written
    # straight onto a disk (a ledger disk) changes its own first blocks all the time
    [ -n "$(lsblk -dno PTTYPE "/dev/$n" 2>/dev/null)" ] || continue
    id=$(find -L /dev/disk/by-id -maxdepth 1 -samefile "/dev/$n" -name 'nvme-*' ! -name '*_1' 2>/dev/null | sort | head -1)
    [ -n "$id" ] || id=$(find -L /dev/disk/by-id -maxdepth 1 -samefile "/dev/$n" 2>/dev/null | sort | head -1)
    echo "B $(head -c 1048576 "/dev/$n" | sha256sum | cut -c1-64) disk-start:${id:-/dev/$n}"
  done
  while read -r dev pt; do
    [ "$pt" = c12a7328-f81f-11d2-ba4b-00a0c93ec93b ] || continue
    [ -z "$(findmnt -no TARGET "$dev" 2>/dev/null)" ] || continue        # mounted: its files are listed above
    pu=$(lsblk -dno PARTUUID "$dev" 2>/dev/null)
    echo "B $(sha256sum < "$dev" | cut -c1-64) efi-partition:${pu:-$dev}"
  done < <(lsblk -lpno NAME,PARTTYPE 2>/dev/null)

  command -v efibootmgr >/dev/null && efibootmgr -v 2>/dev/null | awk '/^(Boot[0-9A-F]{4}|BootOrder)/ { print "E " $0 } /^BootCurrent/ { print "I bootcurrent " $2 }'
  echo "K release $(uname -r)"
  echo "K cmdline $(sed 's/BOOT_IMAGE=[^ ]* //' /proc/cmdline)"
  awk '{ print "X " $1 }' /proc/modules

  echo "I boot_id $(cat /proc/sys/kernel/random/boot_id)"
  echo "I booted $(uptime -s 2>/dev/null)"
  journalctl --list-boots --no-pager -q 2>/dev/null | awk '$2 ~ /^[0-9a-f]{32}$/ { print "I boot " $2 }'
  while read -r src tgt; do
    c=$(dumpe2fs -h "$src" 2>/dev/null | sed -n 's/^Mount count: *//p')
    [ -n "$c" ] && echo "I mounts $tgt $c"
  done < <(findmnt -rno SOURCE,TARGET -t ext4)
  echo "I collected $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "I trees ${TREES[*]}"
  cat "$NOTES"
} | LC_ALL=C sort -u
