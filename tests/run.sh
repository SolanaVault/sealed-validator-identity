#!/usr/bin/env bash
# svi test suite: throwaway keypairs only, everything under a temporary directory.
#   tests/run.sh          (no root needed; needs age, openssl, python3 and a tmpfs at /dev/shm)
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
SVI=$HERE/../bin/svi
PTY=$HERE/pty_run.py
RAM=$(mktemp -d /dev/shm/svi-test.XXXXXX)        # stands in for /run
DISK=$(mktemp -d "${TMPDIR:-/var/tmp}/svi-test.XXXXXX")
[ "$(findmnt -no FSTYPE --target "$DISK")" = tmpfs ] && DISK=$(mktemp -d "$HOME/.svi-test.XXXXXX")
trap 'rm -rf "$RAM" "$DISK"' EXIT
PASS=0 FAIL=0
ok(){ echo "ok   - $1"; PASS=$((PASS + 1)); }
nok(){ echo "FAIL - $1"; FAIL=$((FAIL + 1)); }
t(){ local name=$1; shift; if "$@" >"$DISK/out" 2>&1; then ok "$name"; else nok "$name"; sed 's/^/     /' "$DISK/out"; fi; }
tf(){ local name=$1; shift; if "$@" >"$DISK/out" 2>&1; then nok "$name (unexpectedly succeeded)"; sed 's/^/     /' "$DISK/out"; else ok "$name"; fi; }

# a fresh Ed25519 keypair in Solana CLI format, plus its pubkey (via svi's own helper)
mkkey(){ python3 -I - "$1" <<'EOF'
import json, subprocess, sys
der = subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-outform", "DER"], capture_output=True, check=True).stdout
seed = der[-32:]
pub = subprocess.run(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"], input=der, capture_output=True, check=True).stdout[-32:]
open(sys.argv[1], "w").write(json.dumps(list(seed + pub)))
EOF
}
pub(){ python3 -I "$HERE/../lib/svi_key.py" check "$1"; }

KEY=$DISK/identity.json; mkkey "$KEY"; PK=$(pub "$KEY")
OTHER=$DISK/other.json; mkkey "$OTHER"
cat >"$DISK/svi.conf" <<EOF
SVI_SEALED=$DISK/sealed/identity.json.age
SVI_UNSEALED=$RAM/svi/identity.json
SVI_OWNER=$(id -un)
SVI_PUBKEY=$PK
EOF
export SVI_CONF=$DISK/svi.conf
SEALED=$DISK/sealed/identity.json.age U=$RAM/svi/identity.json
P='correct horse battery staple ninja'

# --- key helper
t  "helper: valid keypair -> pubkey" test "$(pub "$KEY")" = "$PK"
python3 -I - "$KEY" "$DISK/bad.json" <<'EOF'
import json, sys; k = json.load(open(sys.argv[1])); k[40] ^= 1; json.dump(k, open(sys.argv[2], "w"))
EOF
tf "helper: private/public mismatch is rejected" pub "$DISK/bad.json"
echo '{"not": "a key"}' >"$DISK/junk.json"
tf "helper: non-keypair is rejected" pub "$DISK/junk.json"

# --- seal
tf "seal: refuses a damaged keypair" python3 "$PTY" "$P" -- "$SVI" seal "$DISK/bad.json"
tf "seal: refuses a key that is not SVI_PUBKEY" python3 "$PTY" "$P" -- "$SVI" seal "$OTHER"
tf "seal: a wrong verification passphrase writes nothing" python3 "$PTY" "$P,$P,wrong" -- "$SVI" seal "$KEY"
t  "  ... and no sealed or temp file is left" test ! -e "$SEALED" -a ! -e "$SEALED.tmp"
t  "seal: valid key" python3 "$PTY" "$P" -- "$SVI" seal "$KEY"
t  "  ... sealed file is age, mode 600" sh -c "head -c 21 '$SEALED' | grep -q age-encryption.org/v1 && [ \$(stat -c %a '$SEALED') = 600 ]"
t  "  ... sealed file does not contain the key bytes" sh -c "! grep -qF \"\$(head -c 40 '$KEY')\" '$SEALED'"
t  "  ... the plaintext is kept without --remove-plaintext" test -e "$KEY"
tf "seal: never overwrites an existing sealed file" python3 "$PTY" "$P" -- "$SVI" seal "$KEY"

# --- unseal / status / wipe
"$SVI" status >/dev/null 2>&1; rc=$?
t  "status: exit 3 while sealed only" test "$rc" = 3
tf "unseal: wrong passphrase fails" python3 "$PTY" "wrong passphrase" -- "$SVI" unseal
t  "  ... and leaves nothing in RAM" sh -c "[ -z \"\$(ls -A '$RAM/svi')\" ]"
t  "unseal: right passphrase" python3 "$PTY" "$P" -- "$SVI" unseal
t  "  ... RAM copy is the identity, mode 600" sh -c "[ \"\$(python3 -I '$HERE/../lib/svi_key.py' check '$U')\" = '$PK' ] && [ \$(stat -c %a '$U') = 600 ]"
t  "status: exit 0 when unsealed" "$SVI" status
t  "unseal: second run is a no-op (no prompt)" sh -c "'$SVI' unseal </dev/null | grep -q 'already unsealed'"
t  "wait: returns at once when unsealed" "$SVI" wait --timeout 5
t  "wipe: removes the RAM copy" "$SVI" wipe
t  "  ... gone" test ! -e "$U"
tf "wait: times out when sealed" "$SVI" wait --timeout 2

# --- refusals
sed -i "s|^SVI_PUBKEY=.*|SVI_PUBKEY=$(pub "$OTHER")|" "$SVI_CONF"
tf "unseal: refuses when the sealed key is not SVI_PUBKEY" python3 "$PTY" "$P" -- "$SVI" unseal
t  "  ... and leaves nothing in RAM" sh -c "[ -z \"\$(ls -A '$RAM/svi')\" ]"
sed -i "s|^SVI_PUBKEY=.*|SVI_PUBKEY=$PK|" "$SVI_CONF"
sed -i "s|^SVI_UNSEALED=.*|SVI_UNSEALED=$DISK/plain/identity.json|" "$SVI_CONF"
tf "unseal: refuses to write plaintext to a disk directory" python3 "$PTY" "$P" -- "$SVI" unseal
t  "  ... nothing written there" test ! -e "$DISK/plain"
sed -i "s|^SVI_UNSEALED=.*|SVI_UNSEALED=$U|" "$SVI_CONF"

# --- audit
python3 "$PTY" "$P" -- "$SVI" unseal >/dev/null
tf "audit: flags the plaintext identity on disk" "$SVI" audit "$DISK" "$RAM"
cp "$DISK/out" "$DISK/audit.out"
has(){ grep -q "$1" "$DISK/audit.out"; }
t "  ... names it" has "PLAINTEXT ON DISK"
t "  ... and accepts the RAM copy" has "unsealed copy: expected"
rm -f "$KEY" "$DISK/bad.json"
t  "audit: clean once the plaintext is gone" "$SVI" audit "$DISK" "$RAM"
t  "seal --remove-plaintext: removes the input" sh -c "mkdir '$DISK/s2' && cp '$U' '$DISK/s2/k.json' && python3 '$PTY' '$P' -- '$SVI' seal '$DISK/s2/k.json' -o '$DISK/s2/k.age' --remove-plaintext && [ ! -e '$DISK/s2/k.json' ] && [ -s '$DISK/s2/k.age' ]"
"$SVI" wipe >/dev/null

echo "-- $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
