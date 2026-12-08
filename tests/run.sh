#!/usr/bin/env bash
# svi test suite: throwaway keypairs and secrets only, everything under temporary directories.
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
# check the output of the previous t/tf without running anything
saw(){ if grep -q -- "$2" "$DISK/out"; then ok "$1"; else nok "$1"; sed 's/^/     /' "$DISK/out"; fi; }

# a fresh Ed25519 keypair in Solana CLI format
mkkey(){ python3 -I - "$1" <<'EOF'
import json, subprocess, sys
der = subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-outform", "DER"], capture_output=True, check=True).stdout
pub = subprocess.run(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"], input=der, capture_output=True, check=True).stdout[-32:]
open(sys.argv[1], "w").write(json.dumps(list(der[-32:] + pub)))
EOF
}
pub(){ python3 -I "$HERE/../lib/svi_key.py" check "$1"; }
pty(){ local pass=$1; shift; python3 "$PTY" "$pass" -- "$@"; }

KEY=$DISK/identity.json; mkkey "$KEY"; PK=$(pub "$KEY")
OTHER=$DISK/other.json; mkkey "$OTHER"
TOKEN=$DISK/cherry-api-token; echo "tok-$RANDOM-$RANDOM-test" >"$TOKEN"
cat >"$DISK/svi.conf" <<EOF
SVI_DIR=$DISK/sealed
SVI_RUN=$RAM/svi
SVI_OWNER=$(id -un)
SVI_ATTEST=off
EOF
export SVI_CONF=$DISK/svi.conf
U=$RAM/svi/identity.json UT=$RAM/svi/cherry-api-token
P='correct horse battery staple ninja' P2='second passphrase for the change test'

# --- key helper
t  "helper: valid keypair -> pubkey" test "$(pub "$KEY")" = "$PK"
python3 -I - "$KEY" "$DISK/bad.json" <<'EOF'
import json, sys; k = json.load(open(sys.argv[1])); k[40] ^= 1; json.dump(k, open(sys.argv[2], "w"))
EOF
tf "helper: private/public mismatch is rejected" pub "$DISK/bad.json"
echo '{"not": "a key"}' >"$DISK/junk.json"
tf "helper: non-keypair is rejected" pub "$DISK/junk.json"
# svi's own check (bash + openssl, what unseal/status/pubkey use) must agree with the python helper
KC() { bash -c 'source <(sed -n "/^B58=/,/^  b58 \"\${p\[@\]:12:32}\"; }/p" "$1"); key_check "$2"' _ "$SVI" "$1"; }
t  "key_check: same pubkey as the helper" test "$(KC "$KEY" 2>/dev/null)" = "$PK"
t  "key_check: same for another key" test "$(KC "$OTHER" 2>/dev/null)" = "$(pub "$OTHER")"
tf "key_check: private/public mismatch is rejected" KC "$DISK/bad.json"
tf "key_check: non-keypair is rejected" KC "$DISK/junk.json"
printf '[%s]' "$(seq -s, 1 64 | sed 's/^1,/1000,/')" >"$DISK/range.json"
tf "key_check: a number above 255 is rejected" KC "$DISK/range.json"

# --- init
tf "seal: refuses before init" "$SVI" seal "$KEY"
tf "init: wrong verification passphrase writes nothing" pty "$P,$P,wrong" "$SVI" init
t  "  ... no master left" test ! -e "$DISK/sealed/master.age" -a ! -e "$DISK/sealed/master.age.tmp"
t  "init: creates the master key" pty "$P" "$SVI" init
t  "  ... recipient written to the config" grep -q '^SVI_RECIPIENT=age1' "$SVI_CONF"
t  "  ... master is age, mode 600" sh -c "head -c 21 '$DISK/sealed/master.age' | grep -q age-encryption.org/v1 && [ \$(stat -c %a '$DISK/sealed/master.age') = 600 ]"
t  "  ... no plaintext master left in RAM" sh -c "! ls -A '$RAM/svi' | grep -q ."
tf "init: refuses a second time" pty "$P" "$SVI" init

# --- seal (no passphrase: public recipient only)
tf "seal: refuses a damaged keypair" "$SVI" seal "$DISK/bad.json"
t  "seal: identity, without any passphrase prompt" sh -c "'$SVI' seal '$KEY' </dev/null"
t  "  ... SVI_PUBKEY written to the config" grep -q "^SVI_PUBKEY=$PK\$" "$SVI_CONF"
t  "  ... sealed file does not contain the key bytes" sh -c "! grep -qF \"\$(head -c 40 '$KEY')\" '$DISK/sealed/identity.json.age'"
t  "  ... plaintext kept without --remove-plaintext" test -e "$KEY"
tf "seal: never overwrites a sealed file" "$SVI" seal "$KEY"
tf "seal: refuses a keypair that is not SVI_PUBKEY" "$SVI" seal "$OTHER"
t  "seal --secret: a provider token" "$SVI" seal --secret cherry-api-token "$TOKEN"
tf "seal --secret: rejects a bad name" "$SVI" seal --secret "../x" "$TOKEN"

# --- unseal / status / wipe
"$SVI" status >/dev/null 2>&1; rc=$?
t  "status: exit 3 while sealed" test "$rc" = 3
tf "unseal: wrong passphrase fails" pty "wrong passphrase" "$SVI" unseal
t  "  ... and leaves nothing in RAM" sh -c "! ls -A '$RAM/svi' | grep -q ."
t  "unseal: everything with ONE passphrase" pty "$P" "$SVI" unseal
saw "  ... asked exactly once" "\[pty answered 1\]"
t  "  ... identity in RAM, mode 600" sh -c "[ \"\$(python3 -I '$HERE/../lib/svi_key.py' check '$U')\" = '$PK' ] && [ \$(stat -c %a '$U') = 600 ]"
t  "  ... token in RAM, identical" cmp -s "$TOKEN" "$UT"
t  "  ... master key shredded from RAM" sh -c "! ls -A '$RAM/svi' | grep -q '^\.master'"
t  "status: exit 0 when unsealed" "$SVI" status
t  "unseal: second run is a no-op (no prompt)" sh -c "'$SVI' unseal </dev/null | grep -q 'already unsealed'"
t  "wait: returns at once when unsealed" "$SVI" wait --timeout 5
t  "wait NAME: returns at once" "$SVI" wait cherry-api-token --timeout 5
t  "wipe NAME: only that one" sh -c "'$SVI' wipe cherry-api-token && [ ! -e '$UT' ] && [ -e '$U' ]"
t  "wipe: everything" sh -c "'$SVI' wipe && [ ! -e '$U' ]"
tf "wait: times out when sealed" "$SVI" wait --timeout 2

# --- run (unseal for one command)
# shellcheck disable=SC2016  # expanded by the inner shell, on purpose
t  "run: command sees the identity" pty "$P" "$SVI" run -- sh -c 'test -s "$SVI_IDENTITY" && echo SAW-$(head -c 1 "$SVI_IDENTITY")'
saw "  ... it was there" "SAW-\["
t  "  ... wiped afterwards" test ! -e "$U"
tf "run: passes the command's failure on" pty "$P" "$SVI" run -- false
t  "  ... and still wipes" test ! -e "$U"
t  "run NAME: token for one command" pty "$P" "$SVI" run cherry-api-token -- cat "$UT"
t  "  ... token wiped, identity never unsealed" test ! -e "$UT" -a ! -e "$U"
pty "$P" "$SVI" unseal identity >/dev/null 2>&1
t  "run: leaves an already-unsealed identity alone" sh -c "'$SVI' run -- true </dev/null && [ -e '$U' ]"
# shellcheck disable=SC2016
tf "run: COMMAND is a program, never a builtin inside svi" sh -c "'$SVI' run -- eval 'echo X >&2' </dev/null"
t  "pubkey: the unsealed identity's pubkey" sh -c "[ \"\$('$SVI' pubkey)\" = '$PK' ]"
tf "seal: refuses to seal an unsealed copy" "$SVI" seal --secret again "$U"
t  "  ... nothing written" test ! -e "$DISK/sealed/again.age"
"$SVI" wipe >/dev/null
tf "pubkey: exit 3 while sealed" "$SVI" pubkey

# --- the config is data, never code
cp "$SVI_CONF" "$DISK/conf.bak"
printf 'X=$(touch %q)\nSVI_OWNER=$(touch %q)\n' "$DISK/pwned" "$DISK/pwned2" >> "$SVI_CONF"
t  "config: shell code in it never runs" sh -c "'$SVI' status >/dev/null 2>&1; [ ! -e '$DISK/pwned' ] && [ ! -e '$DISK/pwned2' ]"
cp "$DISK/conf.bak" "$SVI_CONF"

# --- for other tools
t  "path: identity" test "$("$SVI" path identity)" = "$U"
t  "path: a secret" test "$("$SVI" path cherry-api-token)" = "$UT"
t  "is-sealed: yes" "$SVI" is-sealed cherry-api-token
tf "is-sealed: no" "$SVI" is-sealed vultr-api-key

# --- verify / passwd
t  "verify: all sealed files open" pty "$P" "$SVI" verify
t  "passwd: change the passphrase" pty "$P,$P2,$P2,$P2" "$SVI" passwd
tf "  ... old passphrase no longer opens" pty "$P" "$SVI" unseal
t  "  ... new one does" pty "$P2" "$SVI" unseal
"$SVI" wipe >/dev/null

# --- refusals
sed -i "s|^SVI_PUBKEY=.*|SVI_PUBKEY=$(pub "$OTHER")|" "$SVI_CONF"
tf "unseal: refuses when the sealed key is not SVI_PUBKEY" pty "$P2" "$SVI" unseal identity
t  "  ... and leaves nothing in RAM" sh -c "! ls -A '$RAM/svi' | grep -q ."
sed -i "s|^SVI_PUBKEY=.*|SVI_PUBKEY=$PK|" "$SVI_CONF"
sed -i "s|^SVI_RUN=.*|SVI_RUN=$DISK/plain|" "$SVI_CONF"
tf "unseal: refuses to write plaintext to a disk directory" pty "$P2" "$SVI" unseal
t  "  ... nothing written there" test ! -e "$DISK/plain"
sed -i "s|^SVI_RUN=.*|SVI_RUN=$RAM/svi|" "$SVI_CONF"

# --- remove-plaintext (verifies with the passphrase before destroying anything)
mv "$DISK/sealed/cherry-api-token.age" "$DISK/token.age.bak"
tf "seal --remove-plaintext: wrong passphrase keeps the plaintext" pty "wrong" "$SVI" seal --secret cherry-api-token "$TOKEN" --remove-plaintext
t  "  ... plaintext still there, nothing sealed" test -e "$TOKEN" -a ! -e "$DISK/sealed/cherry-api-token.age"
t  "seal --remove-plaintext: right passphrase" pty "$P2" "$SVI" seal --secret cherry-api-token "$TOKEN" --remove-plaintext
t  "  ... plaintext gone, sealed file there" test ! -e "$TOKEN" -a -s "$DISK/sealed/cherry-api-token.age"

# --- audit
pty "$P2" "$SVI" unseal identity >/dev/null 2>&1
tf "audit: flags the plaintext identity on disk" "$SVI" audit "$DISK" "$RAM"
cp "$DISK/out" "$DISK/audit.out"
t  "  ... names it" grep -q "PLAINTEXT ON DISK" "$DISK/audit.out"
t  "  ... and accepts the RAM copy" grep -q "unsealed copy: expected" "$DISK/audit.out"
rm -f "$KEY" "$DISK/bad.json"
t  "audit: clean once the plaintext is gone" "$SVI" audit "$DISK" "$RAM"
"$SVI" wipe >/dev/null

# --- after a reboot: ask before the passphrase unless the boot was checked from outside
attest(){ sed -i "s/^SVI_ATTEST=.*/SVI_ATTEST=$1/" "$SVI_CONF"; }
BID=$(cat /proc/sys/kernel/random/boot_id)
attest require
tf "attest=require: no check this boot -> refused" pty "$P2" "$SVI" unseal identity
saw "  ... says what to run" "svi-attest check"
saw "  ... before asking for the passphrase" "pty answered 0"
tf "attested: a check of another boot is refused" "$SVI" attested 00000000-0000-0000-0000-000000000000
tf "attested: garbage is refused" "$SVI" attested 'x; touch /tmp/pwned'
t  "attested: this boot" "$SVI" attested "$BID" "$(printf %064d 7)"
t  "  ... unseal then goes ahead" pty "$P2" "$SVI" unseal identity
"$SVI" wipe >/dev/null
rm -f "$RAM/svi/.attested"
attest ask
tf "attest=ask: no terminal -> refused" sh -c "setsid '$SVI' unseal identity </dev/null"
tf "attest=ask: any other answer -> refused" env PTY_ATTEST=yes python3 "$PTY" "$P2" -- "$SVI" unseal identity
t  "  ... and nothing unsealed" test ! -e "$U"
t  "attest=ask: 'unchecked' -> asks the passphrase, unseals" env PTY_ATTEST=unchecked python3 "$PTY" "$P2" -- "$SVI" unseal identity
t  "  ... the choice is noted for this boot" grep -q "^unchecked " "$RAM/svi/.attested"
t  "  ... the next unseal in this boot does not ask again" pty "$P2" "$SVI" unseal cherry-api-token
"$SVI" wipe >/dev/null
printf 'stale-boot-id\nattested\n' > "$RAM/svi/.attested"
tf "attest=ask: a note from an earlier boot does not count" sh -c "setsid '$SVI' unseal identity </dev/null"
rm -f "$RAM/svi/.attested"
attest bogus
tf "attest: an unknown setting is refused" pty "$P2" "$SVI" unseal identity
attest off
t  "attest=off: never asks" pty "$P2" "$SVI" unseal identity
"$SVI" wipe >/dev/null

echo "-- $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
