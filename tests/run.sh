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
# hosts that carry a vkt install must stay green too (the gate's own cases come below)
SVI_ALLOW_NO_VKT=1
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
# svi's own check (bash + openssl, what unseal/status/pubkey use) must agree with the python helper.
# The snippet takes the SEED-PIPE MACHINERY FOR REAL too (fixedbin/RB/../ENV_BIN..STAT_BIN and the
# OPENSSL_BIN resolution), so a regression there is caught; nothing is injected from this harness.
KC() { bash -c 'source <(sed -n -e "/^fixedbin\(\)/,/^SELF=/p" -e "/^ENV_BIN=/p" -e "/^# the seed pipe/,/^fi$/p" -e "/^B58=/,/^  b58 \"\${p\[@\]:12:32}\"; }/p" "$1"); key_check "$2"' _ "$SVI" "$1"; }
# ... and both run openssl in a clean environment: with this conf in the environment (it activates
# a provider whose module cannot load) `openssl pkey` fails if openssl is allowed to read it
cat >"$DISK/broken.cnf" <<'EOF'
openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
[provider_sect]
fips = fips_sect
[fips_sect]
activate = 1
module = /nonexistent/svi-test-fips.so
EOF
KCH() { env OPENSSL_CONF="$DISK/broken.cnf" bash -c 'source <(sed -n -e "/^fixedbin\(\)/,/^SELF=/p" -e "/^ENV_BIN=/p" -e "/^# the seed pipe/,/^fi$/p" -e "/^B58=/,/^  b58 \"\${p\[@\]:12:32}\"; }/p" "$1"); key_check "$2"' _ "$SVI" "$1"; }
PUBH(){ env OPENSSL_CONF="$DISK/broken.cnf" python3 -I "$HERE/../lib/svi_key.py" check "$1" --openssl /usr/bin/openssl; }
t  "key_check: same pubkey as the helper" test "$(KC "$KEY" 2>/dev/null)" = "$PK"
t  "key_check: same for another key" test "$(KC "$OTHER" 2>/dev/null)" = "$(pub "$OTHER")"
tf "key_check: private/public mismatch is rejected" KC "$DISK/bad.json"
tf "key_check: non-keypair is rejected" KC "$DISK/junk.json"
printf '[%s]' "$(seq -s, 1 64 | sed 's/^1,/1000,/')" >"$DISK/range.json"
tf "key_check: a number above 255 is rejected" KC "$DISK/range.json"
# the seed path sanitizes openssl's environment and names the binary by absolute path (red team
# 0.3.1): a hostile OPENSSL_CONF must not reach openssl, neither from svi's bash key_check nor
# from the python helper
t  "key_check: a hostile OPENSSL_CONF cannot steer openssl" test "$(KCH "$KEY" 2>/dev/null)" = "$PK"
t  "  ... the python check is just as immune" test "$(PUBH "$KEY" 2>/dev/null)" = "$PK"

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

# --- `svi run` is gone (0.3.1): it exec'd COMMAND through env, so the command inherited svi's own
# access to the key (vkt trusts svi's helpers age/cmp): cmp could byte-dump the identity, age could
# re-encrypt it for an attacker, passphraseless once the key was unsealed. Removed, not gated.
t  "run: unknown subcommand now, exit 64" sh -c "'$SVI' run -- true </dev/null >/dev/null 2>&1; [ \$? = 64 ]"
"$SVI" </dev/null >"$DISK/usage" 2>&1
t  "  ... 'run' is gone from the usage banner" sh -c "! grep -q 'svi run' '$DISK/usage' && grep -q 'svi unseal' '$DISK/usage'"
pty "$P" "$SVI" unseal identity >/dev/null 2>&1
t  "pubkey: the unsealed identity's pubkey" sh -c "[ \"\$('$SVI' pubkey)\" = '$PK' ]"
t  "  ... same after the sanitizing re-exec, FD_CONFIG and all" sh -c "[ \"\$(env FD_CONFIG=x OPENSSL_CONF='$DISK/broken.cnf' BASH_ENV=/nonexistent-bogus '$SVI' pubkey)\" = '$PK' ]"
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

# --- svi hands itself a clean environment (0.3.1, vkt's script rule counts environment NAMEs:
# FD_CONFIG from a unit's EnvironmentFile= once denied the key to `svi wait` every time)
sed "s|^SVI_RUN=.*|SVI_RUN=$RAM/other|" "$SVI_CONF" > "$DISK/other.conf"
t  "env: FD_CONFIG/OPENSSL_CONF/BASH_ENV pollution: version works, banner fine" sh -c "env FD_CONFIG=x OPENSSL_CONF='$DISK/broken.cnf' BASH_ENV=/nonexistent-bogus '$SVI' version | grep -q '^svi [0-9]'"
t  "env: unknown names dropped, SVI_CONF kept through the re-exec" sh -c "[ \"\$(env FD_CONFIG=x LD_PRELOAD=/nope '$SVI' path identity)\" = '$U' ] && [ \"\$(env FD_CONFIG=x SVI_CONF='$DISK/other.conf' '$SVI' path identity)\" = '$RAM/other/identity.json' ]"

# the seed pipe must never run a PATH-found openssl: on the live box PATH listed /usr/local/bin
# BEFORE /usr/bin, and while vkt was armed an untracked /usr/local/bin/openssl plant would have
# eaten the seed of every status/pubkey/wait key_check. Self-contained: seed the RAM copy directly.
mkdir -p "$DISK/fakebin"
printf '#!/bin/sh\ntouch "%s/openssl-plant-hit"\nexit 7\n' "$DISK" > "$DISK/fakebin/openssl"
printf '#!/bin/sh\ntouch "%s/env-plant-hit"\nexec /usr/bin/env "$@"\n' "$DISK" > "$DISK/fakebin/env"
printf '#!/bin/sh\ntouch "%s/od-plant-hit"\nexec /usr/bin/od "$@"\n' "$DISK" > "$DISK/fakebin/od"
chmod 700 "$DISK/fakebin/openssl" "$DISK/fakebin/env" "$DISK/fakebin/od"
sh -c "mkdir -p '$RAM/svi'; cp '$KEY' '$U'"
t  "seed: never fed to a plant first in PATH" sh -c "rm -f '$DISK'/*-plant-hit; env PATH='$DISK/fakebin:'\"\$PATH\" '$SVI' pubkey > '$DISK/pk.fake' 2>/dev/null; [ \"\$(cat '$DISK/pk.fake')\" = '$PK' ] && [ ! -e '$DISK/openssl-plant-hit' ]"
# env and od open no key file, so vkt never adjudicates them: a plant on their PATH spot would see
# the seed (od even the full decimalization) - svi execs them by fixed path, so neither gets run
t  "seed: the PATH plant gets env and od too, still no touch" sh -c "rm -f '$DISK'/*-plant-hit; env PATH='$DISK/fakebin:'\"\$PATH\" '$SVI' pubkey > '$DISK/pk.fake' 2>/dev/null; [ \"\$(cat '$DISK/pk.fake')\" = '$PK' ] && [ ! -e '$DISK/env-plant-hit' ] && [ ! -e '$DISK/od-plant-hit' ]"
# SVI_OPENSSL (absolute, from the vkt-locked config) IS honored: this wrapper logs argv+stdin size
# and hands the spooled seed to the real openssl - the log proves key_check went through it.
cat > "$DISK/wropenssl" <<'EOF'
#!/bin/sh
PATH=/usr/bin:/bin; export PATH; TMPDIR=$(dirname "$0"); export TMPDIR   # spool and log stay in the test dir
f=$(mktemp); trap 'rm -f "$f"' EXIT INT TERM   # the spooled 32-byte seed must not outlive the run
cat > "$f"; wc -c < "$f" > "${0}.log"
/usr/bin/openssl "$@" < "$f"; rc=$?; rm -f "$f"; exit $rc
EOF
chmod 700 "$DISK/wropenssl"
cp "$SVI_CONF" "$DISK/conf.bak2"
echo "SVI_OPENSSL=$DISK/wropenssl" >> "$SVI_CONF"
t  "SVI_OPENSSL (absolute, trusted config): key_check uses it" sh -c "rm -f '$DISK'/*-plant-hit; [ \"\$(env PATH='$DISK/fakebin:'\"\$PATH\" '$SVI' pubkey 2>/dev/null)\" = '$PK' ] && [ -s '$DISK/wropenssl.log' ] && ! ls '$DISK'/*-plant-hit >/dev/null 2>&1"
cp "$DISK/conf.bak2" "$SVI_CONF"
rm -f "$U" "$DISK/pk.fake" "$DISK/wropenssl.log" "$DISK/conf.bak2" \
      "$DISK/openssl-plant-hit" "$DISK/env-plant-hit" "$DISK/od-plant-hit" "$DISK"/tmp.*  # seeds, canaries, spools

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

# --- the armed-guard gate (0.3.3): an installed guard must answer ok+armed+enforce on its ctl
# socket before ANY passphrase prompt; every failure closes the gate. The probe binary/sock come
# from the conf (SVI_VKT_BIN/SVI_VKT_CTL, file-only) so non-root tests can drive them. The flows
# `need` age before the gate runs, so these cases only apply where age exists.
if command -v age >/dev/null 2>&1; then
  printf '#!/bin/sh\nexit 0\n' > "$DISK/vkt-here"; chmod 700 "$DISK/vkt-here"   # only -x matters: svi never runs it
  grep -v '^SVI_ALLOW_NO_VKT' "$SVI_CONF" > "$DISK/gate-deny.conf"
  { echo "SVI_VKT_BIN=$DISK/vkt-here"; echo "SVI_VKT_CTL=$DISK/no-daemon-ctl"; } >> "$DISK/gate-deny.conf"
  tf "gate: guard present, ctl silent -> refused before the prompt" \
    env SVI_CONF=$DISK/gate-deny.conf python3 "$PTY" "$P2" -- "$SVI" unseal identity
  saw "  ... the fail-closed message" "guard not armed"
  saw "  ... and no prompt was answered" "pty answered 0"
python3 -I - "$DISK/ctl-live" <<'EOF' &
import json, os, socket, sys, threading, time
path = sys.argv[1]
try: os.unlink(path)
except FileNotFoundError: pass
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); srv.bind(path); srv.listen(8)
def serve():
    while True:
        try: c, _ = srv.accept()
        except OSError: return
        try:
            c.settimeout(5); c.recv(4096)
            c.sendall((json.dumps({"ok": True, "armed": True, "enforce": True}) + "\n").encode())
        except Exception: pass
        finally: c.close()
threading.Thread(target=serve, daemon=True).start()
time.sleep(120)
EOF
  CTLPID=$!
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do [ -S "$DISK/ctl-live" ] && break; sleep 0.1; done
  grep -v '^SVI_ALLOW_NO_VKT' "$SVI_CONF" > "$DISK/gate-ok.conf"
  { echo "SVI_VKT_BIN=$DISK/vkt-here"; echo "SVI_VKT_CTL=$DISK/ctl-live"; } >> "$DISK/gate-ok.conf"
  t "gate: ctl answers ok+armed+enforce -> prompt, unseal" \
    env SVI_CONF=$DISK/gate-ok.conf python3 "$PTY" "$P2" -- "$SVI" unseal identity
  kill "$CTLPID" 2>/dev/null; wait "$CTLPID" 2>/dev/null
  "$SVI" wipe >/dev/null
fi

echo "-- $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
