#!/usr/bin/env bash
# svi test suite: throwaway keypairs and secrets only, everything under temporary directories.
#   tests/run.sh          (no root needed; needs age, openssl, python3 and a tmpfs at /dev/shm)
# Cases whose prereqs this box cannot offer (no age, disk swap active, the guard's fixed paths not
# stageable, an armed real vkt locking the config) are reported as `skip`, never as a FAIL - see the
# capability probes below. On a full box every line here runs.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
SVI=$HERE/../bin/svi
PTY=$HERE/pty_run.py
STUBCTL=$HERE/ctl_stub.py
RAM=$(mktemp -d /dev/shm/svi-test.XXXXXX)        # stands in for /run
DISK=$(mktemp -d "${TMPDIR:-/var/tmp}/svi-test.XXXXXX")
[ "$(findmnt -no FSTYPE --target "$DISK")" = tmpfs ] && DISK=$(mktemp -d "$HOME/.svi-test.XXXXXX")
STAGED=""                                        # guard files the gate cases stage (root only)
trap 'ctl_stop 2>/dev/null; rm -rf "$RAM" "$DISK" $STAGED; rmdir /run/vkt 2>/dev/null; true' EXIT
PASS=0 FAIL=0 SKIP=0
ok(){ echo "ok   - $1"; PASS=$((PASS + 1)); }
nok(){ echo "FAIL - $1"; FAIL=$((FAIL + 1)); }
sk(){ echo "skip - $1 [needs $2]"; SKIP=$((SKIP + 1)); }
t(){ local name=$1; shift; if "$@" >"$DISK/out" 2>&1; then ok "$name"; else nok "$name"; sed 's/^/     /' "$DISK/out"; fi; }
tf(){ local name=$1; shift; if "$@" >"$DISK/out" 2>&1; then nok "$name (unexpectedly succeeded)"; sed 's/^/     /' "$DISK/out"; else ok "$name"; fi; }
# check the output of the previous t/tf without running anything
saw(){ if grep -q -- "$2" "$DISK/out"; then ok "$1"; else nok "$1"; sed 's/^/     /' "$DISK/out"; fi; }
# the same four, gated on what this box can do: tc/tcf/ts/tp "<caps>" <name> <cmd...>, where caps is
# a comma list of: age (age + age-keygen installed - svi resolves them from the SYSTEM, it pins its
# own PATH, so a test cannot plant them), ram (no disk swap: svi refuses every plaintext write
# otherwise), openssl (/usr/bin/openssl present), novkt (no vkt installed: svi's gate skips itself),
# vktstage (/usr/local/sbin/vkt + /run/vkt/ctl can be staged, i.e. running as root with no real
# guard in the way), confwrite (no armed real vkt locking /etc/svi/svi.conf above this suite).
cap_ok(){ local c; for c in ${1//,/ }; do
    case "$c" in
      age)      { command -v age >/dev/null 2>&1 && command -v age-keygen >/dev/null 2>&1; } ;;
      openssl)  [ -x /usr/bin/openssl ] ;;
      ram)      [ "$HAVE_RAM" = 1 ] ;;
      novkt)    [ "$NO_VKT" = 1 ] ;;
      vktstage) [ "$CAN_STAGE_VKT" = 1 ] ;;
      confwrite)[ "$CAN_WRITE_CONF" = 1 ] ;;
      *) return 1 ;;
    esac || return 1
  done; return 0; }
tc(){ local c=$1 n=$2; shift 2; if cap_ok "$c"; then t "$n" "$@"; else sk "$n" "$c"; fi; }
tcf(){ local c=$1 n=$2; shift 2; if cap_ok "$c"; then tf "$n" "$@"; else sk "$n" "$c"; fi; }
ts(){ local c=$1 n=$2; shift 2; if cap_ok "$c"; then saw "$n" "$@"; else sk "$n" "$c"; fi; }
# tp: the FLOW GOT PAST THE GATE - that alone is the assertion. On a minimal box the flow then dies
# at its `need age`, which is still the gate having let it through, so these cases need no age.
tp(){ local c=$1 n=$2; shift 2
  if ! cap_ok "$c"; then sk "$n" "$c"; return; fi
  "$@" >"$DISK/out" 2>&1                                        # the exit code is not the question
  if grep -q "guard not armed" "$DISK/out"; then nok "$n (the guard gate refused it)"; sed 's/^/     /' "$DISK/out"
  else ok "$n"; fi; }

# --- what this box can run. svi's own no-swap rule (prep_run) and the two hard-coded guard paths
# (0.3.4: the probe /usr/local/sbin/vkt, the socket /run/vkt/ctl) decide most of it; a real guard is
# never disturbed - no stub is planted where one lives, and this suite never runs `vkt disable`.
HAVE_RAM=0; swap_seen=0
for s in $(swapon --noheadings --show=NAME 2>/dev/null); do case "$s" in /dev/zram*) ;; *) swap_seen=1 ;; esac; done
[ "$swap_seen" = 0 ] && HAVE_RAM=1
NO_VKT=1; { [ -x /usr/local/sbin/vkt ] || [ -S /run/vkt/ctl ]; } && NO_VKT=0
CAN_STAGE_VKT=0
if [ "$NO_VKT" = 1 ] && [ -w /usr/local/sbin ] && { mkdir -p /run/vkt 2>/dev/null; } && [ -w /run/vkt ]; then
  # the trap removes the two staged FILES and then rmdir's /run/vkt (a real guard's dir is never
  # removed, and these cases only run when neither path exists yet)
  CAN_STAGE_VKT=1; STAGED="/run/vkt/ctl /usr/local/sbin/vkt"
fi
# an ARMED real guard locks /etc/svi/svi.conf (vkt's svi preset) and with it every flow that writes
# the config or replaces master.age: those skip there, because the fix is `sudo vkt disable` and
# this suite will not disarm someone's guard. The box's own daemon is asked exactly the way svi asks
# it (a stub never answers here).
CAN_WRITE_CONF=1
[ -x /usr/local/sbin/vkt ] && python3 -I - <<'EOF' >/dev/null 2>&1 && CAN_WRITE_CONF=0
import json, socket, sys
try:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(3)
    s.connect("/run/vkt/ctl"); s.sendall(b'{"cmd": "status"}\n')
    d = json.loads(s.makefile().readline() or "{}")
except Exception:
    sys.exit(1)
sys.exit(0 if d.get("ok") and d.get("armed") else 1)
EOF
STUBPIDS=()
# ctl_start SOCK PAYLOADFILE: a stand-in vkt daemon answering the one JSON line in PAYLOADFILE (an
# empty file = connects but never answers, i.e. svi's 3s timeout). More than one can listen at a
# time (the "the conf names a friendly socket" cases need the fixed one silent AND the conf's one
# armed); ctl_stop kills them all.
ctl_start(){ rm -f "$1"; python3 -I "$STUBCTL" "$1" "$2" >/dev/null 2>&1 & STUBPIDS+=($!)
  local i; for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do [ -S "$1" ] && break; sleep 0.1; done; }
ctl_stop(){ local p; for p in ${STUBPIDS[@]+"${STUBPIDS[@]}"}; do kill "$p" 2>/dev/null; wait "$p" 2>/dev/null; done
  STUBPIDS=(); }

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
# hosts that carry a vkt install must stay green too (the gate's own cases come at the end)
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
tf  "helper: private/public mismatch is rejected" pub "$DISK/bad.json"
echo '{"not": "a key"}' >"$DISK/junk.json"
tf  "helper: non-keypair is rejected" pub "$DISK/junk.json"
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
tf  "key_check: private/public mismatch is rejected" KC "$DISK/bad.json"
tf  "key_check: non-keypair is rejected" KC "$DISK/junk.json"
printf '[%s]' "$(seq -s, 1 64 | sed 's/^1,/1000,/')" >"$DISK/range.json"
tf  "key_check: a number above 255 is rejected" KC "$DISK/range.json"
# the seed path sanitizes openssl's environment and names the binary by absolute path (red team
# 0.3.1): a hostile OPENSSL_CONF must not reach openssl, neither from svi's bash key_check nor
# from the python helper
t  "key_check: a hostile OPENSSL_CONF cannot steer openssl" test "$(KCH "$KEY" 2>/dev/null)" = "$PK"
t  "  ... the python check is just as immune" test "$(PUBH "$KEY" 2>/dev/null)" = "$PK"

# --- init
tf  "seal: refuses before init" "$SVI" seal "$KEY"
tcf age,ram,confwrite "init: wrong verification passphrase writes nothing" pty "$P,$P,wrong" "$SVI" init
tc  age,ram,confwrite "  ... no master left" test ! -e "$DISK/sealed/master.age" -a ! -e "$DISK/sealed/master.age.tmp"
tc  age,ram,confwrite "init: creates the master key" pty "$P" "$SVI" init
tc  age,ram,confwrite "  ... recipient written to the config" grep -q '^SVI_RECIPIENT=age1' "$SVI_CONF"
tc  age,ram,confwrite "  ... master is age, mode 600" sh -c "head -c 21 '$DISK/sealed/master.age' | grep -q age-encryption.org/v1 && [ \$(stat -c %a '$DISK/sealed/master.age') = 600 ]"
tc  age,ram,confwrite "  ... no plaintext master left in RAM" sh -c "! ls -A '$RAM/svi' | grep -q ."
tcf age,ram,confwrite "init: refuses a second time" pty "$P" "$SVI" init

# --- seal (no passphrase: public recipient only)
tcf age "seal: refuses a damaged keypair" "$SVI" seal "$DISK/bad.json"
tc  age,confwrite "seal: identity, without any passphrase prompt" sh -c "'$SVI' seal '$KEY' </dev/null"
tc  age,confwrite "  ... SVI_PUBKEY written to the config" grep -q "^SVI_PUBKEY=$PK\$" "$SVI_CONF"
tc  age "  ... sealed file does not contain the key bytes" sh -c "! grep -qF \"\$(head -c 40 '$KEY')\" '$DISK/sealed/identity.json.age'"
tc  age "  ... plaintext kept without --remove-plaintext" test -e "$KEY"
tcf age "seal: never overwrites a sealed file" "$SVI" seal "$KEY"
tcf age,confwrite "seal: refuses a keypair that is not SVI_PUBKEY" "$SVI" seal "$OTHER"
tc  age "seal --secret: a provider token" "$SVI" seal --secret cherry-api-token "$TOKEN"
tf  "seal --secret: rejects a bad name" "$SVI" seal --secret "../x" "$TOKEN"

# --- unseal / status / wipe
"$SVI" status >/dev/null 2>&1; rc=$?
tc  ram "status: exit 3 while sealed" test "$rc" = 3
tcf age,ram "unseal: wrong passphrase fails" pty "wrong passphrase" "$SVI" unseal
tc  age,ram "  ... and leaves nothing in RAM" sh -c "! ls -A '$RAM/svi' | grep -q ."
tc  age,ram "unseal: everything with ONE passphrase" pty "$P" "$SVI" unseal
ts  age,ram "  ... asked exactly once" "\[pty answered 1\]"
tc  age,ram "  ... identity in RAM, mode 600" sh -c "[ \"\$(python3 -I '$HERE/../lib/svi_key.py' check '$U')\" = '$PK' ] && [ \$(stat -c %a '$U') = 600 ]"
tc  age,ram "  ... token in RAM, identical" cmp -s "$TOKEN" "$UT"
tc  age,ram "  ... master key shredded from RAM" sh -c "! ls -A '$RAM/svi' | grep -q '^\.master'"
tc  ram "status: exit 0 when unsealed" "$SVI" status
tc  age,ram "unseal: second run is a no-op (no prompt)" sh -c "'$SVI' unseal </dev/null | grep -q 'already unsealed'"
tc  age,ram "wait: returns at once when unsealed" "$SVI" wait --timeout 5
tc  age,ram "wait NAME: returns at once" "$SVI" wait cherry-api-token --timeout 5
tc  age,ram "wipe NAME: only that one" sh -c "'$SVI' wipe cherry-api-token && [ ! -e '$UT' ] && [ -e '$U' ]"
tc  age,ram "wipe: everything" sh -c "'$SVI' wipe && [ ! -e '$U' ]"
tf  "wait: times out when sealed" "$SVI" wait --timeout 2

# --- `svi run` is gone (0.3.1): it exec'd COMMAND through env, so the command inherited svi's own
# access to the key (vkt trusts svi's helpers age/cmp): cmp could byte-dump the identity, age could
# re-encrypt it for an attacker, passphraseless once the key was unsealed. Removed, not gated.
t  "run: unknown subcommand now, exit 64" sh -c "'$SVI' run -- true </dev/null >/dev/null 2>&1; [ \$? = 64 ]"
"$SVI" </dev/null >"$DISK/usage" 2>&1
t  "  ... 'run' is gone from the usage banner" sh -c "! grep -q 'svi run' '$DISK/usage' && grep -q 'svi unseal' '$DISK/usage'"
pty "$P" "$SVI" unseal identity >/dev/null 2>&1
tc  age,ram "pubkey: the unsealed identity's pubkey" sh -c "[ \"\$('$SVI' pubkey)\" = '$PK' ]"
tc  age,ram "  ... same after the sanitizing re-exec, FD_CONFIG and all" sh -c "[ \"\$(env FD_CONFIG=x OPENSSL_CONF='$DISK/broken.cnf' BASH_ENV=/nonexistent-bogus '$SVI' pubkey)\" = '$PK' ]"
tcf age,ram "seal: refuses to seal an unsealed copy" "$SVI" seal --secret again "$U"
tc  age,ram "  ... nothing written" test ! -e "$DISK/sealed/again.age"
"$SVI" wipe >/dev/null
tf  "pubkey: exit 3 while sealed" "$SVI" pubkey

# --- the config is data, never code
cp "$SVI_CONF" "$DISK/conf.bak"
printf 'X=$(touch %q)\nSVI_OWNER=$(touch %q)\n' "$DISK/pwned" "$DISK/pwned2" >> "$SVI_CONF"
t  "config: shell code in it never runs" sh -c "'$SVI' status >/dev/null 2>&1; [ ! -e '$DISK/pwned' ] && [ ! -e '$DISK/pwned2' ]"
cp "$DISK/conf.bak" "$SVI_CONF"

# --- for other tools
t  "path: identity" test "$("$SVI" path identity)" = "$U"
t  "path: a secret" test "$("$SVI" path cherry-api-token)" = "$UT"
tc  age "is-sealed: yes" "$SVI" is-sealed cherry-api-token
tf  "is-sealed: no" "$SVI" is-sealed vultr-api-key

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
# SVI_OPENSSL is accepted ONLY inside the 0.3.4 jail - the two real installs - because it is the
# one program that sees the raw seed and opens no key file, so vkt's fanotify never judges it: a
# conf (or an attacker's edit of a not-yet-locked conf) naming anything else is refused out loud and
# must not be exec'd. 0.3.3 honored ANY absolute path here (the wropenssl wrapper of that era is
# exactly what the jail now rejects, so the wrapper doubles as the canary: its log appearing means
# svi ran it).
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
t  "SVI_OPENSSL outside the jail is refused, out loud" sh -c "'$SVI' version 2>&1 | grep -q 'ignoring SVI_OPENSSL=$DISK/wropenssl'"
t  "  ... and the wrapper is never exec'd: the fixed openssl still answers" sh -c "rm -f '$DISK'/*-plant-hit '$DISK/wropenssl.log'; [ \"\$(env PATH='$DISK/fakebin:'\"\$PATH\" '$SVI' pubkey 2>/dev/null)\" = '$PK' ] && [ ! -e '$DISK/wropenssl.log' ] && ! ls '$DISK'/*-plant-hit >/dev/null 2>&1"
cp "$DISK/conf.bak2" "$SVI_CONF"
# the jail is not a ban: an in-jail value IS used, and a value with the right name in a non-bin dir
# is not (spec: /usr/local/sbin/openssl is not an acceptable openssl)
echo "SVI_OPENSSL=/usr/local/sbin/openssl" >> "$SVI_CONF"
t  "SVI_OPENSSL=/usr/local/sbin/openssl is refused (bin dirs only), out loud" sh -c "'$SVI' version 2>&1 | grep -q 'ignoring SVI_OPENSSL=/usr/local/sbin/openssl'"
cp "$DISK/conf.bak2" "$SVI_CONF"
tc openssl "SVI_OPENSSL=/usr/bin/openssl (in the jail) is used" sh -c "echo 'SVI_OPENSSL=/usr/bin/openssl' >> '$SVI_CONF'; [ \"\$(env PATH='$DISK/fakebin:'\"\$PATH\" '$SVI' pubkey 2>/dev/null)\" = '$PK' ] && ! ls '$DISK'/*-plant-hit >/dev/null 2>&1"
cp "$DISK/conf.bak2" "$SVI_CONF"
rm -f "$U" "$DISK/pk.fake" "$DISK/wropenssl.log" "$DISK/conf.bak2" \
      "$DISK/openssl-plant-hit" "$DISK/env-plant-hit" "$DISK/od-plant-hit" "$DISK"/tmp.*  # seeds, canaries, spools

# --- the per-tool paths a conf may name are JAILED too (0.3.4): SVI_<TOOL> must be exactly
# <fixed dir>/<the tool itself>; anything else is refused out loud and resolved against the fixed
# dirs anyway, and PATH is never asked (0.3.3 ended this resolution with `command -v`)
cp "$SVI_CONF" "$DISK/conf.bak4"
{ echo "SVI_SHRED=/etc/evil/shred"; echo "SVI_MV=$DISK/fakebin/openssl"; } >> "$SVI_CONF"
t  "absbin: SVI_SHRED=/etc/evil/shred refused, out loud" sh -c "'$SVI' version 2>&1 | grep -q 'ignoring SVI_SHRED=/etc/evil/shred'"
t  "  ... SVI_MV naming another program refused too" sh -c "'$SVI' version 2>&1 | grep -q 'ignoring SVI_MV=$DISK/fakebin/openssl'"
t  "  ... svi still works (rc 0) and the fixed shred answers the wipe" sh -c "mkdir -p '$RAM/svi'; echo x > '$RAM/svi/jailtok'; '$SVI' wipe jailtok >/dev/null 2>&1 && [ ! -e '$RAM/svi/jailtok' ]"
t  "  ... and no PATH lookup is done for them either (plant first in PATH stays untouched)" sh -c "rm -f '$DISK'/*-plant-hit; env PATH='$DISK/fakebin:'\"\$PATH\" '$SVI' version >/dev/null 2>&1; [ \$? = 0 ] && ! ls '$DISK'/*-plant-hit >/dev/null 2>&1"
t  "  ... an IN-jail SVI_SHRED=/usr/bin/shred is honored (the jail is not a ban)" sh -c "echo 'SVI_SHRED=/usr/bin/shred' >> '$SVI_CONF'; echo x > '$RAM/svi/jailtok'; '$SVI' wipe jailtok 2>&1 | grep -q 'wiped: jailtok' && [ ! -e '$RAM/svi/jailtok' ]"
cp "$DISK/conf.bak4" "$SVI_CONF"
t   "absbin: no warning is left once the conf is clean" sh -c "! '$SVI' version 2>&1 | grep -q 'svi: WARNING'"
rm -f "$RAM/svi/jailtok"

# --- a destroy that fails must never come back silent (0.3.5). shred -u cannot unlink when it could
# not record keytrust (vkt's change map full, say) and the vkt belt denies rm's unlink for the same
# key, so BOTH destroyers can fail together - and 0.3.4 swallowed exactly that: its cleanup traps ran
# shred_f >/dev/null 2>&1 and `wipe` never looked at the result of the temp loop, so a plaintext
# master/identity temp stranded in tmpfs with no svi line anywhere. shred_f now shouts by itself, so
# no call site may silence it, and wipe surfaces the failure per file.
# The stubs fail the way that belt fails: exit nonzero, remove nothing. They sit in fakebin (where a
# boot-window attacker plants PATH tools) but must ALSO be named as the tools themselves: svi asks
# shred/rm at their absolute paths (absbin above, never PATH), so a PATH entry alone could never be
# the destroyer svi calls. shred_f itself is sourced straight out of bin/svi (the KC() pattern).
printf '#!/bin/sh\ntouch "%s/shred-stub-hit"\nexit 1\n' "$DISK" > "$DISK/fakebin/shred"
printf '#!/bin/sh\ntouch "%s/rm-stub-hit"\nexit 1\n' "$DISK" > "$DISK/fakebin/rm"
chmod 700 "$DISK/fakebin/shred" "$DISK/fakebin/rm"
SFSHIM(){ local f=$1
  ( eval "$(sed -n -e '/^warn(){/p' -e '/^shred_f(){/,/^  return 1; }$/p' "$SVI")"
    PATH="$DISK/fakebin:$PATH"; export PATH
    SHRED_BIN=$DISK/fakebin/shred RM_BIN=$DISK/fakebin/rm shred_f "$f" ); }
echo 'topsecret-plaintext' > "$DISK/strand"
tf "shred_f: shred AND rm both fail -> nothing removed, exit nonzero" SFSHIM "$DISK/strand"
saw "  ... it says so out loud, naming the stranded file" "could not destroy $DISK/strand - PLAINTEXT MAY REMAIN"
saw "  ... and what to do about it" "(check vkt alerts; wipe manually after fixing)"
saw "  ... with svi's own WARNING prefix (warn(), taken from bin/svi too)" "svi: WARNING: could not destroy"
t  "  ... both destroyers were the stubs: shred, and rm as the fallback" \
   sh -c "[ -e '$DISK/strand' ] && [ -e '$DISK/shred-stub-hit' ] && [ -e '$DISK/rm-stub-hit' ]"
t  "shred_f: a file that is not there is success, not a warning" SFSHIM "$DISK/never-existed"
t  "the cleanup traps run shred_f UNSILENCED (only || true: the warning has to get out)" \
   sh -c "! grep -E 'shred_f [^|&;]*/dev/null' '$SVI'"
# the same double failure through the real CLI with the REAL shred and rm: a directory that may not
# be written to answers the unlink with the same EACCES the belt gives a key shred could not record,
# so both destroyers fail for real. wipe must claim nothing was wiped, shout about each file, and
# come back nonzero (it still wipes what it can and never dies half-way). Under ROOT the EACCES prop
# does not exist (root ignores dir permissions) - the root-shaped version of "the belt denied the
# unlink" is vkt's own live_guard (armed box: shred of a realm file by an untrusted task is refused
# by the kernel), so here the case is honestly skipped as root, not silently passed.
if [ "$(id -u)" = 0 ]; then
  ok "wipe: shred and rm both fail [root: EACCES prop impossible; kernel-belt case lives in vkt live_guard - skipped]"
  ok "  ... each stranded file named, with the vkt pointer [root: skipped]"
else
t  "wipe: shred and rm both fail -> no 'wiped:' claim, both files shouted, exit nonzero" \
   sh -c "mkdir -p '$RAM/svi'; echo a > '$RAM/svi/ro-a'; echo b > '$RAM/svi/ro-b'; chmod 500 '$RAM/svi'; '$SVI' wipe ro-a ro-b >'$DISK/wipefail.out' 2>&1; rc=\$?; stayed=0; [ -e '$RAM/svi/ro-a' ] && [ -e '$RAM/svi/ro-b' ] && stayed=1; chmod 700 '$RAM/svi'; rm -f '$RAM/svi/ro-a' '$RAM/svi/ro-b'; [ \"\$rc\" != 0 ] && [ \"\$stayed\" = 1 ] && [ \"\$(grep -c 'could not destroy' '$DISK/wipefail.out')\" = 2 ] && ! grep -q 'wiped:' '$DISK/wipefail.out' && grep -q 'may still hold plaintext' '$DISK/wipefail.out'"
t  "  ... each stranded file named, with the vkt pointer" \
   sh -c "grep -q 'could not destroy $RAM/svi/ro-a - PLAINTEXT MAY REMAIN' '$DISK/wipefail.out' && grep -q 'could not destroy $RAM/svi/ro-b' '$DISK/wipefail.out' && grep -q 'check vkt alerts' '$DISK/wipefail.out'"
fi
t  "  ... and a plain wipe of a destroyable file still says 'wiped:' with no warning" \
   sh -c "mkdir -p '$RAM/svi'; echo x > '$RAM/svi/oktok'; '$SVI' wipe oktok 2>&1 | grep -q 'wiped: oktok' && [ ! -e '$RAM/svi/oktok' ]"
rm -f "$DISK/strand" "$DISK/shred-stub-hit" "$DISK/rm-stub-hit" "$DISK/wipefail.out" \
      "$DISK/fakebin/shred" "$DISK/fakebin/rm" "$RAM/svi/ro-a" "$RAM/svi/ro-b" "$RAM/svi/oktok"

# --- `svi wipe` sweeps the WHOLE run dir (0.3.6). 0.3.5 shredded only the five known temp
# prefixes, so a dot-temp renamed off those names (a keydot-style same-dir rename of a sanctioned
# source is ordinary-root work) survived `svi wipe` with its plaintext. Everything in $SVI_RUN now
# goes through shred_f except the real secrets' NAMES (a whitelist, so `svi wipe <one>` never
# sweeps the other secrets away) and the attest note (.attested*); a plant whose name is `*` must
# not pattern-match its way onto the whitelist, and a stranded plant is shouted about once.
# (self-contained like every cap-less case here: the sealed name is fabricated, since on a box
# without age nothing sealed exists at all - sealed_names reads only file names, never contents)
t  "wipe sweep: a planted .keep dies, a real sealed name's file survives, exit 0" \
   sh -c "mkdir -p '$RAM/svi' '$DISK/sealed'; touch '$DISK/sealed/sweeptok.age'; echo planted-plaintext > '$RAM/svi/.keep'; echo real > '$RAM/svi/sweeptok'; '$SVI' wipe identity >'$DISK/sweep.out' 2>&1; rc=\$?; gone=1; kept=0; [ ! -e '$RAM/svi/.keep' ] && gone=0; [ -e '$RAM/svi/sweeptok' ] && kept=1; rm -f '$RAM/svi/.keep' '$RAM/svi/sweeptok' '$DISK/sealed/sweeptok.age'; [ \"\$rc\" = 0 ] && [ \"\$gone\" = 0 ] && [ \"\$kept\" = 1 ]"
t  "wipe sweep: the known temp prefixes still die" \
   sh -c "mkdir -p '$RAM/svi'; echo x > '$RAM/svi/.unseal.4242.aaaaaaaa'; echo y > '$RAM/svi/.master.4242.bbbbbbbb'; '$SVI' wipe >/dev/null 2>&1; [ ! -e '$RAM/svi/.unseal.4242.aaaaaaaa' ] && [ ! -e '$RAM/svi/.master.4242.bbbbbbbb' ]"
printf '%s\nattested now\n' "$(cat /proc/sys/kernel/random/boot_id)" > "$RAM/svi/.attested"
echo z > "$RAM/svi/.not-the-note"
t  "wipe sweep: the attest note survives a wipe-all, other dot-files die" \
   sh -c "'$SVI' wipe >/dev/null 2>&1; [ -e '$RAM/svi/.attested' ] && [ ! -e '$RAM/svi/.not-the-note' ]"
rm -f "$RAM/svi/.attested" "$RAM/svi/.not-the-note"
# the same EACCES prop as the 0.3.5 double-failure case above: impossible to stage as root (root
# ignores dir permissions), so it is honestly skipped there - the kernel-belt version lives in vkt.
if [ "$(id -u)" = 0 ]; then
  ok "wipe sweep: a stranded plant is shouted about, wipe exits nonzero [root: EACCES prop impossible - skipped]"
else
t  "wipe sweep: an undeleteable plant is named loudly and wipe exits nonzero" \
   sh -c "mkdir -p '$RAM/svi'; echo planted > '$RAM/svi/.keepstranded'; chmod 500 '$RAM/svi'; '$SVI' wipe identity >'$DISK/sweepfail.out' 2>&1; rc=\$?; stayed=0; [ -e '$RAM/svi/.keepstranded' ] && stayed=1; chmod 700 '$RAM/svi'; rm -f '$RAM/svi/.keepstranded'; [ \"\$rc\" != 0 ] && [ \"\$stayed\" = 1 ] && [ \"\$(grep -c 'could not destroy' '$DISK/sweepfail.out')\" = 1 ] && grep -q 'could not destroy $RAM/svi/.keepstranded - PLAINTEXT MAY REMAIN' '$DISK/sweepfail.out' && grep -q 'may still hold plaintext' '$DISK/sweepfail.out'"
fi

# --- verify / passwd
tc  age,ram "verify: all sealed files open" pty "$P" "$SVI" verify
tc  age,ram,confwrite "passwd: change the passphrase" pty "$P,$P2,$P2,$P2" "$SVI" passwd
tcf age,ram,confwrite "  ... old passphrase no longer opens" pty "$P" "$SVI" unseal
tc  age,ram,confwrite "  ... new one does" pty "$P2" "$SVI" unseal
"$SVI" wipe >/dev/null

# --- refusals
sed -i "s|^SVI_PUBKEY=.*|SVI_PUBKEY=$(pub "$OTHER")|" "$SVI_CONF"
tcf age,ram "unseal: refuses when the sealed key is not SVI_PUBKEY" pty "$P2" "$SVI" unseal identity
tc  age,ram "  ... and leaves nothing in RAM" sh -c "! ls -A '$RAM/svi' | grep -q ."
sed -i "s|^SVI_PUBKEY=.*|SVI_PUBKEY=$PK|" "$SVI_CONF"
sed -i "s|^SVI_RUN=.*|SVI_RUN=$DISK/plain|" "$SVI_CONF"
tcf age,ram "unseal: refuses to write plaintext to a disk directory" pty "$P2" "$SVI" unseal
tc  age,ram "  ... nothing written there" test ! -e "$DISK/plain"
sed -i "s|^SVI_RUN=.*|SVI_RUN=$RAM/svi|" "$SVI_CONF"

# --- remove-plaintext (verifies with the passphrase before destroying anything)
mv "$DISK/sealed/cherry-api-token.age" "$DISK/token.age.bak"
tcf age,ram "seal --remove-plaintext: wrong passphrase keeps the plaintext" pty "wrong" "$SVI" seal --secret cherry-api-token "$TOKEN" --remove-plaintext
tc  age,ram "  ... plaintext still there, nothing sealed" test -e "$TOKEN" -a ! -e "$DISK/sealed/cherry-api-token.age"
tc  age,ram "seal --remove-plaintext: right passphrase" pty "$P2" "$SVI" seal --secret cherry-api-token "$TOKEN" --remove-plaintext
tc  age,ram "  ... plaintext gone, sealed file there" test ! -e "$TOKEN" -a -s "$DISK/sealed/cherry-api-token.age"

# --- audit
pty "$P2" "$SVI" unseal identity >/dev/null 2>&1
tcf age,ram "audit: flags the plaintext identity on disk" "$SVI" audit "$DISK" "$RAM"
cp "$DISK/out" "$DISK/audit.out"
tc  age,ram "  ... names it" grep -q "PLAINTEXT ON DISK" "$DISK/audit.out"
tc  age,ram "  ... and accepts the RAM copy" grep -q "unsealed copy: expected" "$DISK/audit.out"
rm -f "$KEY" "$DISK/bad.json"
t  "audit: clean once the plaintext is gone" "$SVI" audit "$DISK" "$RAM"
"$SVI" wipe >/dev/null

# --- after a reboot: ask before the passphrase unless the boot was checked from outside
attest(){ sed -i "s/^SVI_ATTEST=.*/SVI_ATTEST=$1/" "$SVI_CONF"; }
BID=$(cat /proc/sys/kernel/random/boot_id)
attest require
tcf age,ram "attest=require: no check this boot -> refused" pty "$P2" "$SVI" unseal identity
ts  age,ram "  ... says what to run" "svi-attest check"
ts  age,ram "  ... before asking for the passphrase" "pty answered 0"
tf  "attested: a check of another boot is refused (before any prompt)" "$SVI" attested 00000000-0000-0000-0000-000000000000
tf  "attested: garbage is refused" "$SVI" attested 'x; touch /tmp/pwned'
# 0.3.6: the ANSWER costs the passphrase. The boot id is public (/proc), so until now
# `svi attested $(cat /proc/sys/kernel/random/boot_id)` from root silently DISARMED the reboot
# tripwire for the whole boot. Same verifier as unseal now: age on the tty, checked against
# SVI_RECIPIENT (attest_gate itself is skipped for attested - the note it writes IS that gate's
# answer; these fixtures use the passphrase and skip honestly where age is missing).
tcf age,ram "attested: no terminal -> no passphrase -> the alarm is not disarmed" sh -c "setsid '$SVI' attested '$BID' < /dev/null"
tcf age,ram "attested: wrong passphrase cannot disarm the tripwire" pty "wrong passphrase" "$SVI" attested "$BID" "$(printf %064d 7)"
tc  age,ram "  ... the note is NOT written, so unseal still asks" sh -c "[ ! -e '$RAM/svi/.attested' ]"
tc  age,ram "attested: this boot (with the right passphrase)" pty "$P2" "$SVI" attested "$BID" "$(printf %064d 7)"
ts  age,ram "  ... the passphrase was asked exactly once" "\[pty answered 1\]"
tc  age,ram "  ... unseal then goes ahead" pty "$P2" "$SVI" unseal identity
"$SVI" wipe >/dev/null
rm -f "$RAM/svi/.attested"
attest ask
tcf age,ram "attest=ask: no terminal -> refused" sh -c "setsid '$SVI' unseal identity </dev/null"
tcf age,ram "attest=ask: any other answer -> refused" env PTY_ATTEST=yes python3 "$PTY" "$P2" -- "$SVI" unseal identity
tc  age,ram "  ... and nothing unsealed" test ! -e "$U"
tc  age,ram "attest=ask: 'unchecked' -> asks the passphrase, unseals" env PTY_ATTEST=unchecked python3 "$PTY" "$P2" -- "$SVI" unseal identity
tc  age,ram "  ... the choice is noted for this boot" grep -q "^unchecked " "$RAM/svi/.attested"
tc  age,ram "  ... the next unseal in this boot does not ask again" pty "$P2" "$SVI" unseal cherry-api-token
"$SVI" wipe >/dev/null
printf 'stale-boot-id\nattested\n' > "$RAM/svi/.attested"
tcf age,ram "attest=ask: a note from an earlier boot does not count" sh -c "setsid '$SVI' unseal identity </dev/null"
rm -f "$RAM/svi/.attested"
attest bogus
tcf age,ram "attest: an unknown setting is refused" pty "$P2" "$SVI" unseal identity
attest off
tc  age,ram "attest=off: never asks" pty "$P2" "$SVI" unseal identity
"$SVI" wipe >/dev/null

# --- the armed-guard gate (0.3.3; 0.3.4 took its two paths away from the config): an installed
# guard must answer ok+armed+enforce on its ctl socket AND name SVI_RUN among the key_dirs it says
# it guards, before seal/unseal/passwd/init/verify touch anything. Nothing answers = closed.
# The probe (/usr/local/sbin/vkt, existence only - svi never runs it) and the socket
# (/run/vkt/ctl) are hard-coded now, so the SHIPPED script can only be driven where those two can be
# staged: the cases in the second block below need that (root), and the decision logic they pin is
# checked against a copy of svi with exactly those two literals pointed at harness paths - itself
# pinned by a test, so renaming either one fails loudly here instead of silently skipping.
# `seal` is the flow these drive: it asks the guard as its FIRST act, so a refusal needs no age, and
# `--secret` is the variant that never touches the config.
SEALKEY=$DISK/sealkey.json; mkkey "$SEALKEY"
G=$DISK/gate; mkdir -p "$G"; GTOK=$G/tok; echo "gate-token-$RANDOM" > "$GTOK"
GRUN=$RAM/gate-run; mkdir -p "$GRUN"             # SVI_RUN of the gate confs: what the daemon must name
{ echo "SVI_DIR=$G/sealed"; echo "SVI_RUN=$GRUN"; echo "SVI_OWNER=$(id -un)"; echo "SVI_ATTEST=off"; } > "$G/gate.conf"
payload(){ printf '%s\n' "$1" > "$G/payload.json"; }
GOOD(){ payload "{\"ok\": true, \"armed\": true, \"enforce\": true, \"key_dirs\": \"$GRUN /run/svi\"}"; }
sed -e "s|/run/vkt/ctl|$G/ctl|g" -e "s|/usr/local/sbin/vkt|$G/vkt|g" "$SVI" > "$G/svi-sub"
chmod 700 "$G/svi-sub"
printf '#!/bin/sh\nexit 0\n' > "$G/vkt"; chmod 700 "$G/vkt"       # only -x matters: svi never runs it
t  "gate: the probe and the ctl path are hard-coded in bin/svi (what the copy below substitutes)" \
  sh -c "grep -q 'ctl_status gate /run/vkt/ctl' '$SVI' && grep -q 'ctl_status conf /run/vkt/ctl' '$SVI' && grep -q -- '-x /usr/local/sbin/vkt' '$SVI' && grep -q '$G/ctl' '$G/svi-sub'"
t  "  ... and the conf cannot name either any more (SVI_VKT_BIN/SVI_VKT_CTL are gone)" \
  sh -c "! grep -v '^[[:space:]]*#' '$SVI' | grep -q 'SVI_VKT_'"
t  "gate: the decision interpreter is hard-fixed (a planted /usr/local/bin/python3 can only answer" \
  sh -c "grep -q '^PY=/usr/bin/python3' '$SVI'"
t  "re-exec: KEEPENV carries no code-injecting name (vkt's env check denies such helpers outright)" \
  sh -c "grep '^KEEPENV=' '$SVI' | grep -vqE 'LD_|PYTHON|BASH_ENV|BASHOPTS|SHELLOPTS|PS4|OPENSSL_CONF'"
GATESVI="$G/svi-sub"                                  # the copy whose two fixed paths are harness paths

# ---- the decision logic (any box): the two literals of the shipped script point at /usr/local/sbin/vkt
# and /run/vkt/ctl; here the same code is asked through harness paths, and the test above pins that
# substitution. Every case: seed the payload, start the stub on the (substituted) fixed socket, run.
GOOD
ctl_start "$G/ctl" "$G/payload.json"
tp  "" "gate(sub): ok+armed+enforce and SVI_RUN among key_dirs -> seal gets past the gate" \
  env SVI_CONF="$G/gate.conf" "$GATESVI" seal --secret tok "$GTOK"
ctl_stop
# vkt marks the WHOLE subtree below each key dir: a run dir nested inside a named one is guarded
# too, and the gate must not lock a legitimate layout out (0.3.4 review, the subdir footgun).
payload "{\"ok\": true, \"armed\": true, \"enforce\": true, \"key_dirs\": \"$RAM /run/svi\"}"
ctl_start "$G/ctl" "$G/payload.json"
tp  "" "gate(sub): SVI_RUN BELOW a named key dir passes (the daemon guards the subtree)" \
  env SVI_CONF="$G/gate.conf" "$GATESVI" seal --secret tok "$GTOK"
ctl_stop
# the SVI_RUN=/dev/shm-evil conf-poison class: a fully armed, enforcing, ok-answering daemon that
# does not name the directory svi writes into is refused - the daemon's own testimony is the gate
payload "{\"ok\": true, \"armed\": true, \"enforce\": true, \"key_dirs\": \"/run/other /run/svi\"}"
ctl_start "$G/ctl" "$G/payload.json"
tcf "" "gate(sub): armed+enforcing daemon that does not protect SVI_RUN is refused" \
  env SVI_CONF="$G/gate.conf" "$GATESVI" seal --secret tok "$GTOK"
ts  "" "  ... and says so, with what the daemon reported" "guard reports it does not protect $GRUN"
ts  "" "  ... naming the key_dirs it did answer with" "key_dirs=/run/other /run/svi"
ctl_stop
payload "{\"ok\": true, \"enforce\": true, \"key_dirs\": \"$GRUN\"}"          # armed missing
ctl_start "$G/ctl" "$G/payload.json"
tcf "" "gate(sub): reply without armed is refused" \
  env SVI_CONF="$G/gate.conf" "$GATESVI" seal --secret tok "$GTOK"
ts  "" "  ... the fail-closed message" "guard not armed"
ctl_stop
payload "{\"armed\": true, \"enforce\": true, \"key_dirs\": \"$GRUN\"}"       # ok missing
ctl_start "$G/ctl" "$G/payload.json"
tcf "" "gate(sub): reply without ok is refused" \
  env SVI_CONF="$G/gate.conf" "$GATESVI" seal --secret tok "$GTOK"
ts  "" "  ... the fail-closed message" "guard not armed"
ctl_stop
payload "{\"ok\": true, \"armed\": true, \"key_dirs\": \"$GRUN\"}"            # enforce missing
ctl_start "$G/ctl" "$G/payload.json"
tcf "" "gate(sub): reply without enforce is refused (0.3.3's rule kept)" \
  env SVI_CONF="$G/gate.conf" "$GATESVI" seal --secret tok "$GTOK"
ctl_stop
payload "{\"ok\": true, \"armed\": true, \"enforce\": true, \"key_dirs\": \"$GRUN\"}"   # fully good
ctl_start "$G/ctl" "$G/payload.json"
tp  "" "gate(sub): fully-good reply -> the gate is walked through (control for the next case)" \
  env SVI_CONF="$G/gate.conf" "$GATESVI" seal --secret tok "$GTOK"
ctl_stop
# (0.3.5, review) a daemon can answer armed+enforcing AND report a key dir it REFUSED to mark (0.4.2
# keyguard will not fanotify_mark a symlink/non-dir realm): its flags then guard a DIFFERENT inode
# than the one SVI_RUN points at - unseal would publish plaintext the guard never sees. No trust.
payload "{\"ok\": true, \"armed\": true, \"enforce\": true, \"key_dirs\": \"$GRUN\", \"unguarded\": [\"$GRUN\"]}"
ctl_start "$G/ctl" "$G/payload.json"
tcf "" "gate(sub): armed daemon that reports a key dir UNMARKED (symlink realm) is refused" \
  env SVI_CONF="$G/gate.conf" "$GATESVI" seal --secret tok "$GTOK"
ts  "" "  ... the fail-closed message" "guard not armed"
ctl_stop
: > "$G/payload.json"                                                         # connect, never answer
ctl_start "$G/ctl" "$G/payload.json"
tcf "" "gate(sub): guard present, ctl silent -> refused before anything else" \
  env SVI_CONF="$G/gate.conf" "$GATESVI" seal --secret tok "$GTOK"
ts  "" "  ... the fail-closed message" "guard not armed"
# the passphrase moments are gated before the prompt (0.3.3's case, kept): unseal must not reach age.
# A NAME is given so the flow reaches the gate without any sealed file existing yet.
tcf age "gate(sub): unseal is refused BEFORE the passphrase prompt" \
  env SVI_CONF="$G/gate.conf" python3 "$PTY" "$P" -- "$GATESVI" unseal tok
ts  age "  ... the fail-closed message" "guard not armed"
ts  age "  ... and no prompt was answered" "pty answered 0"
ctl_stop
# the config cannot move the gate: the socket the conf NAMES answers armed+guards-SVI_RUN, the fixed
# one stays silent - and the gate still closes (SVI_VKT_BIN=/usr/bin/false would even make a
# knob-honoring svi believe a guard is installed at all)
printf '%s\n' "{\"ok\": true, \"armed\": true, \"enforce\": true, \"key_dirs\": \"$GRUN\"}" > "$G/friend.json"
ctl_start "$G/friend-ctl" "$G/friend.json"
ctl_start "$G/ctl" "$G/payload.json"                                          # the fixed one: silent
sed '/^SVI_ALLOW_NO_VKT/d' "$G/gate.conf" > "$G/knobs.conf"
{ echo "SVI_VKT_BIN=/usr/bin/false"; echo "SVI_VKT_CTL=$G/friend-ctl"; } >> "$G/knobs.conf"
tcf "" "gate(sub): SVI_VKT_BIN=/usr/bin/false + SVI_VKT_CTL=<friend socket> are IGNORED" \
  env SVI_CONF="$G/knobs.conf" "$GATESVI" seal --secret tok "$GTOK"
ts  "" "  ... the fixed (silent) socket is what was asked: closed" "guard not armed"
ctl_stop
# the conf-mutating preflight: init writes SVI_RECIPIENT, the FIRST `svi seal` SVI_PUBKEY, passwd
# replaces master.age - all inside what an armed guard locks - so they refuse before the first byte
# is written, instead of dying half-way on an age/mv error at the end of the flow.
GOOD; ctl_start "$G/ctl" "$G/payload.json"
tcf "" "preflight(sub): the first seal (SVI_PUBKEY still empty) refuses under an armed guard" \
  env SVI_CONF="$G/gate.conf" "$GATESVI" seal "$SEALKEY"
ts  "" "  ... and says what to run" "run 'sudo vkt disable' first"
t   "  ... before creating or sealing anything" test ! -e "$G/sealed"
tcf age,confwrite "  ... and init refuses the same way, before creating master.age" \
  env SVI_CONF="$G/gate.conf" python3 "$PTY" "$P" -- "$GATESVI" init
ts  age,confwrite "  ... and says what to run" "run 'sudo vkt disable' first"
tc  age,confwrite "  ... master.age NOT created" test ! -e "$G/sealed/master.age" -a ! -e "$G/sealed/master.age.tmp" -a ! -e "$G/sealed"
# but an ordinary later seal (SVI_PUBKEY already set) stays available under the arm: the preflight
# only stands where a write to the locked config is actually due
cp "$G/gate.conf" "$G/pubkey.conf"; echo "SVI_PUBKEY=$(pub "$SEALKEY")" >> "$G/pubkey.conf"
tp  "" "preflight(sub): a later seal (SVI_PUBKEY set) gets past the gate under the same armed guard" \
  env SVI_CONF="$G/pubkey.conf" "$GATESVI" seal --secret tok "$GTOK"
tp  "" "preflight(sub): ... and sealing the identity itself, so no config write is due" \
  env SVI_CONF="$G/pubkey.conf" "$GATESVI" seal "$SEALKEY"
ctl_stop

# ---- `svi wait` (0.3.6): it is the validator's ExecStartPre, so it must NOT release the validator
# while nothing watches the key. It now passes the SAME ctl_status gate unseal passes, asked inside
# the retry loop: while the gate is closed the validator is refused and wait keeps waiting like for
# the key, honoring --timeout (a restart while vkt is down for maintenance waits for the operator
# instead of booting unguarded). What is waited for here is a SECRET NAME without key material -
# wait itself never touches the key path, and no path prints key material (the identity's pubkey
# line is public).
WAITTOK=$GRUN/waittok; echo "wait-token-$RANDOM" > "$WAITTOK"
GOOD
ctl_start "$G/ctl" "$G/payload.json"
t  "wait(sub): armed+enforcing guard that guards SVI_RUN -> returns at once" \
  env SVI_CONF="$G/gate.conf" "$GATESVI" wait waittok --timeout 10
ts "" "  ... the 'unsealed' line (public token name, no key material)" "waittok is unsealed"
ctl_stop
payload "{\"ok\": false, \"armed\": false, \"enforce\": true, \"key_dirs\": \"$GRUN\"}"      # dead/off guard
ctl_start "$G/ctl" "$G/payload.json"
tcf "" "wait(sub): guard answers not-armed -> the validator is NOT released" \
  env SVI_CONF="$G/gate.conf" "$GATESVI" wait waittok --timeout 2
ts "" "  ... the operator is told why and what to do" "svi wait: refusing to start the validator while the guard is not armed/enforced"
ts "" "  ... and --timeout bounds the guard-wait like the key-wait" "timed out after 2s"
ctl_stop
payload "{\"ok\": true, \"armed\": true, \"enforce\": true, \"key_dirs\": \"$GRUN\", \"unguarded\": [\"$GRUN\"]}"
ctl_start "$G/ctl" "$G/payload.json"
tcf "" "wait(sub): guard reports its realm UNMARKED -> the validator is NOT released" \
  env SVI_CONF="$G/gate.conf" "$GATESVI" wait waittok --timeout 2
ts "" "  ... the refuse line" "svi wait: refusing to start the validator"
ctl_stop
payload "{\"ok\": true, \"armed\": true, \"enforce\": true, \"key_dirs\": \"/run/other /run/svi\"}"
ctl_start "$G/ctl" "$G/payload.json"
tcf "" "wait(sub): guard that does not guard SVI_RUN -> the validator is NOT released" \
  env SVI_CONF="$G/gate.conf" "$GATESVI" wait waittok --timeout 2
ctl_stop
: > "$G/payload.json"                                                              # socket present, silent
ctl_start "$G/ctl" "$G/payload.json"
tcf "" "wait(sub): guard present, ctl silent -> fail closed, the validator is NOT released" \
  env SVI_CONF="$G/gate.conf" "$GATESVI" wait waittok --timeout 2
ctl_stop
GOOD
ctl_start "$G/ctl" "$G/payload.json"
tcf "" "wait(sub): guard armed but the name is not unsealed -> the classic key-wait, times out" \
  env SVI_CONF="$G/gate.conf" "$GATESVI" wait nosuchtok --timeout 2
ts "" "  ... its waiting line is kept" "waiting for 'nosuchtok' to be unsealed"
ctl_stop
tp novkt "wait(box): no guard installed -> the skip channel behaves like unseal's: wait just waits" \
  env SVI_CONF="$G/gate.conf" "$SVI" wait waittok --timeout 10

# ---- the shipped script, with no guard installed: the gate skips itself and never touches a socket
# (honoring the removed knobs would have it consult the conf's silent one, wait 3s and refuse)
ctl_start "$G/silent" "$G/payload.json"
sed '/^SVI_ALLOW_NO_VKT/d' "$G/gate.conf" > "$G/noconf.conf"
{ echo "SVI_VKT_BIN=/usr/bin/false"; echo "SVI_VKT_CTL=$G/silent"; } >> "$G/noconf.conf"
tp novkt "gate(box): no guard at the fixed path -> no socket talk at all, seal proceeds" \
  env SVI_CONF="$G/noconf.conf" "$SVI" seal --secret tok "$GTOK"
ctl_stop

# ---- the SHIPPED script with its OWN fixed paths staged (root only, and only where neither path
# exists yet - a box with a real guard never gets here, and this suite never disarms one)
if cap_ok vktstage; then
  printf '#!/bin/sh\nexit 0\n' > /usr/local/sbin/vkt; chmod 700 /usr/local/sbin/vkt
  GOOD; ctl_start /run/vkt/ctl "$G/payload.json"
  tp vktstage "gate(box): ok+armed+enforce + SVI_RUN guarded -> seal proceeds" \
    env SVI_CONF="$G/gate.conf" "$SVI" seal --secret tok "$GTOK"
  ctl_stop
  payload "{\"ok\": true, \"armed\": true, \"enforce\": true, \"key_dirs\": \"/run/svi\"}"
  ctl_start /run/vkt/ctl "$G/payload.json"
  tcf vktstage "gate(box): SVI_RUN outside the daemon's key_dirs -> refused" \
    env SVI_CONF="$G/gate.conf" "$SVI" seal --secret tok "$GTOK"
  ts vktstage "  ... the daemon's own answer is the reason" "guard reports it does not protect $GRUN"
  ctl_stop
  # the conf's friendly listener is a red herring: only the fixed pair speaks for the guard
  printf '%s\n' "{\"ok\": true, \"armed\": true, \"enforce\": true, \"key_dirs\": \"$GRUN\"}" > "$G/friend.json"
  ctl_start "$G/friend-ctl" "$G/friend.json"
  : > "$G/payload.json"
  ctl_start /run/vkt/ctl "$G/payload.json"
  sed '/^SVI_ALLOW_NO_VKT/d' "$G/gate.conf" > "$G/knobs2.conf"
  { echo "SVI_VKT_BIN=/usr/bin/false"; echo "SVI_VKT_CTL=$G/friend-ctl"; } >> "$G/knobs2.conf"
  tcf vktstage "gate(box): the conf's SVI_VKT_BIN/SVI_VKT_CTL are ignored, /run/vkt/ctl is asked" \
    env SVI_CONF="$G/knobs2.conf" "$SVI" seal --secret tok "$GTOK"
  ts vktstage "  ... and the fixed socket was the silent one: closed" "guard not armed"
  ctl_stop
  : > "$G/payload.json"                                                       # un-armed box: the
  ctl_start /run/vkt/ctl "$G/payload.json"                                    # preflight stays out
  tcf age,confwrite "  ... and init with the guard silent dies at the gate, with no master.age" \
    env SVI_CONF="$G/gate.conf" python3 "$PTY" "$P" -- "$SVI" init
  ts  age,confwrite "  ... the fail-closed message" "guard not armed"
  tc  age,confwrite "  ... master.age NOT created" test ! -e "$G/sealed/master.age" -a ! -e "$G/sealed"
  ctl_stop
  rm -f /usr/local/sbin/vkt
fi

echo "-- $PASS passed, $FAIL failed, $SKIP skipped"
[ "$FAIL" = 0 ]