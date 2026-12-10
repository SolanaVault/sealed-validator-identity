# Security policy

svi handles the plaintext of a validator identity keypair. Please report anything that could leave
plaintext key material on disk, in swap, in logs, in process arguments or the environment, or could
make svi accept a wrong key, **privately**:

- use GitHub's **"Report a vulnerability"** button on the Security tab of this repository
  (private advisory), and
- do not open a public issue or pull request for it before a fix is available.

Please include the svi version (`svi version`), your OS and filesystem, and what you observed.
Never include a real keypair or passphrase in a report.

What svi does and does not protect against is described in the README
("What svi does not protect against").

## Hardening log

- **0.3.6** (the tripwire stops being free to close, and the validator stops booting unguarded —
  all three are compromised-root cases): `svi attested` — the ANSWER to the reboot check — was
  unauthenticated, and the boot id it verifies is a public `/proc` file: one
  `svi attested $(cat /proc/sys/kernel/random/boot_id)` from root permanently and silently disarmed
  the reboot tripwire for that boot. It now requires the passphrase (the same age-at-`/dev/tty`
  verifier unseal uses, checked against `SVI_RECIPIENT`; a piped stdin never delivers one; the
  boot-id check is kept), so closing the alarm takes a human at the keyboard — a root that tampered
  pre-boot can no longer do it silently; `svi wait`, the validator's `ExecStartPre`, checked no
  guard state at all: a dead/unarmed guard still started the validator on the key and `svi wait`
  was a free unseal-timing oracle. It now passes the same ctl gate `unseal` passes (ok+armed+enforce,
  no unguarded realm reported, `SVI_RUN` among the daemon's `key_dirs`; fail-closed) inside its
  retry loop, honoring `--timeout` — a restart while vkt is down waits for the operator instead of
  booting unguarded; and `svi wipe` swept only the five known temp prefixes, so a dot-temp renamed
  off them (ordinary root via a same-dir rename of a sanctioned source) survived with its plaintext
  — it now sweeps EVERY entry of `SVI_RUN` except the real secrets' names (so an explicit
  `svi wipe NAME` never touches the other secrets) and the attest note, everything else through
  `shred_f`, loud on failure as 0.3.5 requires.
- **0.3.5** (a failed destroy stops being silent; the audit round's residuals written down): `shred_f`
  - shred with `rm` as the fallback, used by every RAM wipe and every cleanup trap - can fail at BOTH
  steps for real: `shred -u` cannot unlink when it could not record keytrust (a full vkt change map,
  say) and the vkt belt denies `rm`'s unlink for that key too. 0.3.4 swallowed exactly that (the
  cleanup traps ran `shred_f >/dev/null 2>&1`, `wipe` ignored its temp loop's result), so a plaintext
  master/identity temp could strand in tmpfs with only a generic vkt TAMPER line anywhere. `shred_f`
  now prints `svi: WARNING: could not destroy <path> - PLAINTEXT MAY REMAIN (check vkt alerts; wipe
  manually after fixing)` and returns nonzero, from inside the function, so no call site can silence
  it: the cleanup traps keep going with `|| true` and still print it, and `wipe` does not print
  `wiped:` for a file it failed to remove, keeps wiping the rest and exits nonzero. The round's three
  residuals are documented in the README ("What the 0.3.5 audit round left open") instead of claimed
  away: a root arriving BEFORE vkt's first arm can tamper with the tripwire's own memory for that boot
  (the change baseline, the `alive`/`clean` liveness markers, vkt's own files pre-arm) - vkt now
  shouts on a lost/recreated baseline and its own code and libraries joined that baseline, but a local
  tripwire cannot be its own first-boot trust root, so replicate alerts off-box (`VKT_ALERT_CMD` to a
  collector you control) and treat "baseline missing/corrupt" as a breached host; root inside a
  private mount namespace can bind-mount over a private copy of `/run/svi`, and svi types into that
  namespace only if the operator's own terminal is the hijacked one (type the passphrase only at a
  console/ssh session you started); and root can always read the local journal, which is the oracle
  you are asked to trust when checking for tampering - another reason alerts belong off-box too.
- **0.3.4** (the trust anchors stop being config values; found in review of the boot window before
  vkt arms): the gate can no longer be pointed somewhere friendly - the probe
  (`-x /usr/local/sbin/vkt`), the ctl socket (`/run/vkt/ctl`) and the interpreter that judges the
  daemon's reply (`/usr/bin/python3`) are hard-coded, and `SVI_VKT_BIN`/`SVI_VKT_CTL` are removed
  (setting them does nothing); the daemon's answer must also name `SVI_RUN` among the `key_dirs` it
  says it guards, so a poisoned conf cannot move the plaintext next to the attacker's collector past
  a fully armed, enforcing daemon ("guard reports it does not protect ... (key_dirs=...)"); `seal` is
  gated like the passphrase moments (`--remove-plaintext` opens the master, the identity goes through
  the seed pipe); `init`, the first `seal` (writes `SVI_PUBKEY`) and `passwd` (replaces
  `master.age`) now stop before the first side effect while the box reports itself armed - an armed
  guard has those paths locked, so they used to die half-way - and say to run `sudo vkt disable`;
  and the tools on the secret path plus the seed pipe's openssl can no longer be steered by the conf
  or by PATH: a `SVI_<TOOL>`/`SVI_OPENSSL` value is accepted only as `<one of /usr/bin, /usr/sbin,
  /usr/local/bin, /usr/local/sbin>/<the tool itself>` (openssl: only `/usr/bin/openssl` or
  `/usr/local/bin/openssl`), anything else is refused out loud and the fixed dirs answer instead.
- **0.3.3** (pairs with vkt 0.4.0; closes the plant/alias classes found in review): RAM temps are
  randomly suffixed and created with `O_EXCL` before `age` writes into them by shell redirection
  (`age -o` refuses existing outputs; pre-planted FIFO/symlink under
  a PID-guessable name is refused); the tools on the secret path (`mv` publishes the plaintext,
  `readlink` gates seal, `install` sets the secret dirs, `findmnt`+`swapon` answer the tmpfs/no-swap
  gate, plus `rm`/`cat`/`shred`) run from absolute paths resolved once at startup; `unseal`,
  `passwd`, `init` and `verify` refuse before the passphrase prompt unless an installed vkt's
  daemon answers ok+armed+enforce on its ctl socket (queried directly - the human-text `vkt
  status` CLI is not trusted or run; no socket, no listener, timeout or garbage all fail closed;
  `SVI_ALLOW_NO_VKT=1` in the vkt-locked config file is the only override, `SVI_VKT_BIN` and
  `SVI_VKT_CTL` shift the probe for diagnostics); the secret name `identity.json` no longer skips
  the identity's keypair/pubkey gates; `svi-attest` hashes the remaining tools `svi-collect`
  execs, so a swapped one surfaces as a checked difference.
