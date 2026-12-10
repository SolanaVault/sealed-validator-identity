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
