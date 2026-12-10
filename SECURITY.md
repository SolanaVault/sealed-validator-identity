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
