# sealed-validator-identity

**Keep your Solana validator's identity keypair encrypted on disk, and in plaintext only in RAM
while it runs.**

Command: `svi` (**s**ealed **v**alidator **i**dentity). Works with Agave and Firedancer, with or
without [on-demand-standby](https://github.com/SolanaVault/on-demand-standby) (`ods`).

## Why

Your validator's identity key is a *hot* key: the validator signs with it every few hundred
milliseconds, so it has to be readable on the server. Usually that means a plaintext JSON file on
the server's disk, for years.

That disk belongs to your hosting provider. Anyone who gets into their control plane (an attacker,
a rogue employee, a leaked API token) can reboot your server into a rescue system, or snapshot or
reinstall it, and read every file on it **without ever logging in to your OS**. Your SSH keys,
firewall and passwords don't matter for that. This has happened to bare-metal customers.

svi removes the plaintext key from the disk:

- **On disk** the key exists only **sealed**: encrypted ([age](https://age-encryption.org)) to a
  master key, which itself is encrypted with your passphrase (scrypt). A rescue boot or disk image
  finds files that are useless without the passphrase.
- **In RAM** (`/run`, tmpfs) the key exists in plaintext only after you **unseal** it, and only until
  the next reboot or `svi wipe`. svi refuses to write it anywhere that isn't RAM, or while swap could
  page it to disk.
- **After a reboot** the server has no usable key until you log in and run `svi unseal`. That is the
  point: a reboot you didn't do (a rescue boot, for example) yields nothing.

## What svi does not protect against

Be clear about this before relying on it:

- **A live attacker with root on the running server.** The plaintext key is in RAM and in the
  validator's memory; root can read both, and can capture your passphrase as you type it. svi
  protects the key **at rest**, not on a compromised running host. No local tool can: the validator
  needs the key in plaintext to sign. Its companion
  [validator-key-tripwire](https://github.com/SolanaVault/validator-key-tripwire) (`vkt`) raises
  the bar there: it refuses and reports every read of the unsealed key by anything but your
  validator and svi, and can't be switched off without its own password.
- **A server that was changed before you unseal.** Someone who reaches the disk while the
  validator is down (a rescue boot by the hosting provider, or root who planted something that
  starts with the next boot) can change the programs that read your passphrase. After a reboot,
  svi asks whether you checked the server first, and `svi-attest` does that check from your own
  machine ([After a reboot](#after-a-reboot-check-before-you-unseal-svi-attest)). Without Secure
  Boot and a TPM no check can prove a server is unchanged; it can make an unnoticed change hard.
- **A root that arrived before vkt armed.** Whoever roots the box BEFORE vkt arms and never touches
  anything after can present a poisoned conf: the file that says where the keys go and which programs
  to run. Since 0.3.4 that file says neither any more — the guard's probe and its ctl socket are fixed
  inside `svi`, and the gate refuses to write a key outside the dirs the daemon says it guards.
  vkt's cross-boot watch baseline reports swaps of the very binaries svi trusts (`age`, `python3`,
  ...). The last human anchor stays: compare the printed pubkey with your ticket.
- **A weak passphrase.** A stolen sealed file can be attacked offline with unlimited guesses. Use
  6+ random words or 20+ random characters, and keep the passphrase off the server.
- **Copies you already made.** A plaintext key that has been on a disk may survive deletion (see
  [Removing the plaintext](#removing-the-plaintext)). svi stops future exposure; it can't undo past
  exposure. `svi audit` finds the copies that are still visible as files.

### What the 0.3.5 audit round left open

The 0.3.5 audit round found one svi-side defect — a destroy that failed silently (fixed: `svi wipe`
now shouts and exits nonzero, see the changelog) — and confirmed three residuals that no version will
close from inside the OS. They are written down rather than sold as fixed:

- **A root that arrives BEFORE vkt's first arm** can tamper with the tripwire's own memory for that
  boot: the change-watch baseline, the state files under `/var/lib/vkt` including the `alive`/`clean`
  liveness markers, and vkt's own files, all before it ever starts. Current vkt (0.4.1+) shouts when
  its baseline goes missing or is recreated, and its own code plus the shared libraries it loads
  joined the change baseline. That is the most a local tripwire can do about itself, and it is not
  enough to be its own first-boot trust root. So: for production replicate the alerts off-box
  (`VKT_ALERT_CMD` pointing at a collector you control, not the default `logger`), and treat a
  "baseline missing/corrupt" alert like a breached host — from that machine's own point of view,
  nothing happened.
- **A root inside a private mount namespace** can bind-mount over its own private copy of `/run/svi`
  and watch what lands there inside that namespace. svi's unseal types into that namespace only if
  YOUR terminal is the hijacked one: the defense is operator-side and stays the rule — type the
  passphrase only at a console or ssh session you started yourself.
- **root can always read the local journal**, which is exactly the log svi and vkt expect you to
  check when you suspect tampering. The attacker reads the same evidence and can delete it there.
  Off-box alerts, again: the copy the attacker cannot reach is the one that counts.

## Commands

```
svi init                                         create the master key (asks for a new passphrase)
svi seal KEYPAIR [--remove-plaintext]            seal the validator identity (no passphrase needed)
svi seal --secret NAME FILE [--remove-plaintext] seal another secret, e.g. a provider API token
svi unseal [NAME...]                             passphrase once -> secrets in RAM (default: all)
svi wipe [NAME...]                               shred RAM copies and verify (default: all)
svi status                                       what is sealed/unsealed; exit 0 = identity unsealed
svi wait [NAME] [--timeout S]                    block until NAME (default identity) is unsealed AND the guard is armed (0.3.6)
svi verify                                       passphrase -> check every sealed file opens
svi passwd                                       change the passphrase
svi attested BOOT_ID [LIST_HASH]                 for svi-attest: this boot was checked from outside (0.3.6: costs the passphrase)
svi audit [--exclude DIR]... [PATH...]           find plaintext keypair files (default: /)
svi pubkey                                       the unsealed identity's pubkey (for other tools)
```

**One passphrase for everything.** `svi init` creates a master key (an age X25519 key) and seals
it with your passphrase. Every secret is sealed *to the master's public half*, so sealing needs no
passphrase at all. `svi unseal` asks once, opens the master in RAM, unseals all secrets and shreds
the master copy again. `svi passwd` changes the passphrase without re-sealing anything.

The validator identity is the secret named `identity` (the name `identity.json` is its alias and
takes exactly the same paths and checks). svi checks that it's a real Solana keypair
(its private half produces its public half) and, once `SVI_PUBKEY` is set (the first `seal` sets
it), that it is **your** identity; it refuses any other key. Other secrets (`--secret NAME`) are
opaque files: provider API tokens, a DoubleZero keypair, anything a tool reads from a file.

```
$ sudo svi init
$ sudo svi seal /home/sol/validator-keypair.json --remove-plaintext
$ sudo svi seal --secret cherry-api-token /etc/ods/cherry-api-token --remove-plaintext

$ sudo svi unseal
passphrase for /etc/svi/master.age:
Enter passphrase:
unsealed: identity -> /run/svi/identity.json  (7xKX...q9Ff)
unsealed: cherry-api-token -> /run/svi/cherry-api-token
(RAM only: gone on reboot or svi wipe)
```

### One command that needs the key: unseal, run, wipe

`svi run -- COMMAND` existed until 0.3.0 and is **gone in 0.3.1** — nothing replaced it, deliberately.
It exec'd the command through `env`, so any command inherited *svi's* right to read the key while
vkt, which trusts svi's own helpers, saw only "a program svi started": `svi run -- cmp -l
/run/svi/identity.json /tmp/zeros` byte-dumped the live key and `svi run -- age -r <attacker-pub>
-o /tmp/x.age /run/svi/identity.json` encrypted it out for an attacker — no passphrase needed, since
the key was already unsealed. A confused deputy cannot be fixed by gating it, only removed.

So bracket the window yourself:

```
sudo svi unseal                                                  # your passphrase
sudo agave-validator --ledger /mnt/ledger set-identity /run/svi/identity.json
sudo svi wipe
```

`svi wipe` shreds each file and **verifies it is gone**. Since 0.3.5 a destroy that fails is loud: when
neither `shred` nor `rm` could remove the file — which is what happens when `shred` could not record
keytrust and vkt's belt then refuses the unlink — it prints `WARNING: could not destroy <path> -
PLAINTEXT MAY REMAIN`, does not print `wiped:` for that name, and exits nonzero instead of failing that
check in silence the way 0.3.4 did. Take that warning seriously: the plaintext is still in tmpfs.

**With vkt:** give a maintenance command that needs the key its own rule (`exe /usr/bin/<command>`
in `/etc/vkt/allow.d/`, the validator binaries have one already), or use `vkt disable` around the
rare operation. vkt's `svi` preset allows only svi itself and the helpers svi starts directly (age,
age-keygen, shred, cmp) — nothing can launder svi's key access into another command anymore.
Since 0.3.3 the moments that touch keys — typing the passphrase (`unseal`, `passwd`, `init`,
`verify`) and since 0.3.4 also `seal`, whose `--remove-plaintext` opens the master and whose identity
check puts the raw seed on a pipe — refuse to run when a vkt binary is installed but its daemon does
not answer `ok`+`armed`+`enforce` on its ctl socket (`/run/vkt/ctl`, queried directly — the human-text
`vkt status` CLI is not trusted and not run; anything but that JSON closes the gate), and the reply
must also name `SVI_RUN` among the `key_dirs` the daemon says it guards, so a key can never be
written somewhere the armed guard is not watching. Where the guard lives is not a setting: the probe
(`-x /usr/local/sbin/vkt`) and the socket are hard-coded in `svi` itself, as is the interpreter that
judges the answer (`/usr/bin/python3`). `SVI_ALLOW_NO_VKT=1` in `/etc/svi/svi.conf` (file only, never
the environment) is the override. One consequence to know: the flows that would write `/etc/svi/svi.conf`
or replace `master.age` — `init`, the FIRST `seal` (it records `SVI_PUBKEY`), `passwd` — stop at once
with "run 'sudo vkt disable' first", because an armed guard has those paths locked; run them
disarmed, like any package update.

### Finding plaintext copies: `svi audit`

```
$ sudo svi audit --exclude /mnt/ledger --exclude /mnt/accounts
RAM  7xKX...q9Ff  /run/svi/identity.json  IDENTITY (the unsealed copy: expected)
DISK 7xKX...q9Ff  /home/sol/validator-keypair.json  IDENTITY - PLAINTEXT ON DISK
DISK 3Fh2...Ab1c  /home/sol/vote-account-keypair.json
-- 3 keypair file(s) found
-- 1 plaintext copy/copies of the identity 7xKX...q9Ff on disk
```

## After a reboot: check before you unseal (`svi-attest`)

The key is in RAM, so a reboot takes it away and you unseal again. That moment is what an attacker
who reached the disk would wait for: they boot the server into a rescue system (anyone in control
of the hosting provider's panel can), change a program that reads the passphrase (`age`, `sudo`,
your shell's startup files, the kernel, ...) and reboot it. Or root on the running server plants
the change to take effect at the next boot. The next `svi unseal` would then hand them the key.

So before the first passphrase of every boot svi asks:

```
svi: nobody confirmed this server is unchanged since it booted (2026-01-09 04:12:03).
     If that reboot was not yours, someone may have changed the programs that read this
     passphrase. From your own machine first run:   svi-attest check validator1
     To go ahead WITHOUT the check, type: unchecked  >
```

`svi-attest` runs on **your own machine** (a laptop you trust; macOS or Linux, bash and ssh), not on
the server: a check stored on the server could be changed along with everything else.

```
git clone https://github.com/SolanaVault/sealed-validator-identity      # on your laptop
sealed-validator-identity/bin/svi-attest record validator1    # once, while you trust the server
sealed-validator-identity/bin/svi-attest check validator1     # after every reboot, before unsealing
```

`HOST` is whatever `ssh` accepts; the user needs `sudo` without a password there (or log in as
root). `record` stores the server's state in `~/.svi-attest/HOST/`; `check` collects it again and
compares:

- a checksum of every file under `/boot`, `/usr`, `/etc`, `/opt`, `/root`, cron, the shell startup
  files and `authorized_keys` of every user, plus every program named by a service, a timer or a
  cron job, and what links point to - with owner and mode (a new setuid program shows up);
- the first MiB of each partitioned disk and every unmounted EFI partition (where firmware finds
  something to boot), the firmware boot entries, the kernel version and command line, and the loaded
  kernel modules;
- the programs that handle the passphrase and the key (`svi`, `vkt`, `age`, `sudo`, `bash`,
  `sshd`, libc, libcrypto, libpam, and the tools the check itself uses) are also copied byte for byte
  and hashed on your machine. If the server's own checksum of such a file differs, the server is
  lying about its files, and the check says so. `--deep` adds the kernel and initramfs (~100 MB);
- the root filesystem's mount count: each boot of the server mounts it once. More mounts than boots
  means something else mounted the disk, such as a rescue system.

If everything matches, `svi-attest` tells svi (`svi attested`), and unseal goes ahead without asking
until the next reboot. Since 0.3.6 closing that alarm **costs the passphrase**: the boot id
`svi attested` checks is a public `/proc` file and proves nothing, so until then any root could
silently disarm it in one command (`svi attested $(cat /proc/sys/kernel/random/boot_id)`) — now the
answer needs the same tty passphrase as unseal, and a root that tampered pre-boot can no longer
close the alarm without a human typing the passphrase. Otherwise it lists the differences and says
**do not unseal**. Differences you
caused yourself (package updates, a new Firedancer release, a config change) are expected: look at
them, then `svi-attest record HOST` again. Record again after every change you make, so a check
after an unexpected reboot shows only what you didn't do.

The script that collects all this is sent from your machine on every run (`ssh HOST sudo bash -s`),
never installed on the server.

What it cannot do: a server that boots a kernel the attacker replaced can answer every question
with the old answers. Copying the passphrase programs byte for byte makes that more work: the
replacement must recognise and fake those reads too. A server with Secure Boot and a TPM can prove
what it booted; most bare-metal rentals have neither. Treat a match as "no sign of a change", and an
unexpected reboot as a reason to look closer anyway: in doubt, keep the validator on the standby.

`SVI_ATTEST` in `/etc/svi/svi.conf`: `ask` (default) asks as above; `require` refuses to unseal
without a check; `off` never asks. The note that this boot was checked (or that you typed
`unchecked`) lives in `SVI_RUN`, so it is gone with the next reboot. Root on the server can write it
too: the question makes sure a person decides; it is no proof.

## Status

Young software: use it, but watch the first runs. Tested in production on Firedancer (Ubuntu 26.04),
including failover and failback with on-demand-standby, and on Ubuntu 24.04 (age 1.1.1). The Agave
commands below follow Agave's documentation but have not been run against a live Agave validator
yet: please report how it goes.

## Install

Needs `age`, `openssl` (Ed25519, OpenSSL 1.1.1+) and `python3` (3.8+); on Debian/Ubuntu:
`apt install age openssl python3`.

```
sudo git clone https://github.com/SolanaVault/sealed-validator-identity /opt/src/sealed-validator-identity
sudo /opt/src/sealed-validator-identity/install.sh      # -> /usr/local/sbin/svi, /etc/svi/svi.conf
sudo svi init                                            # choose the passphrase
```

`/etc/svi/svi.conf` (read as `KEY=VALUE` lines, never run as shell code):

| Setting | Default | Meaning |
|---|---|---|
| `SVI_RECIPIENT` | (written by `svi init`) | the master key's public half; sealing encrypts to it |
| `SVI_PUBKEY` | (written by the first `svi seal`) | your identity pubkey; svi refuses every other key |
| `SVI_DIR` | `/etc/svi` | sealed files and `master.age` (on disk) |
| `SVI_RUN` | `/run/svi` | unsealed files; must be on tmpfs/ramfs, and must be one of vkt's `VKT_KEY_DIRS` — the gate refuses to write a key into a dir the daemon does not say it guards |
| `SVI_OWNER` | `root` | owner of the unsealed files: the user that reads them |
| `SVI_ATTEST` | `ask` | after a reboot, before the passphrase: `ask`, `require` or `off` ([After a reboot](#after-a-reboot-check-before-you-unseal-svi-attest)) |
| `SVI_OPENSSL` | (the first of `/usr/bin/openssl`, `/usr/local/bin/openssl`) | openssl for svi's own keypair checks. Accepted ONLY as `/usr/bin/openssl` or `/usr/local/bin/openssl` (0.3.4): this is the one program that sees the raw seed and opens no key file, so anything else is refused with a warning and the fixed path is used |
| `SVI_MV`, `SVI_READLINK`, `SVI_INSTALL`, `SVI_FINDMNT`, `SVI_SWAPON`, `SVI_RM`, `SVI_CAT`, `SVI_SHRED` | (resolved from the fixed dirs) | DIAGNOSTIC: name one of these tools by absolute path. Accepted only as `<dir>/<the tool itself>` with `<dir>` one of `/usr/bin`, `/usr/sbin`, `/usr/local/bin`, `/usr/local/sbin` — a value outside that jail (a wrong name, `/etc/evil/shred`) is refused with a warning and the tool is resolved from the fixed dirs anyway. Config file only, never the environment; PATH is never consulted for them |
| `SVI_ALLOW_NO_VKT` | `0` | `1` = let `unseal`/`seal`/`passwd`/`init`/`verify` go on even when the installed vkt guard's ctl socket does not answer ok+armed+enforce (or does not name `SVI_RUN` in `key_dirs`). Read from this file only, never from the environment |
| ~~`SVI_VKT_BIN`, `SVI_VKT_CTL`~~ | — | **REMOVED in 0.3.4** (where the guard lives cannot be a value in a file that a root arriving before vkt arms can rewrite): the probe is `-x /usr/local/sbin/vkt` and the socket is `/run/vkt/ctl`, both fixed in `svi`; setting these keys in an existing conf does nothing |

## Moving an existing validator to svi

1. `sudo svi init`, then `sudo svi seal /path/to/identity.json`. **Copy `/etc/svi` off the server**
   (a laptop, a password manager, cloud storage: it is encrypted). If the server dies, that copy
   plus your passphrase is your key.
2. `sudo svi unseal`.
3. Point the validator at `/run/svi/identity.json` instead of the plaintext file (see below).
4. Restart or switch identity at a safe moment, check it votes, then
   [remove the plaintext](#removing-the-plaintext).
5. `sudo svi audit` until it finds no plaintext copy of the identity on disk. Remember backups,
   other servers and old standbys: audit only sees this machine's files.

### Validator boots on a junk key and switches later (recommended)

If your validator starts on a throwaway identity and you switch it to the staked one with
`set-identity` (or `ods`, or a failover tool), nothing needs the key at boot. After a reboot:

```
sudo svi unseal
sudo agave-validator --ledger /mnt/ledger set-identity /run/svi/identity.json                        # Agave
sudo firedancer set-identity --config /etc/firedancer/config.toml /run/svi/identity.json            # Firedancer (fdctl for Frankendancer)
sudo svi wipe
```

(skip the `svi wipe` and keep it unsealed, if other tools on the server need the key too).

An unplanned reboot then simply leaves the node on its junk key, not voting, until you unseal: the
same as any restart of such a setup.

### Validator starts on the staked key

Point its identity at the unsealed path (Agave `--identity /run/svi/identity.json` and
`--authorized-voter`; Firedancer `identity_path` in `[consensus]`) and make the service wait for the
unseal at boot, with the drop-in in [`contrib/systemd/`](contrib/systemd):

```
sudo install -D -m 644 contrib/systemd/svi-wait.conf /etc/systemd/system/<your-validator>.service.d/svi-wait.conf
sudo systemctl daemon-reload
```

After a reboot the service waits (logging "waiting for the identity to be unsealed") until you run
`svi unseal`, then starts. Since 0.3.6 `svi wait` asks the guard too — the same ctl check
`unseal` passes — and refuses to start the validator while it is dead, off, or reporting an
unguarded realm: a restart while vkt is down (maintenance) waits for you to start vkt again (or
run under a window), it does not boot the validator on the key unguarded.

### With on-demand-standby (ods)

ods requires svi. ods already keeps the staked key **on the standby** in tmpfs only and shreds it on
hand-back; with svi the primary does the same, and so do the provider API tokens: they are unsealed
only for a maintenance window. See the ods README.

### Other keys on the server: DoubleZero

The DoubleZero CLI keypair (`~/.config/doublezero/id.json` of the user running `doublezero`) is a
key like any other. `doublezerod` doesn't read it: the tunnels keep running without it. Only CLI
commands that sign (connect, access pass, ...) need it:

```
sudo svi seal --secret doublezero-id /root/.config/doublezero/id.json
sudo svi unseal doublezero-id && sudo doublezero address --keypair /run/svi/doublezero-id && sudo svi wipe doublezero-id   # check: your DZ pubkey
sudo shred -u /root/.config/doublezero/id.json && sudo fstrim -v /
sudo ln -s /run/svi/doublezero-id /root/.config/doublezero/id.json                   # default path -> RAM copy
```

From then on, for a command that signs: `sudo svi unseal doublezero-id`, run `sudo doublezero
<command>`, `sudo svi wipe doublezero-id`. Tested with DoubleZero 0.43 (IBRL and multicast tunnels
unaffected). With vkt enforcing, the `doublezero` CLI needs its own allow rule
(`exe /usr/bin/doublezero` in `/etc/vkt/allow.d/`), or `vkt disable` around the rare CLI commands
that sign.

## Removing the plaintext

`svi seal --remove-plaintext` (or by hand: `shred -u FILE && fstrim -v MOUNTPOINT`) does the best a
running system can:

1. **shred** overwrites the file and deletes it. On an HDD that is enough.
2. **fstrim** tells the SSD those blocks are free. SSDs don't overwrite in place: shred's overwrite
   lands on new flash cells, and the old cells keep the key until the drive erases them. After TRIM
   the drive returns zeros for those blocks and erases them in the background. This works through
   Linux software RAID (md) too.

Neither is a forensic guarantee (filesystem journals, snapshots, copy-on-write filesystems and the
drive's own spare area can keep old data). Only a full drive sanitize is, which means reinstalling.
Treat the time a plaintext key spent on a disk as exposure that svi doesn't undo.

## How it works

- `init` generates an age X25519 key in RAM, seals it with `age -p` (scrypt) to `master.age`, has
  you type the passphrase again and checks it opens, then shreds the RAM copy.
- `seal` encrypts to the master's public half (`age -r`): no passphrase, nothing secret needed.
  With `--remove-plaintext` it first opens the result with the passphrase and compares it byte for
  byte, and only then destroys the input. It never overwrites a sealed file. It runs under the armed
  guard like the passphrase moments (0.3.4), and the first one also needs the config unlocked.
- `unseal` checks that the target directory is on tmpfs/ramfs and that no disk swap is active,
  opens the master into RAM, decrypts each secret into a temporary file there — randomly named
  (`.unseal.PID.RND`) and created *exclusively*, so no one can pre-plant a FIFO or symlink under
  a guessed PID-based name — checks the identity is a valid keypair matching `SVI_PUBKEY`, sets
  owner and mode 600, renames it into place, and shreds the master copy. On any failure temporary
  files are shredded. The tools that publish the key (`mv`, `readlink`, `install`, `findmnt`,
  `swapon`, `rm`, `shred`, `cat`) are resolved once at startup against the four root-owned dirs and
  run by absolute path — PATH is never consulted for them, and a path a conf supplies for one must be
  that very tool in one of the four dirs — so a planted PATH entry cannot lie the ram_ok gate open
  or redirect the publish.
- Passphrases are only ever read by age from the terminal, never from arguments or the environment.
- Sealed files are plain age files: `age -d -i master.age identity.json.age` opens one without svi
  (age asks for the passphrase of `master.age`).
- svi is ~580 lines of bash plus a small Python helper (standard library only) for `svi audit`.
  The keypair checks derive the public key with `openssl pkey`, fed through a pipe. No home-made
  cryptography.
- An unsealed key is only ever opened by svi's own process (bash), by `age` (which writes it) and
  by `shred`/`cmp` (which remove and verify it). Python never reads it: Python loads loose source
  files that a guard like vkt can't verify, so it stays out of the key path.

## Tests

```
tests/run.sh       # throwaway keypairs only; no root needed
```

The suite reports `skip` (never `fail`) for cases this box cannot support: no `age`/`age-keygen`
installed (svi resolves them from the system, so a test cannot plant them), disk swap active (svi
refuses every plaintext write then), or the guard's fixed probe/ctl paths not stageable — those need
root and a box with no real guard in the way, and the suite never disarms one.

`svi-attest` has no automated test yet. `svi-attest record|check NAME --local` runs it against the
machine it runs on (as root, through `sudo`) to try it out. That proves nothing about the machine:
never use `--local` to decide whether to unseal.

## Changelog

- **0.3.6** (the tripwire stops being free to close; the validator stops booting unguarded; no
  format changes):
  - `svi attested` now **costs the passphrase**. The boot id it checks is a world-readable `/proc`
    file and proves nothing, so the answer command was the tripwire's blind spot: any root could
    permanently and silently disarm the reboot alarm for the whole boot with
    `svi attested $(cat /proc/sys/kernel/random/boot_id)`. It now goes through the same verifier
    unseal uses (age prompting at `/dev/tty`, the answer checked against `SVI_RECIPIENT`; a piped
    stdin never delivers a passphrase), and the boot-id check stays. The question itself was always
    a human gate, not proof — but closing the alarm now takes knowledge of the passphrase, so a
    root that tampered pre-boot can no longer do it without a human typing it;
  - `svi wait` (the validator's `ExecStartPre`) now passes the **same ctl gate `unseal` passes**:
    ok+armed+enforce, the daemon reporting no unguarded realm, and `key_dirs` naming `SVI_RUN` —
    fail-closed like the guard gate. Before, it checked no guard state at all: a dead or off vkt
    still released the validator on the key, and `svi wait` itself, runnable by anyone, was an
    unseal-timing oracle. While the gate is closed the validator is refused (a clear stderr line
    says what to do after maintenance) and wait keeps waiting the way it waits for the key,
    honoring `--timeout`: a validator restart while vkt is down waits for the operator instead of
    booting unguarded. The identity's pubkey line stays (it is public; no key material is printed);
  - `svi wipe` sweeps **everything** in `SVI_RUN`, not only the five known temp prefixes — a
    renamed dot-temp survived the 0.3.5 walk (a keydot-style same-dir rename of a sanctioned source
    is ordinary-root work, leaving the plaintext behind as `.keep`). The whitelist is by name and
    nothing else: the real secrets' names (so an explicit `svi wipe NAME` never sweeps the other
    secrets away) and the attest note (`.attested*`); everything else goes through `shred_f` — loud
    when it cannot destroy, the rule 0.3.5 made every destroy follow.

- **0.3.5** (a failed destroy stops being silent; audit round, no format changes):
  - `shred_f` — the shred-with-rm-fallback that every RAM wipe and every cleanup trap goes through —
    no longer comes back silent when **both** destroyers fail. That is not theoretical: `shred -u`
    cannot unlink when it could not record keytrust (a full vkt change map, say) and the vkt belt
    denies `rm`'s unlink for that same key, and 0.3.4 then said nothing — its cleanup traps ran
    `shred_f >/dev/null 2>&1` and `wipe` ignored the result of its temp loop, so the plaintext master
    or identity temp sat in tmpfs with only a generic vkt TAMPER line anywhere. Now `shred_f` itself
    prints `svi: WARNING: could not destroy <path> - PLAINTEXT MAY REMAIN (check vkt alerts; wipe
    manually after fixing)` and returns nonzero, so no call site can hide it: the cleanup traps keep
    the flow alive with `|| true` but print it, and `wipe` never prints `wiped:` for a file it did not
    remove, keeps wiping the rest, and exits nonzero;
  - the residuals the round confirmed are documented instead of sanded off
    ([What the 0.3.5 audit round left open](#what-the-035-audit-round-left-open)): a root arriving
    before vkt's first arm can reach the tripwire's own baseline, liveness markers and files (so
    replicate alerts off-box and treat a missing baseline like a breach), a root in a private mount
    namespace can bind-mount over a private `/run/svi` (so type the passphrase only where you opened
    the session), and root always reads the local journal.

- **0.3.4** (the trust anchors stop being config values; no format changes):
  - the gate's own paths are hard-coded: the probe is `-x /usr/local/sbin/vkt`, the ctl socket is
    `/run/vkt/ctl`, and the code that judges the daemon's answer runs as `/usr/bin/python3` — no PATH
    lookup anywhere on it. `SVI_VKT_BIN`/`SVI_VKT_CTL` are **removed** (setting them does nothing): a
    conf writable in the boot window before vkt arms must not be able to point the gate at the
    attacker's own probe and listener;
  - the daemon must now also say it guards `SVI_RUN`: its `key_dirs` reply has to name the directory
    svi writes the plaintext into, or the gate closes with "guard reports it does not protect ..."
    (this breaks the `SVI_RUN=/dev/shm-evil` poisoned-conf class, where every lock vkt holds guards
    somewhere else);
  - `seal` is gated like the passphrase moments (its `--remove-plaintext` opens the master, and the
    identity goes through the seed pipe);
  - `init`, the first `seal` (writes `SVI_PUBKEY`) and `passwd` (replaces `master.age`) now refuse
    **before** any side effect while the box reports itself armed — an armed guard has those paths
    locked, so they used to die half-way — and say to run `sudo vkt disable` first;
  - the tools on the secret path (`mv`, `readlink`, `install`, `findmnt`, `swapon`, `rm`, `cat`,
    `shred`) and the openssl of the seed pipe can no longer be steered by a conf value or by PATH: a
    `SVI_<TOOL>` (or `SVI_OPENSSL`) value is accepted only as `<one of /usr/bin, /usr/sbin,
    /usr/local/bin, /usr/local/sbin>/<the tool itself>` — openssl only as `/usr/bin/openssl` or
    `/usr/local/bin/openssl` — anything else is refused out loud and the fixed dirs answer instead.

- **0.3.3** (hardening for the vkt 0.4.0 era, no format changes):
  - every RAM temp gets a random suffix (`.unseal.$$` → `.unseal.$$.<8 hex>`, drawn once per
    command via the pinned openssl, falling back to urandom through od) **and** is created
    exclusively right before `age` writes into it via shell redirection (`age -o` refuses an
    existing output file, so the file we just created is written through `>`) — the pre-plant/
    FIFO/symlink class on
    PID-guessable names is dead;
  - `mv`, `readlink`, `install`, `findmnt`, `swapon`, `rm`, `cat` (and `shred`) are resolved once
    at startup and run by absolute path, so a plant early in PATH can no longer publish the
    plaintext elsewhere, fake the `ram_ok` tmpfs/no-swap gate or skip a symlink refusal (cosmetic
    helpers audited and left by name; listed in the `bin/svi` comment);
  - `unseal`/`passwd`/`init`/`verify` now ask the guard ITSELF before any passphrase prompt: an
    installed vkt's daemon must answer ok+armed+enforce on its ctl socket (queried directly — the
    human-text `vkt status` CLI is never run) and ANY other outcome (no socket, no listener,
    timeout, garbage) closes the gate; a box without a vkt binary skips the check (like the age
    check). Override `SVI_ALLOW_NO_VKT=1` in the config **file** only, never from the
    environment; `SVI_VKT_BIN`/`SVI_VKT_CTL` (file-only, DIAGNOSTIC) shift the probe;
  - the secret name `identity.json` is an alias of `identity` everywhere (it used to slip past
    the keypair/pubkey gates of `unseal`/`seal`);
  - `svi-attest` also copies and hashes the rest of the tools `svi-collect` execs on the server
    (`lsblk awk head sed sort journalctl dumpe2fs findmnt systemctl efibootmgr readlink cut cat
    uptime`), so a swapped one of those surfaces as a checked difference instead of quietly
    deciding what attestation reports.

## License

Apache-2.0. A community tool provided by Rockooor and the Vault.
