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
- **A weak passphrase.** A stolen sealed file can be attacked offline with unlimited guesses. Use
  6+ random words or 20+ random characters, and keep the passphrase off the server.
- **Copies you already made.** A plaintext key that has been on a disk may survive deletion (see
  [Removing the plaintext](#removing-the-plaintext)). svi stops future exposure; it can't undo past
  exposure. `svi audit` finds the copies that are still visible as files.

## Commands

```
svi init                                         create the master key (asks for a new passphrase)
svi seal KEYPAIR [--remove-plaintext]            seal the validator identity (no passphrase needed)
svi seal --secret NAME FILE [--remove-plaintext] seal another secret, e.g. a provider API token
svi unseal [NAME...]                             passphrase once -> secrets in RAM (default: all)
svi run [NAME...] -- COMMAND [ARGS...]           unseal, run COMMAND, wipe again (default: identity)
svi wipe [NAME...]                               shred RAM copies and verify (default: all)
svi status                                       what is sealed/unsealed; exit 0 = identity unsealed
svi wait [NAME] [--timeout S]                    block until NAME (default identity) is unsealed
svi verify                                       passphrase -> check every sealed file opens
svi passwd                                       change the passphrase
svi audit [--exclude DIR]... [PATH...]           find plaintext keypair files (default: /)
svi pubkey                                       the unsealed identity's pubkey (for other tools)
```

**One passphrase for everything.** `svi init` creates a master key (an age X25519 key) and seals
it with your passphrase. Every secret is sealed *to the master's public half*, so sealing needs no
passphrase at all. `svi unseal` asks once, opens the master in RAM, unseals all secrets and shreds
the master copy again. `svi passwd` changes the passphrase without re-sealing anything.

The validator identity is the secret named `identity`. svi checks that it's a real Solana keypair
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

### Only for the length of one command: `svi run`

If a key is only needed for a moment, don't leave it unsealed at all:

```
sudo svi run -- agave-validator --ledger /mnt/ledger set-identity /run/svi/identity.json
sudo svi run cherry-api-token -- ods failover --yes
```

`svi run` unseals the named secrets (default: `identity`), runs the command, and wipes them again
when it ends, also when it fails or is interrupted. The identity path is also in `$SVI_IDENTITY`.
Secrets that were already unsealed before stay unsealed. After `set-identity` the validator keeps
the key in its own memory, so the file can go. COMMAND is always run as a program, never as a shell
builtin inside svi.

**With vkt:** a command started by `svi run` gets no access through svi. When the secret is already
unsealed, `svi run` asks for no passphrase, so "svi started it" proves nothing: anyone with root
could run `svi run -- cat /run/svi/identity.json`. vkt's `svi` preset therefore allows only svi
itself and its own helpers (age, shred, cmp, its key check). Give the command its own rule (the
validator binaries have one already), or `vkt disable` around it.

### Finding plaintext copies: `svi audit`

```
$ sudo svi audit --exclude /mnt/ledger --exclude /mnt/accounts
RAM  7xKX...q9Ff  /run/svi/identity.json  IDENTITY (the unsealed copy: expected)
DISK 7xKX...q9Ff  /home/sol/validator-keypair.json  IDENTITY - PLAINTEXT ON DISK
DISK 3Fh2...Ab1c  /home/sol/vote-account-keypair.json
-- 3 keypair file(s) found
-- 1 plaintext copy/copies of the identity 7xKX...q9Ff on disk
```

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
| `SVI_RUN` | `/run/svi` | unsealed files; must be on tmpfs/ramfs |
| `SVI_OWNER` | `root` | owner of the unsealed files: the user that reads them |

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
sudo svi run -- agave-validator --ledger /mnt/ledger set-identity /run/svi/identity.json              # Agave
sudo svi run -- firedancer set-identity --config /etc/firedancer/config.toml /run/svi/identity.json  # Firedancer (fdctl for Frankendancer)
```

(or `svi unseal` first and keep it unsealed, if other tools on the server need the key too).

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
`svi unseal`, then starts.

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
sudo svi run doublezero-id -- doublezero address --keypair /run/svi/doublezero-id   # check: your DZ pubkey
sudo shred -u /root/.config/doublezero/id.json && sudo fstrim -v /
sudo ln -s /run/svi/doublezero-id /root/.config/doublezero/id.json                   # default path -> RAM copy
```

From then on: `sudo svi run doublezero-id -- doublezero <command>`. Tested with DoubleZero 0.43
(IBRL and multicast tunnels unaffected). With vkt enforcing, the `doublezero` CLI needs its own
allow rule (`exe /usr/bin/doublezero` in `/etc/vkt/allow.d/`), or `vkt disable` around the rare CLI
commands that sign.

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
  byte, and only then destroys the input. It never overwrites a sealed file.
- `unseal` checks that the target directory is on tmpfs/ramfs and that no disk swap is active,
  opens the master into RAM, decrypts each secret into a temporary file there, checks the identity
  is a valid keypair matching `SVI_PUBKEY`, sets owner and mode 600, renames it into place, and
  shreds the master copy. On any failure temporary files are shredded.
- Passphrases are only ever read by age from the terminal, never from arguments or the environment.
- Sealed files are plain age files: `age -d -i master.age identity.json.age` opens one without svi
  (age asks for the passphrase of `master.age`).
- svi is ~350 lines of bash plus a small Python helper (standard library only) for `svi audit`.
  The keypair checks derive the public key with `openssl pkey`, fed through a pipe. No home-made
  cryptography.
- An unsealed key is only ever opened by svi's own process (bash), by `age` (which writes it) and
  by `shred`/`cmp` (which remove and verify it). Python never reads it: Python loads loose source
  files that a guard like vkt can't verify, so it stays out of the key path.

## Tests

```
tests/run.sh       # throwaway keypairs only; no root needed
```

## License

Apache-2.0. A community tool provided by Rockooor and the Vault.
