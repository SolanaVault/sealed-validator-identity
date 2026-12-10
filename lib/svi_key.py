#!/usr/bin/env python3
"""Solana keypair helper for svi. Standard library + the openssl CLI only.

  svi_key.py check FILE [--openssl PATH]
                                   print the pubkey of a Solana keypair file; exit 2 if FILE is not
                                   a keypair, 3 if its private and public halves do not match;
                                   --openssl names the binary by absolute path (test callers; svi
                                   itself never runs this - see the fixed paths in bin/svi)
  svi_key.py audit [--expect PK] [--ram-ok PATH] [--exclude DIR]... PATH...
                                   list every Solana keypair file under PATH

The secret half never leaves this process except on stdin to `openssl pkey` (a pipe, not a file).
Run with `python3 -I`.
"""
import json
import os
import stat
import subprocess
import sys

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
# PKCS#8 wrapper for a raw 32-byte Ed25519 seed (RFC 8410), and the SPKI prefix openssl answers with
PKCS8_ED25519 = bytes.fromhex("302e020100300506032b657004220420")
SPKI_ED25519 = bytes.fromhex("302a300506032b6570032100")
# a 64-number JSON array is at least 129 bytes ("[0,0,...]") and, with generous whitespace, well under 2 KiB
MIN_SIZE, MAX_SIZE = 129, 2048
RAM_FS = {"tmpfs", "ramfs"}
SKIP_FS = {"proc", "sysfs", "devtmpfs", "devpts", "cgroup", "cgroup2", "securityfs", "debugfs",
           "tracefs", "pstore", "bpf", "configfs", "fusectl", "mqueue", "hugetlbfs", "autofs",
           "efivarfs", "binfmt_misc", "nsfs", "overlay", "squashfs", "nfs", "nfs4", "cifs", "smb3",
           "fuse.sshfs"}


def b58(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + s


def parse(data: bytes):
    """64 bytes if data is a Solana CLI keypair (JSON array of 64 integers 0..255), else None."""
    try:
        j = json.loads(data)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(j, list) or len(j) != 64:
        return None
    if not all(type(x) is int and 0 <= x <= 255 for x in j):
        return None
    return bytes(j)


# openssl candidates, by absolute path only: the seed-on-pipe consumer must never be found through
# PATH (a plantable dir early in it would eat the seed). vkt integrity-pins and change-watches
# these paths. Callers (tests, and bin/svi if it ever derives) pass an explicit absolute path, the
# way svi's own key checks do with OPENSSL_BIN from its trusted, vkt-locked config.
OPENSSL_CANDIDATES = ("/usr/bin/openssl", "/usr/local/bin/openssl")


def resolve_openssl(path=None) -> str:
    """Absolute openssl to run: explicit absolute `path` wins, else the first executable candidate,
    else the canonical one so a missing binary fails loudly instead of resolving via PATH."""
    if path and os.path.isabs(path):
        return path
    for c in OPENSSL_CANDIDATES:
        if os.access(c, os.X_OK):
            return c
    return OPENSSL_CANDIDATES[0]


def derive_pub(seed: bytes, openssl_bin: str = OPENSSL_CANDIDATES[0]) -> bytes:
    # openssl gets a sanitized environment (a bare LANG, not even a PATH: the binary is named by
    # absolute path, so nothing is looked up) and the seed reaches it on a pipe (stdin), never a
    # file - OPENSSL_CONF/OPENSSL_MODULES/OPENSSL_DIR cannot steer it either, like `$ENV_BIN -i`
    # in svi's bash key_check.
    r = subprocess.run([openssl_bin, "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
                       input=PKCS8_ED25519 + seed, capture_output=True, check=False, env={"LANG": "C"})
    if r.returncode != 0 or len(r.stdout) != 44 or not r.stdout.startswith(SPKI_ED25519):
        raise RuntimeError("openssl could not derive an Ed25519 public key: "
                           + r.stderr.decode(errors="replace").strip())
    return r.stdout[12:]


def read_small(path: str):
    with open(path, "rb") as f:
        return f.read(MAX_SIZE + 1)


def cmd_check(path: str, openssl_bin=None) -> int:
    kp = parse(read_small(path))
    if kp is None:
        print(f"{path}: not a Solana keypair file (expected a JSON array of 64 numbers)", file=sys.stderr)
        return 2
    if derive_pub(kp[:32], resolve_openssl(openssl_bin)) != kp[32:]:
        print(f"{path}: private and public halves do not match - damaged or edited keypair", file=sys.stderr)
        return 3
    print(b58(kp[32:]))
    return 0


def mounts():
    """mount point -> fs type, longest first so the first prefix match is the right one."""
    m = {}
    with open("/proc/self/mounts") as f:
        for line in f:
            parts = line.split()
            mp = parts[1].replace("\\040", " ")
            m[mp] = parts[2]
    return sorted(m.items(), key=lambda kv: len(kv[0]), reverse=True)


def fstype(path: str, mnt) -> str:
    for mp, t in mnt:
        if path == mp or path.startswith(mp.rstrip("/") + "/"):
            return t
    return "?"


def cmd_audit(args) -> int:
    expect, ram_ok, excludes, roots = None, None, [], []
    it = iter(args)
    for a in it:
        if a == "--expect":
            expect = next(it)
        elif a == "--ram-ok":
            ram_ok = os.path.realpath(next(it))
        elif a == "--exclude":
            excludes.append(os.path.realpath(next(it)).rstrip("/") or "/")
        else:
            roots.append(a)
    roots = roots or ["/"]
    mnt = mounts()
    skip_mp = {mp for mp, t in mnt if t in SKIP_FS}
    found_on_disk = 0
    found = 0
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root, onerror=lambda e: None):
            keep = []
            for d in dirnames:
                p = os.path.join(dirpath, d)
                if p in skip_mp or p in excludes or p in ("/proc", "/sys", "/dev"):
                    continue
                keep.append(d)
            dirnames[:] = keep
            for fn in filenames:
                p = os.path.join(dirpath, fn)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode) or not MIN_SIZE <= st.st_size <= MAX_SIZE:
                    continue
                try:
                    kp = parse(read_small(p))
                except OSError:
                    continue
                if kp is None:
                    continue
                found += 1
                pk = b58(kp[32:])
                t = fstype(os.path.realpath(p), mnt)
                where = "RAM " if t in RAM_FS else "DISK"
                tag = ""
                if expect and pk == expect:
                    if os.path.realpath(p) == ram_ok and where == "RAM ":
                        tag = "  IDENTITY (the unsealed copy: expected)"
                    elif where == "RAM ":
                        tag = "  IDENTITY - extra copy in RAM"
                    else:
                        tag = "  IDENTITY - PLAINTEXT ON DISK"
                        found_on_disk += 1
                print(f"{where} {pk:<44} {p}{tag}")
    print(f"-- {found} keypair file(s) found", file=sys.stderr)
    if expect:
        if found_on_disk:
            print(f"-- {found_on_disk} plaintext copy/copies of the identity {expect} on disk", file=sys.stderr)
            return 1
        print(f"-- no plaintext copy of the identity {expect} on disk", file=sys.stderr)
    return 0


def main(argv) -> int:
    if len(argv) >= 2 and argv[0] == "check":
        path = openssl = None
        rest = argv[1:]
        while rest:
            a, rest = rest[0], rest[1:]
            if a == "--openssl":
                openssl = rest.pop(0) if rest else ""
            elif path is None:
                path = a
        if not path:
            print(__doc__, file=sys.stderr)
            return 64
        return cmd_check(path, openssl or None)
    if argv and argv[0] == "audit":
        return cmd_audit(argv[1:])
    print(__doc__, file=sys.stderr)
    return 64


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
