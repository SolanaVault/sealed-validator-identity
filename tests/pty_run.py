#!/usr/bin/env python3
"""Run a command on a pseudo-terminal and answer each age passphrase prompt in turn.

  pty_run.py PASS1[,PASS2,...] -- CMD ARGS...

age only reads passphrases from a terminal (by design), so tests drive it through a pty.
Answers are used in order; the last one repeats. Exit status is the command's.
With PTY_ATTEST=TEXT in the environment, svi's "type: unchecked" question is answered with TEXT.
"""
import os
import pty
import sys


def main():
    sep = sys.argv.index("--")
    answers = sys.argv[1].split(",")
    cmd = sys.argv[sep + 1:]
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(cmd[0], cmd)
    buf = b""
    i = 0
    while True:
        try:
            chunk = os.read(fd, 1024)
        except OSError:
            break
        if not chunk:
            break
        sys.stdout.buffer.write(chunk)
        sys.stdout.flush()
        buf += chunk
        if os.environ.get("PTY_ATTEST") is not None and b"type: unchecked  > " in buf:
            os.write(fd, (os.environ["PTY_ATTEST"] + "\n").encode())
            buf = b""
        if (b"Enter passphrase" in buf or b"Confirm passphrase" in buf) and buf.rstrip().endswith(b":"):
            os.write(fd, (answers[min(i, len(answers) - 1)] + "\n").encode())
            i += 1
            buf = b""
    _, status = os.waitpid(pid, 0)
    sys.stderr.write(f"[pty answered {i}]\n")
    sys.exit(os.waitstatus_to_exitcode(status))


if __name__ == "__main__":
    main()
