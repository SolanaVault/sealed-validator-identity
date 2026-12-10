#!/usr/bin/env python3
"""ctl_stub.py SOCK PAYLOADFILE - stand-in for vkt's daemon on its ctl socket.

Answers every {"cmd": "status"} with the one JSON line in PAYLOADFILE; an empty PAYLOADFILE means
"connected, never answered" (the timeout case the gate must also close on). tests/run.sh starts and
kills these; it never touches a real vkt install or its socket.

No subprocess/capture_output here on purpose: this runs on pythons from 3.8 up to 3.14+ and only
needs the stdlib socket.
"""
import os
import socket
import sys
import threading
import time

path, payload = sys.argv[1], sys.argv[2]
answer = b""
try:
    with open(payload, "rb") as f:
        answer = f.read().strip()
except OSError:
    answer = b""

try:
    os.unlink(path)
except FileNotFoundError:
    pass

srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(path)
srv.listen(8)


def serve():
    while True:
        try:
            c, _ = srv.accept()
        except OSError:
            return
        try:
            c.settimeout(5)
            c.recv(4096)
            if answer:
                c.sendall(answer + b"\n")           # silent stub: never answers, caller times out
        except Exception:
            pass
        finally:
            c.close()


threading.Thread(target=serve, daemon=True).start()
time.sleep(120)                                      # killed by ctl_stop, this is just the backstop
