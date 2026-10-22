#!/usr/bin/env python3
"""Talks to a running nulopenconnect-helper for manual testing.

  helperctl.py SOCKET version|status|disconnect|logs
  helperctl.py SOCKET connect PROFILE.ovpn [USERNAME PASSWORD] [KEY=JSON ...]
    e.g. mode=\"proxy\" 'proxy={"port": 1080}'
  helperctl.py SOCKET subscribe [SECONDS]
"""

import json
import socket
import sys
import time
import uuid


def open_socket(path):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(path)
    return sock


def request(path, command, **fields):
    with open_socket(path) as sock:
        payload = {"id": str(uuid.uuid4()), "command": command, **fields}
        sock.sendall(json.dumps(payload).encode() + b"\n")
        return json.loads(sock.makefile("rb").readline())


def subscribe(path, seconds):
    with open_socket(path) as sock:
        sock.sendall(json.dumps({"id": "sub", "command": "subscribe"}).encode() + b"\n")
        sock.settimeout(seconds)
        reader = sock.makefile("rb")
        deadline = time.monotonic() + seconds
        try:
            while time.monotonic() < deadline:
                line = reader.readline()
                if not line:
                    break
                print(line.decode().rstrip())
        except (socket.timeout, TimeoutError):
            pass


def main(argv):
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    path, command = argv[1], argv[2]
    if command == "subscribe":
        subscribe(path, float(argv[3]) if len(argv) > 3 else 30)
        return 0
    fields = {}
    if command == "connect":
        with open(argv[3], encoding="utf-8") as profile:
            config = {"content": profile.read()}
        rest = argv[4:]
        if len(rest) >= 2 and "=" not in rest[0]:
            config.update(username=rest[0], password=rest[1])
            rest = rest[2:]
        for extra in rest:
            key, _, value = extra.partition("=")
            config[key] = json.loads(value)
        fields = {"profile_id": argv[3], "config": config}
    print(json.dumps(request(path, command, **fields), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
