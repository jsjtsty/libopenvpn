import socket, struct, sys, time
host, port, total = "10.88.0.1", 9000, 64 * 1024 * 1024
s = socket.create_connection(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 18080))
s.settimeout(60)
s.sendall(b"\x05\x01\x00"); assert s.recv(2) == b"\x05\x00"
s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + struct.pack(">H", port))
reply = s.recv(10); assert reply[1] == 0, reply
chunk = b"x" * 65536
start = time.monotonic()
sent = 0
while sent < total:
    s.sendall(chunk); sent += len(chunk)
s.shutdown(socket.SHUT_WR)
count = int(s.recv(32))
elapsed = time.monotonic() - start
assert count == total, (count, total)
print(f"upload {count} bytes in {elapsed:.2f}s = {count/elapsed/1e6:.1f} MB/s, server confirmed {count}")
