"""TCP sink for upload tests: reads until EOF, then replies with the byte
count and closes."""
import socketserver


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        total = 0
        while True:
            data = self.request.recv(1 << 20)
            if not data:
                break
            total += len(data)
        self.request.sendall(str(total).encode())


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


Server(("0.0.0.0", 9000), Handler).serve_forever()
