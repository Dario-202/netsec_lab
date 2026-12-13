
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
import sys

VPN_IP = sys.argv[1]
token = b""


class Handler(BaseHTTPRequestHandler):

    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def respond(self, status, body=b""):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.server.server_port == 8080 and self.path == "/":
            self.respond(200, b"Onion service")

        elif self.server.server_port == 8090 and self.path == "/claim":
            self.respond(200, token)

        else:
            self.respond(404)

    def do_POST(self):
        global token

        if self.server.server_port == 8080 and self.path == "/claim":
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self.respond(400)
                return

            if not 0 < length <= 65536:
                self.respond(400)
                return

            body = self.rfile.read(length)

            if len(body) != length:
                self.respond(400)
                return

            token = body
            self.respond(200, b"OK")

        else:
            self.respond(404)


onion = HTTPServer(("127.0.0.1", 8080), Handler)
vpn = HTTPServer((VPN_IP, 8090), Handler)

Thread(target=onion.serve_forever, daemon=True).start()

print("Server running")

try:
    vpn.serve_forever()
except KeyboardInterrupt:
    print("\nStopping servers...")
    
finally:
    onion.shutdown()
    onion.server_close()
    vpn.server_close()
    print("Servers closed.")