#!/usr/bin/env python3
"""Lab only: the "internet" on the ground side. An HTTPS server (self-signed) answering
/page/<n> with a ~40 KB HTML-like page and /small with a few bytes, over HTTP/1.1."""
import http.server
import os
import ssl
import subprocess
import sys

port = int(sys.argv[1]) if len(sys.argv) > 1 else 4443
d = "/tmp/origin"
os.makedirs(d, exist_ok=True)
if not os.path.exists(f"{d}/cert.pem"):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-days", "2", "-subj", "/CN=origin.test", "-keyout", f"{d}/key.pem",
                    "-out", f"{d}/cert.pem"], check=True, capture_output=True)
PAGE = ("<html><body>" + "".join(f"<p>line {i} lorem ipsum dolor sit amet</p>" for i in range(1000))
        + "</body></html>").encode()


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):   # TLS handshake here, in the connection's own thread (not in accept: serial)
        self.request = CTX.wrap_socket(self.request, server_side=True)
        super().setup()

    def do_GET(self):
        body = b"ok\n" if self.path == "/small" else PAGE
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
CTX.load_cert_chain(f"{d}/cert.pem", f"{d}/key.pem")
srv = http.server.ThreadingHTTPServer(("0.0.0.0", port), H)
srv.daemon_threads = True
srv.serve_forever()
