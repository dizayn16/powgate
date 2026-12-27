"""The website that powgate protects in this demo, and in ../../forward-auth. Standard library
only.

/            the page (index.html)
/api/pulse   JSON for the page: how many requests reached this server, second by second
/healthz     JSON: who this server is and which client address it sees
"""

import collections
import json
import pathlib
import signal
import socketserver
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 3000
NAME = "powgate compose demo"  # attack.py attacks nothing that does not say this
PAGE = pathlib.Path(__file__).with_name("index.html").read_bytes()
SECONDS = 60  # what the chart on the page shows

# The browser enforces what the README promises: nothing is loaded from elsewhere.
PAGE_POLICY = (
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
    "connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'"
)


class RequestCounter:
    """Counts requests per second of the clock on the wall, like the page does."""

    def __init__(self):
        self._lock = threading.Lock()
        self._counts = collections.Counter()  # second -> requests

    def add(self):
        with self._lock:
            self._counts[int(time.time())] += 1

    def last_minute(self):
        """The last SECONDS complete seconds, oldest first."""
        now = int(time.time())
        with self._lock:
            for second in [s for s in self._counts if s < now - SECONDS]:
                del self._counts[second]
            return [self._counts[s] for s in range(now - SECONDS, now)]


counter = RequestCounter()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # keeps connections open between requests
    wbufsize = -1  # sends the head and the body of an answer together

    def do_GET(self):
        # powgate puts the visitor's address into X-Real-IP. Only powgate can connect
        # to this server (see the networks in compose.yaml), so it can be believed. The
        # same is true for the front proxies in ../../forward-auth.
        client = self.headers.get("X-Real-IP")
        path = self.path.partition("?")[0]
        if path == "/healthz":  # not counted: it is no visitor
            self.send_json({"demo": NAME, "client": client})
            return
        counter.add()
        if path == "/":
            self.send(200, "text/html; charset=utf-8", PAGE)
        elif path == "/api/pulse":
            self.send_json({"client": client, "requests": counter.last_minute()})
        else:
            self.send(404, "text/plain; charset=utf-8", b"There is no such page.\n")

    do_HEAD = do_GET

    def send_json(self, value):
        self.send(200, "application/json", json.dumps(value).encode())

    def send(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if content_type.startswith("text/html"):
            self.send_header("Content-Security-Policy", PAGE_POLICY)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def log_message(self, *args):
        """Silent, so that powgate's messages stand out in the log of the demo."""


class Server(ThreadingHTTPServer):
    request_queue_size = 128  # the default of 5 drops connections in a burst

    def server_bind(self):
        # Without the lookup of the computer's own name that HTTPServer does here: nothing
        # needs it, and it can take half a minute where DNS does not answer.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address


if __name__ == "__main__":
    # A container's first process ignores SIGTERM unless it says what to do about it.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        with Server(("", PORT), Handler) as server:
            server.serve_forever()
    except KeyboardInterrupt:
        pass
