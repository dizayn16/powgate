"""The website of ../../compose/app, with two more kinds of address, at which a test sees what
gets to an application behind a proxy:

.../request, .../index.php   JSON: method, target and headers of the request, as they arrived
/socket                      accepts every offer to switch protocols, as an application with
                             WebSockets or HTTP/2 does, and then sends back what it gets
"""

import signal
import sys

sys.path.insert(0, "/demo")

import app  # noqa: E402  (examples/compose/app/app.py)


class Handler(app.Handler):
    def do_GET(self):
        path = self.path.partition("?")[0]
        if path == "/socket" and "Upgrade" in self.headers:
            self.switch_protocols()
        elif path.endswith(("/request", "/index.php")):
            headers = self.headers.items()
            self.send_json({"method": self.command, "target": self.path, "headers": headers})
        else:
            super().do_GET()

    do_HEAD = do_GET

    def switch_protocols(self):
        self.send_response(101)
        self.send_header("Connection", "Upgrade")
        self.send_header("Upgrade", self.headers["Upgrade"])
        self.end_headers()
        self.wfile.flush()
        while data := self.rfile.read1(1024):
            self.wfile.write(data)
            self.wfile.flush()
        self.close_connection = True


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    with app.Server(("", app.PORT), Handler) as server:
        server.serve_forever()
