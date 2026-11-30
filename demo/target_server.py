"""A deliberately vulnerable web app that SHIELD starts for itself.

It binds to 127.0.0.1 only, never to a public interface, so the whole project
runs end-to-end offline. Every "secret" in it is fake.
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PAGE = b"""<!doctype html><title>Demo Shop (intentionally vulnerable)</title>
<h1>Demo Shop</h1><form action="/search"><input name="q"><button>Search</button></form>"""


class _Handler(BaseHTTPRequestHandler):
    server_version = "DemoVuln/0.1"

    def log_message(self, *args: object) -> None:  # keep the console quiet
        return

    def _send(self, code: int, body: bytes, ctype: str = "text/html") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()  # note: no CSP, X-Frame-Options, etc. on purpose
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        url = urlparse(self.path)
        if url.path == "/":
            self._send(200, PAGE)
        elif url.path == "/search":
            q = parse_qs(url.query).get("q", [""])[0]
            if q.count("'") % 2 == 1 or q.count('"') % 2 == 1:
                err = f"You have an error in your SQL syntax; check the manual near '{q}' at line 1"
                self._send(500, err.encode())
            else:
                self._send(200, f"<p>0 results for {len(q)} chars</p>".encode())
        elif url.path == "/.env":
            self._send(200, b"DB_PASSWORD=not-a-real-secret\nAPI_KEY=fake-demo-key\n", "text/plain")
        elif url.path == "/.git/HEAD":
            self._send(200, b"ref: refs/heads/main\n", "text/plain")
        elif url.path in ("/admin", "/admin/"):
            self._send(200, b"<h1>Admin login</h1>")
        else:
            self._send(404, b"not found")

    def do_POST(self) -> None:  # noqa: N802
        self._send(401, b"invalid credentials")


class DemoTarget:
    """Runs the vulnerable app in a background thread."""

    def __init__(self, port: int = 8081) -> None:
        try:
            self._httpd = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
        except OSError:  # port busy: let the OS pick one
            self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port: int = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, name="demo-target", daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> "DemoTarget":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
