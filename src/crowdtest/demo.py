"""A tiny stdlib web app to try crowdtest on (`crowdtest demo`) and to use as a target in tests: login with a CSRF form, a list, a slow page, an error page."""

import re
import threading
import time
from contextlib import contextmanager
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

CSRF_TOKEN = "csrf-demo-token"
USERNAME_PATTERN = re.compile(r"user\d+")  # matches accounts {pattern: "user{index}"}
PASSWORD = "pw"
LOGIN_PAGE = (
    '<html><body><form method="post" action="/login/">'
    f'<input type="hidden" name="csrf" value="{CSRF_TOKEN}">'
    '<input name="username"><input type="password" name="password">'
    "<button>Log in</button></form></body></html>"
)


class DemoHandler(BaseHTTPRequestHandler):
    """Serve the demo routes; the cookies and headers are deliberately weak so passive checks have something to find."""

    def log_message(self, *args) -> None:
        """Keep test output quiet."""

    def reply(self, status: int, body: str = "", headers: dict | None = None) -> None:
        """Send one response."""
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body.encode())))
        self.end_headers()
        self.wfile.write(body.encode())

    def logged_in(self) -> bool:
        """True when the request carries the session cookie."""
        cookies = SimpleCookie(self.headers.get("Cookie", ""))
        return "session" in cookies

    def do_GET(self) -> None:
        """Route GET requests."""
        path = self.path.split("?")[0]
        if path == "/login/":
            return self.reply(200, LOGIN_PAGE, {"Set-Cookie": "csrftoken=abc; Path=/"})
        if path.startswith("/items/"):
            if not self.logged_in():
                return self.reply(302, "", {"Location": "/login/"})
            return self.reply(200, "<html><body>items</body></html>")
        if path == "/slow/":
            time.sleep(0.2)
            return self.reply(200, "slow")
        if path == "/error/":
            return self.reply(500, "Traceback (most recent call last):\n  File app.py\nValueError")
        if path == "/":
            return self.reply(200, "home")
        self.reply(404, "not found")

    def do_POST(self) -> None:
        """Route POST requests: only the login form."""
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode())
        if self.path != "/login/":
            return self.reply(404, "not found")
        good = (
            form.get("csrf") == [CSRF_TOKEN]
            and USERNAME_PATTERN.fullmatch(form.get("username", [""])[0]) is not None
            and form.get("password") == [PASSWORD]
        )
        if not good:
            return self.reply(403, "forbidden")
        self.reply(302, "", {"Location": "/items/", "Set-Cookie": "session=s1; Path=/"})


def new_server() -> ThreadingHTTPServer:
    """Bind the demo app to a free local port without serving yet."""
    return ThreadingHTTPServer(("127.0.0.1", 0), DemoHandler)


@contextmanager
def demo_server():
    """Run the demo app on a free local port and yield its base URL."""
    server = new_server()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


def demo_command() -> int:
    """Serve the demo app until Ctrl-C and print the settings that point crowdtest at it."""
    server = new_server()
    print(f"Demo app running at http://127.0.0.1:{server.server_port} (press Ctrl-C to stop it).")
    print("In another terminal, in an empty folder, run `crowdtest init`, then put these in crowdtest.yaml:")
    print(f"  target: http://127.0.0.1:{server.server_port}")
    print(f"  accounts: {{pattern: \"user{{index}}\", password: {PASSWORD}}}")
    print("and run `crowdtest check` or `crowdtest run --quick`.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Demo app stopped.")
    finally:
        server.server_close()
    return 0
