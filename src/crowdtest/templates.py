"""Starter file text written by `crowdtest init`."""

CONFIG = """\
# crowdtest settings. See the README for every option.
target: http://localhost:8000   # the running app: the port your docker compose file publishes
entries: {browse: 80}           # sequences a simulated user starts a turn with, and how often (weights)
accounts: {pattern: "user{index}@test.local", password: change-me}  # {index} makes each user different
# accounts can also be {signup: signup}, a sequence that creates the account.
# database: postgresql://user:pw@localhost:5432/db   # optional: turns on the N+1 check (Postgres or mysql://...)
# Every other option (limits, otlp_endpoint for traces, ...) is in the README.
"""

SEQUENCES = '''\
"""Your simulated users' sequences. Edit these to match your app."""

from crowdtest import get, maybe, post, sequence, submit, use


@sequence("login")
def login(user) -> None:
    """Log in as this simulated user."""
    # submit() loads the page, fills its form with `set`, keeps hidden fields (CSRF) and posts it.
    # expect= is the status you want back; anything else fails the step. Redirects are followed, and
    # a wrong password re-shows the form with 200, so 302 proves the login worked.
    submit("/login/", set={"username": user.username, "password": user.password}, expect=302)


@sequence("browse")
def browse(user) -> None:
    """Log in, open the home page, sometimes do more."""
    use("login")  # use() plays another sequence by name, in order
    get("/")  # get() fetches a page; the default accepts 200 to 399
    # get() returns the response: get("/").links(r"^/items/\\d+/$") lists matching link hrefs, to open one later
    # post("/api/things/", json={"name": "demo"}, expect=201)  # post() sends data without a form
    # maybe(0.2, "login")  # maybe() plays a sequence only some of the time (0.2 = 20%)
    # user.vars is a dict you can use to remember things between steps, e.g. user.vars["thing_id"] = 7
'''


FORM_BODY = '    submit("{path}", set={{"{user}": user.username, "{password}": user.password}}, expect=302)'
JSON_BODY = '''    reply = post("{path}", {kind}={{"username": user.username, "password": user.password}}, expect=200).json()
    user.headers["Authorization"] = "Bearer " + reply["{token}"]'''
# framework -> (default port, account pattern, imports, login body, a page to open after login). Paths are the framework's usual defaults.
PRESETS = {
    "django": (8000, "user{index}", "get, sequence, submit, use", FORM_BODY.format(path="/accounts/login/", user="username", password="password"), "/"),
    "rails": (3000, "user{index}@test.local", "get, sequence, submit, use",
              FORM_BODY.format(path="/users/sign_in", user="user[email]", password="user[password]"), "/"),
    "laravel": (8000, "user{index}@test.local", "get, sequence, submit, use", FORM_BODY.format(path="/login", user="email", password="password"), "/"),
    "fastapi": (8000, "user{index}", "get, post, sequence, use", JSON_BODY.format(path="/token", kind="data", token="access_token"), "/users/me"),
    "express": (3000, "user{index}", "get, post, sequence, use", JSON_BODY.format(path="/api/login", kind="json", token="token"), "/api/me"),
}

PRESET_SEQUENCES = '''\
"""Starter sequences for {framework}. Check the paths and field names against your app."""

from crowdtest import {imports}


@sequence("login")
def login(user) -> None:
    """Log in as this simulated user."""
{login}


@sequence("browse")
def browse(user) -> None:
    """Log in, then open a page."""
    use("login")
    get("{page}")
'''


def render(framework: str | None) -> dict[str, str]:
    """The two starter files: the generic ones, or the ones for a named framework's usual login."""
    if framework is None:
        return {"crowdtest.yaml": CONFIG, "sequences.py": SEQUENCES}
    port, pattern, imports, login, page = PRESETS[framework]
    config = CONFIG.replace("http://localhost:8000", f"http://localhost:{port}").replace("user{index}@test.local", pattern)
    sequences = PRESET_SEQUENCES.format(framework=framework, imports=imports, login=login, page=page)
    return {"crowdtest.yaml": config, "sequences.py": sequences}
