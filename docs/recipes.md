# Recipes

Copy a recipe into `sequences.py`, change the paths and field names to match your app, and list the sequence you want
users to start with in `entries` in `crowdtest.yaml`. They work against any framework: crowdtest only sees HTTP.

Every recipe is a complete file. To combine them, put the sequences in one file and use `use("name")` to call one from another.

## How steps work

- `get(path)` and `post(path, data=, json=)` make a request. `submit(path, set={...})` loads the page, fills the form as a
  browser would (hidden and CSRF fields kept), changes only the fields you name and posts it.
- `expect=` is the status you expect. By default any 200 to 399 passes. Redirects are followed; a step also passes if the first
  response had the expected status (so `expect=302` proves a login redirected) and the final page is below 400.
- A step that does not get what it expected ends that turn and shows up under "Steps that failed" in the report.
- `user.username`, `user.password`, `user.rng` (a seeded random generator) and `user.vars` (a dict that lives as long as the user)
  are available. Cookies are kept per user.
- Writes (`post`) echo a `csrftoken` cookie as `X-CSRFToken` and an `XSRF-TOKEN` cookie as `X-XSRF-TOKEN`, so JSON posts pass
  CSRF checks like a browser script would. Forms from `submit()` keep their hidden CSRF fields and the `csrf-token` meta tag.
- Names in `use()` and `maybe()` must be plain strings, so crowdtest can check them before the run.

## Log in with a form (server-rendered apps)

`submit()` loads the page, fills the form the way a browser would, keeps hidden fields (CSRF tokens and the like), changes
only the fields you name and posts it. A wrong password usually shows the form again with status 200, so
`expect=302` proves the login worked.

```python
from crowdtest import get, sequence, submit, use


@sequence("login")
def login(user):
    submit("/login", set={"username": user.username, "password": user.password}, expect=302)


@sequence("dashboard")
def dashboard(user):
    use("login")
    get("/dashboard")
```

Config: `entries: {dashboard: 100}` and `accounts: {pattern: "user{index}", password: secret}`. The accounts must already exist.
If the page has several forms, name one: `submit("/login", form="login-form", set={...})` (an id, name or action).

## Log in with JSON and keep the session cookie

The cookie is kept for you. For writes, crowdtest also echoes a `csrftoken` or `XSRF-TOKEN` cookie as the matching header.

```python
from crowdtest import get, post, sequence, use


@sequence("login")
def login(user):
    post("/api/login", json={"username": user.username, "password": user.password}, expect=200)


@sequence("profile")
def profile(user):
    use("login")
    get("/api/me")
```

## Log in with JSON and send a bearer token

`user.headers` is sent with every request that user makes. `user.vars` holds anything else you want to remember.

```python
from crowdtest import get, post, sequence, use


@sequence("login")
def login(user):
    reply = post("/api/login", json={"username": user.username, "password": user.password}, expect=200).json()
    user.headers["Authorization"] = "Bearer " + reply["token"]


@sequence("list_items")
def list_items(user):
    use("login")
    get("/api/items")
```

## Use an API key

One key for everyone, no accounts needed. Keep the key out of the file by reading it from the environment.

```python
import os

from crowdtest import get, sequence


@sequence("list_items")
def list_items(user):
    get("/api/items", headers={"X-Api-Key": os.environ["MY_API_KEY"]})
```

## Each user signs up first

Use this when accounts do not exist yet. Each simulated user plays the signup sequence once. In `crowdtest.yaml` write
`accounts: {signup: signup, password: secret}`; `user.username` is unique per user.

```python
from crowdtest import get, post, sequence


@sequence("signup")
def signup(user):
    post("/api/signup", json={"username": user.username, "password": user.password}, expect=201)


@sequence("home")
def home(user):
    get("/api/me")
```

The accounts stay in your app afterwards, so run this against a test database.

## Use something from one response in the next request

```python
from crowdtest import get, post, sequence


@sequence("create_and_read")
def create_and_read(user):
    created = post("/api/notes", json={"text": "hello from " + user.username}, expect=201).json()
    user.vars["note_id"] = created["id"]
    get(f"/api/notes/{user.vars['note_id']}")
```

Numeric ids in a path are grouped as `{id}` in the report, so a thousand notes are one row.

## Click a link found on a page

`links(regex)` lists the links on the page that match. `user.rng` is the seeded random generator: use it instead of `random`
so a run can be repeated.

```python
from crowdtest import get, sequence


@sequence("read_an_article")
def read_an_article(user):
    page = get("/articles")
    links = page.links(r"^/articles/[\w-]+$")
    if links:
        get(user.rng.choice(links), name="article")
```

`name=` gives the step one row in the report even when the path differs every time (slugs, uuids).

## A search with a query string

```python
from crowdtest import get, sequence


@sequence("search")
def search(user):
    term = user.rng.choice(["shoes", "boots", "sandals"])
    get(f"/search?q={term}", name="/search")
```

## A page that should fail

`expect=` takes one status or several. The step passes when it gets one of them, and an expected error does not count as a
failed request in the load results.

```python
from crowdtest import get, post, sequence


@sequence("wrong_password")
def wrong_password(user):
    post("/api/login", json={"username": user.username, "password": "not-it"}, expect=(401, 403))


@sequence("missing_page")
def missing_page(user):
    get("/does-not-exist", expect=404)
```

## A realistic mix of visitors

Weights in `entries` pick the sequence each user starts a turn with. Inside a sequence, `maybe(chance, name)` plays another
sequence some of the time.

```python
from crowdtest import get, maybe, sequence


@sequence("browse")
def browse(user):
    get("/")
    maybe(0.3, "search")
    maybe(0.1, "checkout")


@sequence("search")
def search(user):
    get("/search?q=boots", name="/search")


@sequence("checkout")
def checkout(user):
    get("/cart")
```

Config: `entries: {browse: 80}`. Sequences that are not in `entries` are only used by `use()` and `maybe()`.

## Not covered

crowdtest speaks HTTP only. It does not run JavaScript, so a single-page app is tested through the API its pages call (look
in your browser's network tab). It cannot upload files. For 2FA, captchas and rate limits, turn them off for the test
environment or use a test account or API token that skips them.
