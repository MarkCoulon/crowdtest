# crowdtest

crowdtest plays simulated users against a web app you already run and tells you how it copes. It works over HTTP only, so the
app can be written in anything. One command does a one-user check pass (missing security headers, weak cookies, leaked errors,
and repeated database queries, called N+1, on Postgres or MySQL), then a load ramp that adds users until the app gets slow, then
writes a report you can compare with an earlier release. It is for developers who want a quick check before a release.
Version 0.2.0, internal use only: it is not published to PyPI or any registry.

See [docs/sample-report.md](docs/sample-report.md) for a finished report, [docs/recipes.md](docs/recipes.md) for sequences to
copy, [docs/guide.md](docs/guide.md) for Docker, CI, logs and traces, and [GLOSSARY.md](GLOSSARY.md) for terms.

## Install

You need Python 3.12 or newer and [uv](https://docs.astral.sh/uv/). Install from a clone of this repo:

    uv tool install '.[postgres]'     # mysql instead of postgres for MySQL; add otel for traces: '.[otel,postgres]'
    crowdtest --version               # prints "crowdtest 0.2.0" if it worked

`postgres` or `mysql` is only for the N+1 check, `otel` only for traces.

## Quick start

No app of your own yet? Start the built-in demo app (a login form, a list page, a slow page and an error page):

    crowdtest demo                    # prints its URL and the settings to use; leave it running

In a second terminal, in an empty folder:

    crowdtest init                    # writes crowdtest.yaml and sequences.py
    # edit target and accounts (the demo prints the values), then:
    crowdtest doctor                  # one line per setup check, with the fix for any that fail
    crowdtest run --quick             # a short first try; the report is crowdtest-results/latest/report.md

For your own app, start it as usual (for example `docker compose up`), point `target` at the port it publishes, make sure the
`accounts` already exist in it, and edit the sequences. `crowdtest init --framework django|fastapi|rails|laravel|express`
starts from that framework's usual login. `crowdtest check` runs only the check pass and `crowdtest load` only the ramp.

## Sequences

A sequence is a named Python function that plays a few requests as one simulated user. Recipes for form logins, token APIs,
API keys, signup and more are in [docs/recipes.md](docs/recipes.md).

    from crowdtest import sequence, get, submit, use, maybe

    @sequence("login")
    def login(user):
        submit("/login/", set={"username": user.username, "password": user.password}, expect=302)

    @sequence("read_blog")
    def read_blog(user):
        use("login")                       # play another sequence by name
        get("/blog/")
        maybe(0.5, "read_post")            # play another sequence half of the time

## crowdtest.yaml

    target: http://localhost:8000         # required: the running app
    entries: {read_blog: 70, home: 30}    # required: sequences a user starts with, and how often (relative weights)
    accounts: {pattern: "user{index}", password: pw}

Everything else has a default. Values that hold secrets can come from environment variables instead (see [docs/guide.md](docs/guide.md)).

| key | default | meaning |
|---|---|---|
| `sequences` | `sequences.py` | the file with your sequences (relative to `crowdtest.yaml`) |
| `accounts` | none | `pattern` and `password` (the accounts must exist), or `signup: <sequence>` (each user plays it once) |
| `max_users` | 200 | the top of the ramp, reached in steps of 10 |
| `p95_ms` | 1000 | a level is over the limit when its p95 (the time 95% of requests beat) is above this many milliseconds |
| `fail_percent` | 1.0 | or when more than this percent of requests fail |
| `spawn_rate` | 5 | new users started per second |
| `think_min`, `think_max` | 1, 3 | seconds a user waits between turns; `think_max: 0` alone means no waiting |
| `health_path`, `wait_seconds` | `/`, 60 | crowdtest waits up to this long for this page to answer before starting |
| `allow` | none | extra hosts you are sure are not real sites |
| `verify_tls` | true | `false` skips certificate checks and is only allowed for local or private targets |
| `database` | none | address for the N+1 check: `postgresql://user:pw@host:5432/db` (needs `pg_stat_statements`) or `mysql://user:pw@host:3306/db` (needs `performance_schema` and SELECT on it) |
| `repeat_limit` | 5 | how many repeats of one statement in one request count as N+1 |
| `otlp_endpoint` | none | send traces here, for example `http://localhost:4318` |
| `trace_sample` | 1.0 check, 0.01 ramp | share of requests that get a trace |
| `ignore` | none | finding ids to hide, for example `missing-header:referrer-policy` |
| `fail_on` | `high` | findings at this level or worse make the run exit 1; `never` turns that off |
| `seed` | 0 | makes the random choices repeat |

## Commands and exit codes

`crowdtest init | demo | check | load | run | doctor | grafana up|down`, and `crowdtest --version`. Run any of them with `--help`.
Options for `check`, `load` and `run` (all in `--help`): `-c FILE` config, `--out DIR` results folder, `--label NAME` this run's
subfolder (default `latest`), `--baseline NAME_OR_FILE` compare with an earlier run, `--update-baseline` save this run as that
baseline, `--quick` shorter ramp, `--seed N`, `--wait SECONDS`, `--fail-on LEVEL`, `--ignore-load` (ignore a ramp that never
held the limits), `-v`/`-vv` progress, `--log-file FILE`, `--debug` (full traceback) and `--i-know` (allow a shared private
network, only if it is a test system).

Exit 0 is fine. Exit 1 means a finding at `--fail-on` or worse, a sequence that stopped early, or a ramp that never held the
limits or ended over them. With `--baseline` it means a regression instead: a sequence that stopped early (even if the baseline
had it too), a new finding at `--fail-on` or worse, or a step with 3 or more extra queries and over 10% more than the baseline.
Exit 2 means the safety guard refused the target. Exit 3 means a setup problem (the message says what). Exit 130 means Ctrl-C
or SIGTERM; the report holds the partial results.

## Reading the report

`crowdtest-results/<label>/report.md` is for reading and `report.json` is for keeping and comparing. It starts with a verdict:
steps that failed, high and medium findings, the most users the app held under the limits, and steps with N+1.

- **Steps that failed**: a sequence stopped early. Fix these first; the numbers after them are less trustworthy.
- **Security smoke check**: passive findings, each with a hint. Those at `fail_on` or worse fail the run.
- **Database queries**: queries per step, with N+1 steps marked. Needs `database`.
- **Load** and **Timings**: one row per level (the first one marked "over limit" is where the app got slow), then the slowest steps.
- **Comparison with baseline**: slower or faster steps, changed query counts, new and resolved findings.

## Safety

- crowdtest only sends traffic to loopback (`127.x`, `localhost`), the Docker bridge, single-label compose names,
  `host.docker.internal`, or hosts you list under `allow`. Other private addresses (`10.x`, `192.168.x`) are refused until you
  list them or pass `--i-know`. Cloud metadata addresses are always refused.
- It checks every request and every redirect hop, pins each connection to the address it validated, and never follows a redirect
  or form to another site. Passwords go only to the target or `allow` hosts.
- `sequences.py` is real Python and runs with your permissions. Only run files you trust.
- Load can slow or fill the app and its database. Use a test copy, never production. Data your sequences create stays in the app.

Found a way around the guard? See [SECURITY.md](SECURITY.md).

## Limits

- One process: fine for hundreds of users, not thousands. Importing `crowdtest` patches sockets (Locust needs it), so use it as a
  command, not as a library.
- N+1 detection reads Postgres or MySQL statement statistics. SQLite is not supported. On MySQL only statements run with the
  DSN's database as the default schema are counted.
- No JavaScript (test a single-page app through its API), no file uploads, nothing but HTTP. Turn off 2FA, captchas and rate
  limiters for the test environment.
- Short runs are noisy. Numbers from a laptop are rough: for a trustworthy comparison skip `--quick` and use the same machine.

## Development

    uv sync                  # installs crowdtest and the dev tools
    uv run pytest -q         # needs no running app; it starts the demo app
    uv run ruff check .      # lint, including a docstring on every module, class and function

Standards: no single-letter names, a one-line docstring on every module, class, function and test. Changes are in
[CHANGELOG.md](CHANGELOG.md). If the sample report test fails, run `uv run python -m tests.test_sample_report`.
#   c r o w d t e s t  
 