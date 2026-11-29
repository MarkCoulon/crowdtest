# crowdtest

A tool that plays simulated users against an already-running web system, over HTTP, to measure how it behaves under load. It works against any web app that speaks HTTP, whatever it is written in and wherever it runs.

## Language

**Target**:
The base URL of the running system under test. crowdtest never builds or starts it.
_Avoid_: Host, environment, app under test

**Step**:
One HTTP request, with the checks on its response.
_Avoid_: Action, call, request

**Sequence**:
A named, ordered list of steps and references to other sequences. Written in Python.
_Avoid_: Scenario, flow, journey, script

**Reference**:
A use of one sequence by name inside another, so the same steps can be reused (for example a login).
_Avoid_: Include, import, call

**Entry sequence**:
A sequence listed in the config file with a weight, so a simulated user can start a turn with it. A sequence not listed is reusable only.
_Avoid_: Top-level sequence, scenario

**Weight**:
The relative chance, set in the config file, that an entry sequence is picked for a turn. Weights need not add up to 100.
_Avoid_: Probability, percentage

**Simulated user**:
One concurrent virtual person that repeatedly rolls a turn and plays the chosen entry sequence.
_Avoid_: Client, virtual user, VU

**Check pass**:
The first part of a run: one simulated user plays each entry sequence once, one request at a time, so passive security findings and per-step database queries can be read.
_Avoid_: Smoke test, audit, dry run

**Ramp**:
The second part of a run: simulated users added in levels, each held for a set time, until two levels in a row go over the limits or `max_users` is reached.
_Avoid_: Load test, capacity run, stress test

**Baseline**:
The saved results of an earlier run, labelled by release, that a new run is compared against. Comparison is shown in the report. With `--baseline`, a regression (a step that stopped early, a new finding at `fail_on` or worse, or clearly more queries in a step) makes the run exit 1; `--update-baseline` saves a run as the baseline.
_Avoid_: Snapshot, golden file, benchmark

**Test account**:
The login a simulated user acts as in the target. crowdtest does not create it in the target by itself.
_Avoid_: Credentials, identity, fixture user

**Turn**:
One pick of an entry sequence by weight and its full play by a simulated user.
_Avoid_: Iteration, round, task

## Other terms

- **p95**: the time that 95% of requests beat. A p95 of 1000 ms means 1 request in 20 was slower.
- **N+1**: one page run that repeats the same database query once per row, instead of once in total. Slow at scale.
- **Loopback**: your own machine (`127.0.0.1`, `localhost`).
- **Docker bridge**: the private network Docker gives containers (`172.16.0.0/12`).
- **Compose**: Docker Compose, the tool that starts a set of containers from one file.
- **CSRF**: a token that forms send to prove they came from the site. crowdtest handles it for you.
- **DNS pinning**: crowdtest looks up a host name once, checks the address, and keeps using that address, so it cannot be tricked into a different one.
- **OTLP / traces**: a standard way to send timing data to a viewer such as Grafana. Optional.
