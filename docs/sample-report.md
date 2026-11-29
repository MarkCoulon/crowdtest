> Sample output from `crowdtest run` with a baseline. The numbers are made up. Your numbers will differ.

# crowdtest report: v2

Target: http://localhost:8000
Date: 2026-11-20T09:00:00+00:00

## Verdict

- Steps that failed: 1 (write_blog: POST /write/).
- High and medium findings: 2 (worst: missing-header:content-security-policy, n-plus-one:read_blog: GET /blog/).
- Max sustained users: 20. Ramp stopped because: p95 over 1000 ms at 30 users.
- Steps with N+1: 1.
- Against v1: capacity 30 -> 20 users (-33%), 2 new and 0 resolved findings.
- Details below; the full list is in report.json.

## Steps that failed

| Step | What happened |
|---|---|
| write_blog: POST /write/ | Sequence 'write_blog' stopped at 'write_blog: POST /write/', which returned 403 instead of what the step expected. |

Fix: Fix the sequence or the test account so it plays cleanly, then run again.

## Security smoke check

| Severity | Kind | Steps | Message |
|---|---|---|---|
| medium | missing-header:content-security-policy | home: GET / | The response has no content-security-policy header. |
| medium | n-plus-one | read_blog: GET /blog/ | One statement ran 48 times in this step: SELECT ... FROM blog_author WHERE id = $1 |
| low | version-leak | home: GET / | The server header shows a software version. |

Hints:
- missing-header:content-security-policy: Set a Content-Security-Policy header so injected scripts cannot run.
- n-plus-one: Fetch the authors in one query (a join or prefetch).
- version-leak: Remove the version from the server header.

## Database queries

| Step | Queries | N+1 |
|---|---|---|
| read_blog: GET /blog/ | 52 | N+1 |
| home: GET / | 3 |  |

## Load

| Users | Requests | rps | p50 ms | p95 ms | Failure % | Status |
|---|---|---|---|---|---|---|
| 10 | 410 | 13.7 | 52 | 180 | 0.0 | ok |
| 20 | 760 | 25.3 | 70 | 410 | 0.0 | ok |
| 30 | 980 | 32.7 | 160 | 1240 | 1.4 | over limit |

Stopped because: p95 over 1000 ms at 30 users.
Limits: p95 under 1000 ms, failures under 1.0%, each level held 30 s.
Failed turns / turns: 14 / 1300.

## Timings

By step (slowest p95 first):

| Name | Count | Failures | p50 ms | p95 ms |
|---|---|---|---|---|
| read_blog: GET /blog/ | 900 | 0 | 120 | 640 |
| home: GET / | 400 | 0 | 5 | 18 |

By sequence:

| Name | Count | Failures | p50 ms | p95 ms |
|---|---|---|---|---|
| read_blog | 900 | 0 | 150 | 700 |
| home | 400 | 0 | 6 | 20 |

## Comparison with baseline

Baseline: v1. This run: v2.

Steps (p95 ms):

| Name | Baseline | Current | Change | Verdict |
|---|---|---|---|---|
| read_blog: GET /blog/ | 330 | 640 | +94% | slower |
| home: GET / | 18 | 18 | +0% | same |

Sequences (p95 ms):

| Name | Baseline | Current | Change | Verdict |
|---|---|---|---|---|
| read_blog | 380 | 700 | +84% | slower |
| home | 20 | 20 | +0% | same |

Queries that changed:

| Step | Baseline | Current |
|---|---|---|
| read_blog: GET /blog/ | 4 | 52 |

New findings: n-plus-one:read_blog: GET /blog/, step-failed:write_blog: POST /write/.
Resolved findings: none.
