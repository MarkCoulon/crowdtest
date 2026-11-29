# Security policy

crowdtest sends traffic, so the one thing it must never do is send it to a real site by mistake. Treat any of these as a
security bug:

- a redirect or form action that sends traffic or a submitted password to a host other than the target or an `allow:` entry
- a way to defeat DNS pinning (a host that validates once and then connects to a different address)
- a way past the target safety check (a URL, redirect or form action that makes crowdtest connect to a public or
  cloud-metadata address). Allowed by design: loopback, Docker bridge and single-label hosts. Other private hosts need `allow:` or `--i-know`.
- a way to make crowdtest print or store a password, token or other secret (query strings are stripped from errors and logs)
- a way for a response from the target to run code on the machine running crowdtest

Please report these privately, using the repository's "Report a vulnerability" button (GitHub private security
advisories), and do not open a public issue. Include the smallest `crowdtest.yaml` and `sequences.py` that show it.
Expect an acknowledgement within a week.

Only the latest release is supported while crowdtest is below 1.0.
