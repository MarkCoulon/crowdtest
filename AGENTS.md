# crowdtest agent guide

A Python tool that plays simulated users against a web app over HTTP and writes a report. Version 0.2.0, internal only. The root `../AGENTS.md` rules also apply.

- Read `README.md`, `GLOSSARY.md` and `docs/guide.md`.
- Check: `uv run pytest -q` (starts its own demo app) and `uv run ruff check .` (also enforces docstrings).
- Never publish to PyPI or any registry.
- Telemetry spans use only `crowdtest.*` attributes, never `user_id`. crowdtest tests the app's own telemetry and must not pollute it.
