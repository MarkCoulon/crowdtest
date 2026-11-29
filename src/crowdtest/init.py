"""`crowdtest init`: write the two starter files."""

import sys
from pathlib import Path

from crowdtest import templates
from crowdtest.safety import HOST_HINT, in_docker


def init_command(directory: Path, framework: str | None = None) -> int:
    """Write the two starter files, refusing to overwrite either."""
    files = templates.render(framework)
    existing = [name for name in files if (directory / name).exists()]
    if existing:
        print(f"{' and '.join(existing)} already exist in {directory}; nothing was written. Move them or use --dir.", file=sys.stderr)
        return 3
    directory.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (directory / name).write_text(text, encoding="utf-8")
    print(f"Wrote crowdtest.yaml and sequences.py in {directory}\n")
    print("Next:")
    print("  1. Set `target` in crowdtest.yaml to your running app and fill in `accounts`.")
    print(f"  2. Edit sequences.py so login and browse match your app's {'login path and field names' if framework else 'pages and forms'}.")
    print("  3. Run: crowdtest run   then read crowdtest-results/latest/report.md")
    if in_docker():
        print(f"\nYou are inside Docker. {HOST_HINT}")
    return 0
