#!/usr/bin/env python3
"""Moves the entries in changelog.d/ into CHANGELOG.md, under [Unreleased], and deletes their files.

Changes nothing when a file has a wrong name or does not start with "- ".
"""

import pathlib
import re
import sys

KINDS = ["Added", "Changed", "Deprecated", "Removed", "Fixed", "Security"]


def main():
    root = pathlib.Path(__file__).resolve().parent.parent
    changelog = root / "CHANGELOG.md"
    text = changelog.read_text(encoding="utf-8")
    found = re.search(r"^## \[Unreleased\]\n(.*?)(?=^## \[)", text, re.M | re.S)
    if not found:
        sys.exit("CHANGELOG.md: no [Unreleased] section with a release below it")

    # What is there already, with sections of the same name taken together.
    intro, *rest = re.split(r"^### (.+)\n", found[1], flags=re.M)
    sections = {kind: [] for kind in KINDS}
    for kind, body in zip(rest[::2], rest[1::2]):
        if kind not in sections:
            sys.exit(f"CHANGELOG.md: unknown section {kind!r} under [Unreleased]")
        sections[kind].append(body.strip("\n"))

    files = sorted(f for f in (root / "changelog.d").iterdir() if f.name != "README.md")
    errors = []
    for file in files:
        name = re.fullmatch(r"[^.]+\.([a-z]+)\.md", file.name)
        kind = name[1].capitalize() if name else None
        if kind not in sections:
            errors.append(f"{file.name}: the name is not <topic>.<kind>.md")
            continue
        entry = file.read_text(encoding="utf-8").strip("\n")
        if not entry.startswith("- "):
            errors.append(f'{file.name}: does not start with "- "')
        sections[kind].append(entry)
    if errors:
        sys.exit("\n".join(errors))
    if not files:
        print("changelog.d/ has no entries")
        return

    parts = [intro.strip("\n")] if intro.strip() else []
    for kind, entries in sections.items():
        entries = [e for e in entries if e]
        if entries:
            parts.append(f"### {kind}\n\n" + "\n".join(entries))
    new = "## [Unreleased]\n\n" + "\n\n".join(parts) + "\n\n"
    text = text[: found.start()] + new + text[found.end() :]
    changelog.write_text(text, encoding="utf-8", newline="\n")
    for file in files:
        file.unlink()
    print(f"moved {len(files)} files into CHANGELOG.md")


main()
