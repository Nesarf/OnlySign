"""A list of digests for a release, in the format everything already knows how to read.

Not every artifact can carry a signature inside itself -- a zip's own comment is the exception, an
MSI is a compound file, a plain tarball has nowhere at all -- so the answer is the one `sha256sum`
made ordinary: a text list of `<digest>  <name>`, one file per line, shipped beside the artifacts.
The signature goes on *the list*, and whoever checks it only has to trust one thing.

Three decisions, each of which a verifier can feel:

* **Two spaces.** The format has two, and a tool that writes one produces a file whose every line
  starts one character earlier; `sha256sum -c` still reads it, and so does anything that was written
  against the same habit. Two is what the format says.
* **Sorted by name, ordinal.** Two machines building the same release have to produce the same bytes
  here, or the signature covers a list that no one else can reproduce. Ordinal rather than
  locale-aware: a locale that sorts `B` before `a` would make the file depend on the machine's
  language.
* **Line feed, no byte-order mark.** Same reason. A digest list is compared with a diff as often as
  it is verified, and a diff full of carriage returns hides the one line that changed.

The digest itself is `engine.ledger.hash_file`, which is the same function the ledger uses: one
implementation of "what is this file's digest" for both the thing that records and the thing that
publishes.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .engine import ledger

# The separator the format uses. Named because it appears in build, read and check, and because a
# second definition of it is how one of them ends up with a single space.
SEPARATOR = "  "


@dataclass
class Report:
    ok: bool = False
    checked: int = 0
    problems: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    changed: list[str] = field(default_factory=list)

    def describe(self) -> str:
        if self.ok:
            return f"{self.checked} file(s) match the list"
        parts = []
        if self.changed:
            parts.append(f"changed since the list was written: {', '.join(self.changed)}")
        if self.missing:
            parts.append(f"on the list and not here: {', '.join(self.missing)}")
        parts.extend(self.problems)
        return "; ".join(parts)


def name_of(path: Path, root: Path | None) -> str:
    """What the line will call this file: its name, or its path under a root.

    A relative path rather than an absolute one, and forward slashes rather than backslashes: a list
    made on Windows has to be verifiable on a machine where the separator is `/`, or the release note
    that says "check it with sha256sum" would only be true on one of them.
    """
    if root is None:
        return path.name
    return path.resolve().relative_to(root.resolve()).as_posix()


def build(paths, root: str | os.PathLike[str] | None = None) -> str:
    """The text of a digest list for these files."""
    base = Path(root) if root is not None else None
    rows = []
    for path in paths:
        resolved = Path(path)
        # Lowercase, because that is the format's. The ledger writes uppercase -- it is read by
        # people scanning a record, where case does not matter, and this is read by `sha256sum`,
        # where a line of capitals is a line it does not recognise.
        rows.append((name_of(resolved, base), ledger.hash_file(resolved).lower()))
    rows.sort(key=lambda row: row[0])
    return "".join(f"{digest}{SEPARATOR}{name}\n" for name, digest in rows)


def read(text: str) -> list[tuple[str, str]]:
    """(name, digest) pairs, refusing lines that are not the format.

    A second field that itself looks like a digest means the line was written differently, and that
    matters more than it looks: the name is what a verifier opens, so a name that swallowed a third
    field would be opened and not found.
    """
    rows: list[tuple[str, str]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        fields = line.split(SEPARATOR)
        if len(fields) != 2:
            raise ValueError(f"line {number} is not '<digest>  <name>': {line!r}")
        digest, name = fields
        if len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest):
            raise ValueError(f"line {number} does not carry a lowercase sha256 digest: {digest!r}")
        rows.append((name, digest))
    return rows


def check(text: str, base: str | os.PathLike[str]) -> Report:
    """Whether the files under ``base`` are the ones the list was written for."""
    report = Report()
    try:
        rows = read(text)
    except ValueError as exc:
        report.problems.append(str(exc))
        return report

    root = Path(base)
    for name, expected in rows:
        target = root / name
        if not target.is_file():
            report.missing.append(name)
            continue
        actual = ledger.hash_file(target).lower()
        if actual != expected:
            report.changed.append(name)
            continue
        report.checked += 1
    report.ok = not report.missing and not report.changed and not report.problems
    return report
