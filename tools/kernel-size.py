"""How big the C kernel is, against the 100 KB the layer is held to.

`make size` used to be `ls -l`, which is a POSIX tool. On Windows the recipe failed before printing
anything, so the target has never worked there -- and the size is a rule in `c/README.md` ("one
executable, 100 KB is the target"), which makes a target that cannot run on one of the two platforms
this layer builds for a rule that platform does not have.

The measurement moved here rather than to `size.exe` for a reason worth writing down: binutils' `size`
reports text, data and bss, which is not the size of the file. The rule is about the file.

    python tools/kernel-size.py build/onlysign-c.exe

Exits non-zero when the target is exceeded, because a size that only prints is a size nobody enforces.
"""

from __future__ import annotations

import os
import sys

LIMIT = 100 * 1024


def main(argv: "list[str]") -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} <binary>", file=sys.stderr)
        return 2
    path = argv[1]
    if not os.path.isfile(path):
        print(f"no binary at {path}: run `make` first", file=sys.stderr)
        return 2
    size = os.path.getsize(path)
    verdict = "within" if size <= LIMIT else "over"
    print(f"{path}: {size} bytes ({size / 1024:.1f} KB), {verdict} the {LIMIT // 1024} KB target")
    return 0 if size <= LIMIT else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
