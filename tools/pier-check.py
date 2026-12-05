"""Ask the same four questions about every entry stub, mechanically.

A stub's promise is small enough to check: it moves arguments, it makes one call, it carries the
result back. That promise is worth checking mechanically because a stub that grows business logic
does not fail anything -- it works, and then there are fourteen of them, and the N x M adaptation
this layer exists for is back to being N x M handwritten ports.

  1. does it fit in 60 lines of assembly?
  2. does it name no string constant?
  3. are its instructions limited to moving values and making the call?
  4. does it reference exactly one outside symbol per call, and is that symbol the C entry?

The instruction check is a whitelist rather than a blacklist. A blacklist has to guess what a future
stub might do; the whole claim is that the set of things a stub does is small, so writing that set
down is the check.

Missing tools are reported as untested, never as passed -- the same rule tests/run-vectors.py
follows for a kernel it was not given, and for the same reason: a run that silently skipped half of
its own purpose reads exactly like a run that succeeded.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
STUBS = ROOT / "c" / "stub"

MAX_LINES = 60

# What a stub may execute. Everything here moves a value, adjusts the stack, or transfers control.
ALLOWED_MNEMONICS = {
    "mov", "move", "lea",
    "push", "pop",
    "add", "sub", "and", "or", "xor",
    "call", "jmp", "ret", "nop",
}

# The one symbol a stub is allowed to reach. A stub that called two different C functions would be
# deciding between them, which is logic.
ALLOWED_TARGET = "os_sha256_of"

STRING_LITERAL = re.compile(r"""(?<![\w$])("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')""")
INSTRUCTION = re.compile(r"^\s*[0-9a-f]+:\s+(?:[0-9a-f]{2}\s)+\s*([a-z][a-z0-9_]*)\s")


def source_lines(path: Path) -> list[str]:
    """The lines that carry assembly, which is what the 60-line bound is about."""
    kept = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        stripped = raw.split(";", 1)[0].strip()
        if stripped:
            kept.append(stripped)
    return kept


def check_source(path: Path) -> list[str]:
    problems: list[str] = []
    lines = source_lines(path)
    if len(lines) > MAX_LINES:
        problems.append(f"{len(lines)} lines of assembly, and a stub may have at most {MAX_LINES}")
    for number, line in enumerate(lines, 1):
        found = STRING_LITERAL.search(line)
        if found:
            problems.append(f"line {number} names the string constant {found.group(1)}")
    return problems


def check_disassembly(text: str) -> list[str]:
    problems: list[str] = []
    seen = 0
    for line in text.splitlines():
        matched = INSTRUCTION.match(line)
        if not matched:
            continue
        seen += 1
        mnemonic = matched.group(1)
        if mnemonic not in ALLOWED_MNEMONICS:
            problems.append(f"executes {mnemonic!r}, which is not moving a value or making the call")
    if seen == 0:
        problems.append("no instructions were found in the object")
    return problems


def check_relocations(text: str) -> list[str]:
    """Every outside symbol the stub reaches. One C entry, and nothing else.

    The comparison is against the name the C source uses, not the name in the object file: i386 PE
    prefixes an underscore to every C symbol, and that prefix belongs to the platform rather than to
    the stub. Stripping it here is what lets one rule cover both targets -- which is the same reason
    a stub exists at all.
    """
    problems: list[str] = []
    reached = set()
    for line in text.splitlines():
        # objdump -r prints: OFFSET  TYPE  SYMBOL[+addend]
        parts = line.split()
        if len(parts) >= 3 and re.fullmatch(r"[0-9a-f]+", parts[0]):
            symbol = parts[2].split("+")[0]
            if symbol and not symbol.startswith("."):
                reached.add(symbol.lstrip("_"))
    if not reached:
        return problems
    for symbol in sorted(reached):
        if symbol != ALLOWED_TARGET:
            problems.append(f"reaches {symbol!r}, and the only entry a stub may call is {ALLOWED_TARGET}")
    return problems


def run(command: list[str]) -> tuple[int, str]:
    completed = subprocess.run(command, capture_output=True, text=True)
    return completed.returncode, (completed.stdout + completed.stderr)


def main() -> int:
    nasm = shutil.which("nasm")
    objdump = shutil.which("objdump")
    if not nasm or not objdump:
        missing = "nasm" if not nasm else "objdump"
        print(f"not tested: {missing} is not on this machine, so the stubs cannot be assembled "
              f"or disassembled here")
        return 0

    stubs = sorted(STUBS.glob("*.asm"))
    if not stubs:
        print(f"no stubs found under {STUBS}")
        return 1

    total = 0
    failed = 0
    for path in stubs:
        problems = check_source(path)

        fmt = "win64" if "win64" in path.name else "win32"
        with tempfile.TemporaryDirectory() as scratch:
            obj = Path(scratch) / "stub.obj"
            status, output = run([nasm, "-f", fmt, str(path), "-o", str(obj)])
            if status != 0:
                problems.append("does not assemble: " + output.strip()[:300])
            else:
                _, disassembly = run([objdump, "-d", str(obj)])
                problems += check_disassembly(disassembly)
                _, relocations = run([objdump, "-r", str(obj)])
                problems += check_relocations(relocations)

        total += 1
        if problems:
            failed += 1
            print(f"  FAILED  {path.name}")
            for problem in problems:
                print(f"          {problem}")
        else:
            lines = len(source_lines(path))
            print(f"  ok      {path.name} ({lines} lines, {fmt})")

    print()
    if failed:
        print(f"{total - failed} of {total} stub(s) held to the contract; {failed} did not")
        return 1
    print(f"{total} stub(s) held to the contract")
    return 0


if __name__ == "__main__":
    sys.exit(main())
