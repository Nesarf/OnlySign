"""Ask every implementation of the engine the same questions, and say where they disagree.

The vectors in tests/vectors.json do not belong to any language. This file is the Python side of
the harness: it asks the engine, and when a C kernel is named it asks that too and compares the two
answers. A kernel that is not named is reported as untested rather than passed, because a run that
silently skipped half of its own purpose reads exactly like a run that succeeded.

    python tests/run-vectors.py
    python tests/run-vectors.py --kernel build/onlysign-c.exe
    python tests/run-vectors.py --list

What this is not: a verification that the engine is correct. Where a case records its expectation
as coming from `engine`, the expectation was read off the Python implementation, so agreement is
all that case can establish. The cases marked `spec` or `generator` do carry an outside source, and
the difference is written down per case rather than in a paragraph everyone skips.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from onlysign import manifest as manifest_module  # noqa: E402
from onlysign.engine import container, pe  # noqa: E402

VECTORS = HERE / "vectors.json"
FIXTURES = HERE / "fixtures"

PASSED = 0
FAILED = 0
UNTESTED = 0


# --------------------------------------------------------------------------- #
# the Python side
# --------------------------------------------------------------------------- #


def measure_python(case: dict, scratch: Path) -> dict:
    """What the Python engine answers for one case, in the shape the case expects."""
    op = case["op"]

    if op == "sha256":
        data = bytes.fromhex(case.get("input_hex", ""))
        return {"digest": hashlib.sha256(data).hexdigest().upper()}

    if op == "manifest_line":
        # The whole file is handed to the reader, not just the line: the format is defined over the
        # file, and a reader that split lines itself would be answering a different question.
        raw = bytes.fromhex(case.get("input_hex", "")).decode("utf-8", "replace")
        try:
            rows = manifest_module.read(raw)
        except ValueError:
            return {"valid": False}
        if len(rows) != 1:
            return {"valid": False}
        name, digest = rows[0]
        return {"valid": True, "digest": digest.upper(), "name": name}

    fixture = FIXTURES / case["fixture"]

    if op == "identify":
        return {"kind": pe.identify(fixture)}

    if op == "signable":
        return {"signable": pe.signable(pe.identify(fixture))}

    if op == "certificate_table":
        table = pe.pe_certificate_table(fixture)
        if table is None:
            return {"offset": None, "size": None}
        return {"offset": table[0], "size": table[1]}

    if op == "strip":
        # A copy every time: stripping is in place, and a vector that modified its own fixture
        # would pass once and then change the question it asks.
        target = scratch / (case["id"].replace(".", "-") + ".bin")
        shutil.copy2(fixture, target)
        before = target.read_bytes()
        try:
            removed = pe.strip_signature(target)
        except ValueError:
            return {"result": "refused", "bytes_unchanged": target.read_bytes() == before}
        table_after = pe.pe_certificate_table(target)
        return {
            "result": "removed",
            "removed": removed,
            "size_after": len(target.read_bytes()),
            "table_after": None if table_after is None else list(table_after),
        }

    if op == "container_stream":
        data = fixture.read_bytes()
        # The container is lazy: a chain that loops is discovered while the stream is read, not while
        # the object is built. Catching only the constructor let the loop escape as an exception,
        # which this harness reported as "the engine raised" -- true, and not what the case asks.
        try:
            parsed = container.CompoundFile(data)
            blob = parsed.stream(container.MSI_SIGNATURE_STREAM)
        except container.NotAContainer:
            return {"result": "refused"}
        return {
            "sector_size": parsed.sector_size,
            "stream_size": None if blob is None else len(blob),
        }

    raise KeyError(f"no Python answer is defined for the operation {op!r}")


# --------------------------------------------------------------------------- #
# the kernel side
# --------------------------------------------------------------------------- #

KERNEL_OPS = {"sha256", "identify", "signable", "certificate_table", "strip", "container_stream",
              "manifest_line"}


def measure_kernel(case: dict, kernel: Path, scratch: Path) -> dict:
    """What a C kernel answers, asked through the one interface it is required to have.

    The interface is a verb, a fixture path, and a single line on stdout. It is deliberately this
    plain: a kernel that had to parse JSON would carry a JSON parser, which is larger than the
    arithmetic this whole layer exists for.
    """
    op = case["op"]
    if op not in KERNEL_OPS:
        raise KeyError(f"the kernel interface has no verb for {op!r}")

    if op == "sha256":
        payload = bytes.fromhex(case.get("input_hex", ""))
        completed = subprocess.run([str(kernel), "sha256"], input=payload,
                                   capture_output=True, timeout=120)
        line = completed.stdout.decode("ascii", "replace").strip()
        if completed.returncode != 0:
            raise AssertionError(f"the kernel exited {completed.returncode}: "
                                 f"{completed.stderr.decode('utf-8', 'replace')[:200]}")
        return {"digest": line.upper()}

    if op == "manifest_line":
        payload = bytes.fromhex(case.get("input_hex", ""))
        completed = subprocess.run([str(kernel), "manifest_line"], input=payload,
                                   capture_output=True, timeout=120)
        if completed.returncode != 0:
            raise AssertionError(f"the kernel exited {completed.returncode}: "
                                 f"{completed.stderr.decode('utf-8', 'replace')[:200]}")
        out = completed.stdout.decode("utf-8", "replace").strip()
        if not out.startswith("valid=yes"):
            return {"valid": False}
        # Three fields, split twice at most: the name is the rest of the line and may hold spaces,
        # so splitting on every space would cut a name in half and then call the halves the answer.
        parts = out.split(" ", 2)
        if len(parts) != 3:
            raise AssertionError(f"the kernel's line is not 'valid=yes digest=... name=...': {out!r}")
        return {
            "valid": True,
            "digest": parts[1].split("=", 1)[1].upper(),
            "name": parts[2].split("=", 1)[1],
        }

    fixture = FIXTURES / case["fixture"]
    if op == "strip":
        target = scratch / ("kernel-" + case["id"].replace(".", "-") + ".bin")
        shutil.copy2(fixture, target)
        args = [str(kernel), "strip", str(target)]
    else:
        args = [str(kernel), op, str(fixture)]

    completed = subprocess.run(args, capture_output=True, timeout=120)
    out = completed.stdout.decode("utf-8", "replace").strip()
    if completed.returncode != 0:
        raise AssertionError(f"the kernel exited {completed.returncode}: "
                             f"{completed.stderr.decode('utf-8', 'replace')[:200]}")

    if op == "identify":
        return {"kind": out}
    if op == "signable":
        return {"signable": out == "yes"}
    if op == "certificate_table":
        if out == "none":
            return {"offset": None, "size": None}
        offset, size = out.split()
        return {"offset": int(offset), "size": int(size)}
    if op == "strip":
        fields = dict(part.split("=", 1) for part in out.split() if "=" in part)
        answer = {"result": fields.get("result", "")}
        if "removed" in fields:
            answer["removed"] = int(fields["removed"])
        if "size_after" in fields:
            answer["size_after"] = int(fields["size_after"])
        if "bytes_unchanged" in fields:
            answer["bytes_unchanged"] = fields["bytes_unchanged"] == "yes"
        if "table_after" in fields:
            answer["table_after"] = None if fields["table_after"] == "none" else fields["table_after"]
        return answer
    if op == "container_stream":
        fields = dict(part.split("=", 1) for part in out.split() if "=" in part)
        if fields.get("result") == "refused":
            return {"result": "refused"}
        return {"sector_size": int(fields["sector"]), "stream_size": int(fields["stream"])}

    raise KeyError(f"the kernel answer for {op!r} was not implemented in this harness")


# --------------------------------------------------------------------------- #
# comparing
# --------------------------------------------------------------------------- #


def differences(case: dict, actual: dict) -> list[str]:
    """Every field the answer got wrong, named. Comparing whole dicts hides which field moved."""
    wanted = dict(case["expect"])
    problems: list[str] = []
    for key, value in wanted.items():
        if key not in actual:
            problems.append(f"{key}: missing from the answer")
        elif actual[key] != value:
            problems.append(f"{key}: got {actual[key]!r}, expected {value!r}")
    return problems


def main() -> int:
    global PASSED, FAILED, UNTESTED

    parser = argparse.ArgumentParser(description="Ask every implementation the same questions.")
    parser.add_argument("--kernel", default="", help="a C kernel to compare against")
    parser.add_argument("--list", action="store_true", help="list the case ids and stop")
    args = parser.parse_args()

    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    cases = vectors["cases"]

    if args.list:
        for case in cases:
            print(f"{case['id']:<34} {case['op']:<20} {case['fixture'] if 'fixture' in case else ''}")
        return 0

    kernel = Path(args.kernel) if args.kernel else None
    if kernel is not None and not kernel.is_file():
        print(f"no kernel at {kernel}", file=sys.stderr)
        return 2

    print("OnlySign behaviour vectors")
    print(f"  {len(cases)} case(s) from {VECTORS.name}")
    print(f"  kernel : {kernel if kernel is not None else 'not given, so the comparison half is untested'}")
    print()

    scratch = Path(tempfile.mkdtemp(prefix="onlysign-vectors-"))
    try:
        for case in cases:
            label = case["id"]
            try:
                actual = measure_python(case, scratch)
            except Exception as exc:                    # noqa: BLE001 - a case may fail any way
                print(f"  FAILED  {label}")
                print(f"          the Python engine raised {type(exc).__name__}: {exc}")
                FAILED += 1
                continue

            problems = differences(case, actual)
            if problems:
                print(f"  FAILED  {label}")
                for problem in problems:
                    print(f"          {problem}")
                FAILED += 1
                continue

            print(f"  ok      {label}")
            PASSED += 1

            if kernel is None:
                continue
            try:
                kernel_answer = measure_kernel(case, kernel, scratch)
            except Exception as exc:                    # noqa: BLE001 - same reason
                print(f"  FAILED  {label} (kernel)")
                print(f"          the kernel raised {type(exc).__name__}: {exc}")
                FAILED += 1
                continue
            differing = differences(case, kernel_answer)
            if differing:
                print(f"  FAILED  {label} (kernel disagrees)")
                for problem in differing:
                    print(f"          {problem}")
                FAILED += 1
            else:
                print(f"  ok      {label} (kernel)")

        if kernel is None:
            UNTESTED = len(cases)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    print()
    if UNTESTED:
        print(f"{len(cases)} case(s) asked of the Python engine: {PASSED} agreed, {FAILED} did not")
        print(f"  {UNTESTED} case(s) were not asked of a kernel, because none was named")
    else:
        print(f"{len(cases)} case(s) asked of both implementations: {PASSED} agreed, {FAILED} did not")
    return 1 if FAILED else 0


if __name__ == "__main__":
    raise SystemExit(main())
