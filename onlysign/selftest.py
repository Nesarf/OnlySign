"""Run the engine against itself, in a scratch directory.

Every check here exists because the thing it checks was wrong at least once somewhere: a script that
was misdecoded because it was read from disk, a module that could not be loaded because the search
path had been rearranged underneath it, a ledger read with the wrong code page, a chain whose tip
was read outside the lock, and a timestamp authority whose failure left a file in a state nobody had
checked. None of those are theories; they are all things that happened on the machine this was
written on.

Nothing here touches the real ledger, a real certificate store beyond creating and removing its own
throwaway certificate, or any build output.

    python -m onlysign.selftest
    python -m onlysign.selftest --keep        leave the scratch directory behind to look at
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from onlysign import gui as gui_module  # noqa: E402
from onlysign import i18n  # noqa: E402
from onlysign import manifest as manifest_module  # noqa: E402
from onlysign import mark  # noqa: E402
from onlysign import notice as notice_module  # noqa: E402
from onlysign.engine import (  # noqa: E402
    audit, backend as backends, bootmark, certs, container, der, discover, gate, ledger, pe,
    portable, ps, signer, trust, workflow,
)

PASSED = 0
FAILED = 0
UNTESTED = 0

# Every check that has been registered, in order. It exists for one check, the last one, which compares
# the count the README advertises against the number of checks that actually run -- and it can only do
# that if it can count itself, which is why it is registered last and why `check` records before it runs
# rather than after.
REGISTERED: list[str] = []


class NotTested(Exception):
    """Raised by a check that could not be given what it needs, so it says nothing either way.

    A check here is allowed to report this only when the missing thing is the environment and not
    the tool -- the one such thing being a timestamp authority, which is the only part of this
    toolchain that is not on this machine. It exists because the alternative is worse than useless:
    a check that turns "the authority did not answer" into "FAILED" reports a defect that is not
    there, and the fix it invites is to edit working code.
    """


SAMPLE_CANDIDATES = (
    r"C:\Windows\explorer.exe",
    r"C:\Windows\System32\notepad.exe",
    r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
)

UNREACHABLE_AUTHORITY = "http://127.0.0.1:9/"

# A notice of the test's own, so that what the gate does with a notice is checked without depending
# on which notice happens to be installed where this runs.
GATE_NOTICE_MARKER = "Notice written by the self-test."
GATE_TEST_NOTICE = (
    GATE_NOTICE_MARKER + "\n"
    "\n"
    "        \u2588\u2580\u2588   \u2584\u2584\u2584\u2584\n"
    "        \u2588 \u2588   \u2580\u2580\u2580\u2580\n"
    "\n"
    "In the event of any issues whilst using the tool, you may contact the repository "
    "administrator.\n"
)


def check(name: str, body) -> None:
    global PASSED, FAILED, UNTESTED
    # Recorded before the body runs, so a check that counts the registry sees itself in it.
    REGISTERED.append(name)
    try:
        body()
    except NotTested as exc:
        print(f"  untested  {name}")
        print(f"          {exc}")
        UNTESTED += 1
    except Exception as exc:                      # noqa: BLE001 - a check may fail any way it likes
        print(f"  FAILED  {name}")
        print(f"          {type(exc).__name__}: {exc}")
        FAILED += 1
    else:
        print(f"  ok      {name}")
        PASSED += 1


def same(actual, expected, what: str) -> None:
    if actual != expected:
        raise AssertionError(f"{what}: got {actual!r}, expected {expected!r}")


def truthy(value, what: str) -> None:
    if not value:
        raise AssertionError(what)


def falsy(value, what: str) -> None:
    if value:
        raise AssertionError(what)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the OnlySign engine against itself.")
    parser.add_argument("--keep", action="store_true", help="keep the scratch directory")
    parser.add_argument("--sample", default="", help="a signed PE to strip and re-sign")
    args = parser.parse_args()

    scratch = Path(tempfile.mkdtemp(prefix="onlysign-selftest-"))
    print("OnlySign engine self-test")
    print(f"  scratch : {scratch}")
    print()

    # --- the bridge to Windows ------------------------------------------------ #
    print("powerShell bridge")

    def value_round_trip():
        same(ps.one("1 + 1"), 2, "a value returned from PowerShell")

    def non_ascii_path_round_trip():
        # The claim: a script carrying a non-ASCII path cannot be misread, because the script is
        # never a file. If this starts failing, something has begun writing scripts to disk again.
        target = scratch / "\u6d4b\u8bd5 \u6587\u4ef6.bin"
        target.write_bytes(b"1234567")
        size = ps.one("(Get-Item -LiteralPath " + ps.literal(str(target)) + ").Length")
        same(size, 7, "the size of a file whose name is not ASCII")

    def module_path_is_this_edition():
        # Windows PowerShell rebuilds part of this variable at startup, so it is not literally what
        # was handed over. The invariant that matters is narrower and is the one that decides
        # whether the tool works: no OTHER PowerShell edition's module directory may sit in the
        # list, because the first directory holding a module wins, and a version 7 directory holds
        # a version 7 Microsoft.PowerShell.Security that version 5.1 cannot load.
        seen = ps.one("$env:PSModulePath")
        parts = [part for part in str(seen).split(";") if part]
        if "WindowsPowerShell" in ps.POWERSHELL:
            truthy(ps.OWN_MODULES in parts, f"this edition's module directory is not in [{seen}]")
            foreign = [part for part in parts if "\\7\\Modules" in part or "/7/Modules" in part]
            same(foreign, [], "module directories belonging to another PowerShell edition")
        else:
            # The other way round for PowerShell 7: its default path deliberately includes the Windows
            # PowerShell directories, and that is where it finds the modules it does not ship.
            truthy(any("WindowsPowerShell" in part for part in parts),
                   f"PowerShell 7 cannot see the Windows PowerShell modules: [{seen}]")

    def the_command_exists():
        # The whole tool rests on one command. Asking for it is the direct test, and it is the thing
        # that disappears -- with an error naming Get-FileHash, or nothing at all -- when the search
        # path above is wrong.
        name = ps.one("(Get-Command Set-AuthenticodeSignature -ErrorAction Stop).Name")
        same(name, "Set-AuthenticodeSignature", "the command this tool depends on")

    check("a value survives the round trip", value_round_trip)
    check("a path that is not ASCII survives the round trip", non_ascii_path_round_trip)
    check("no other PowerShell edition can shadow this one's modules", module_path_is_this_edition)
    check("the signing command is available to the child", the_command_exists)

    # --- the ledger ----------------------------------------------------------- #
    print()
    print("the ledger")

    def known_vector():
        target = scratch / "abc.txt"
        target.write_bytes(b"abc")
        same(ledger.hash_file(target),
             "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD",
             "sha256(\"abc\")")

    def encoding_round_trip():
        # A note whose last character is one whose tail byte pairs with a closing quote under code
        # page 936 -- the exact shape that made a whole record unreadable when the file was read
        # with the machine's ANSI code page.
        path = scratch / "encoding.ndjson"
        note = "\u7f16\u7801\u5f80\u8fd4 \u5668"
        ledger.append(path, {"t": "x", "name": "n", "note": note})
        raw = path.read_bytes()
        falsy(raw.startswith(b"\xef\xbb\xbf"), "the ledger must be written without a BOM")
        back = ledger.read(path)
        same(back.broken, 0, "lines that did not parse")
        same(back.records[0]["note"], note, "the note read back")

    def sequential_chain():
        path = scratch / "chain.ndjson"
        for index in range(5):
            ledger.append(path, {"t": str(index), "name": f"n{index}"})
        loaded = ledger.read(path)
        walked = ledger.chain(loaded)
        same(len(loaded), 5, "records")
        same(walked["broken_at"], [], "breaks in the chain")
        same(walked["chained"], 5, "chained records")

    def concurrent_chain():
        # The regression test for the fork: separate processes appending at the same moment, with
        # nothing coordinating them beyond the lock the append takes for itself.
        path = scratch / "concurrent.ndjson"
        code = (
            "import sys\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "from onlysign.engine import ledger\n"
            f"ledger.append({str(path)!r}, {{'t': 'x', 'name': 'worker'}})\n"
        )
        workers = [subprocess.Popen([sys.executable, "-c", code],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                   for _ in range(6)]
        for worker in workers:
            _out, err = worker.communicate(timeout=120)
            if worker.returncode != 0:
                raise AssertionError(f"an appending process failed: {err.decode('utf-8', 'replace')[:300]}")
        loaded = ledger.read(path)
        walked = ledger.chain(loaded)
        same(len(loaded), 6, "records")
        same(walked["broken_at"], [], "breaks in the chain")

    def edited_line_is_a_break():
        path = scratch / "tamper.ndjson"
        for index in range(3):
            ledger.append(path, {"t": str(index), "name": f"n{index}"})
        lines = path.read_text(encoding="utf-8").split("\n")
        lines[1] = lines[1].replace('"n1"', '"n1-edited"')
        path.write_text("\n".join(lines), encoding="utf-8")
        walked = ledger.chain(ledger.read(path))
        same(len(walked["broken_at"]), 1, "breaks after editing the second line")

    check("sha256 agrees with the published test vector", known_vector)
    check("a non-ASCII note survives the ledger", encoding_round_trip)
    check("appends in a row chain cleanly", sequential_chain)
    check("appends from six processes at once still chain cleanly", concurrent_chain)
    check("an edited line is reported as a break", edited_line_is_a_break)

    # --- what a file is ------------------------------------------------------- #
    print()
    print("file identification")

    def identify_and_strip():
        target = scratch / "sample.exe"
        shutil.copy2(sample_source(args.sample), target)
        same(pe.identify(target), pe.KIND_PE, "the sample's kind")
        truthy(pe.signable(pe.KIND_PE), "a PE image is something Authenticode signs")
        removed = pe.strip_signature(target)
        truthy(removed > 0, "the sample had an embedded signature to remove")
        same(pe.strip_signature(target), 0, "a second removal finds nothing to remove")

    def unknown_kinds():
        target = scratch / "notes.txt"
        target.write_text("not a PE file", encoding="utf-8")
        same(pe.identify(target), pe.KIND_UNKNOWN, "the kind of a text file")
        falsy(pe.signable(pe.KIND_UNKNOWN), "a text file is not signed by Authenticode")

    def a_stale_certificate_table_entry_is_refused():
        # The entry is a number the file writes about itself, and a packer that appends to an
        # already-signed image was measured leaving it pointing at the offset the base image had --
        # which lands inside section data. Everything from that offset to the end is what stripping
        # drops, so acting on the number deletes bytes the entry never claimed. Measured on the old
        # code: 19296 bytes removed, 11696 of them the image's own data, and the file still
        # identified as a PE afterwards, so nothing downstream would have noticed.
        import struct
        target = scratch / "stale-entry.exe"
        shutil.copy2(sample_source(args.sample), target)
        truthy(pe.pe_certificate_table(target) is not None, "the sample carries no signature to desync")
        size_before = os.path.getsize(target)

        data = bytearray(Path(target).read_bytes())
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        magic = struct.unpack_from("<H", data, pe_offset + 24)[0]
        entry = pe_offset + 24 + (96 if magic == 0x10B else 112) + 4 * 8
        offset, claimed = struct.unpack_from("<II", data, entry)
        struct.pack_into("<I", data, entry, max(0, offset - claimed - 4096))
        Path(target).write_bytes(bytes(data))
        fixture = ledger.hash_file(target)

        try:
            pe.strip_signature(target)
        except ValueError as exc:
            truthy("WIN_CERTIFICATE" in str(exc), f"refused, but not for the reason: {exc}")
        else:
            raise AssertionError("a stale certificate table entry was acted on rather than refused")
        same(ledger.hash_file(target), fixture, "the bytes after the refusal -- it must change nothing")
        same(os.path.getsize(target), size_before, "the size after the refusal")

    def an_entry_naming_an_empty_table_is_cleared():
        # The neighbouring case, and it needs the opposite answer. `postject` copies a signed base image
        # and appends to it without updating the directory entry, so the entry ends up naming an offset
        # whose eight bytes read as a WIN_CERTIFICATE of length zero -- measured on a released Electron
        # build: entry offset 93564416 / length 15688, and dwLength = 0 at that offset.
        #
        # A file in that state cannot be signed at all: the signature attaches and then no timestamp
        # authority can be reached for it (measured: 93 MB failed three times while a small file signed
        # in the same minute). Clearing the entry is the repair, and it is safe where truncating is not
        # -- no bytes are dropped, so there is no offset that could be wrong about where data ends. On
        # the released launcher the repair changed exactly eight bytes and the file then signed.
        #
        # The fixture is the released file's malformation rather than a real signature: an entry naming a
        # run of zeros. Enough to exercise the branch, and it says so rather than pretending.
        import struct
        target = scratch / "empty-table-entry.exe"
        shutil.copy2(sample_source(args.sample), target)
        pe.strip_signature(target)                     # start from a file with no signature at all
        falsy(pe.pe_certificate_table(target) is not None, "the strip left no certificate table")

        data = bytearray(Path(target).read_bytes())
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        magic = struct.unpack_from("<H", data, pe_offset + 24)[0]
        entry = pe_offset + 24 + (96 if magic == 0x10B else 112) + 4 * 8
        where = len(data) - 65536                      # inside the file, in the appended slack
        data[where:where + 8] = bytes(8)               # dwLength = 0: a table that holds nothing
        struct.pack_into("<II", data, entry, where, 15688)
        Path(target).write_bytes(bytes(data))

        # It must be recognised as the empty-table case first, which is the decision the repair turns on.
        truthy(pe.pe_certificate_table(target) is not None, "the synthetic entry is seen at all")
        falsy(pe._looks_like_certificate_table(Path(target).read_bytes(), where),
              "an empty table is not mistaken for a real one")
        truthy(pe._entry_claims_no_certificate(Path(target).read_bytes(), where),
               "an entry whose header says length 0 is recognised as naming no certificate")

        size_before = os.path.getsize(target)
        removed = pe.strip_signature(target)
        same(removed, 0, "the repair drops no bytes")
        same(os.path.getsize(target), size_before, "the file is the same size afterwards")
        falsy(pe.pe_certificate_table(target) is not None, "the entry is clear afterwards")

    check("a PE image is identified and its signature can be removed", identify_and_strip)
    check("a stale certificate table entry is refused", a_stale_certificate_table_entry_is_refused)
    check("an entry naming an empty table is cleared instead", an_entry_naming_an_empty_table_is_cleared)
    check("something that is not an artifact is not called one", unknown_kinds)

    # --- certificates --------------------------------------------------------- #
    print()
    print("certificates")

    subject = "O=OnlySign Self Test (throwaway), CN=OnlySign Self Test"
    pfx = scratch / "throwaway.pfx"
    cer = scratch / "throwaway.cer"
    throwaway: certs.Certificate | None = None

    def make_certificate():
        nonlocal throwaway
        throwaway = certs.create_self_signed(subject, years=1, password="selftest-only",
                                             pfx_path=str(pfx), cer_path=str(cer))
        same(throwaway.subject, subject, "the subject of the new certificate")
        truthy(pfx.is_file() and cer.is_file(), "both halves were written out")
        listed = {c.thumbprint: c for c in certs.list_certificates()}
        truthy(throwaway.thumbprint in listed, "the new certificate is not in the store")
        truthy(listed[throwaway.thumbprint].permits_code_signing,
               "a certificate made for code signing must permit code signing")

    def hardened_key():
        script = (
            "$acl = Get-Acl -LiteralPath " + ps.literal(str(pfx)) + "\n"
            "$names = @($acl.Access | ForEach-Object { $_.IdentityReference.Value })\n"
            "[pscustomobject]@{ count = $names.Count; names = $names }"
        )
        info = ps.one(script)
        truthy(int(info["count"]) >= 1, "the private key's access list is empty")
        joined = " ".join(str(n) for n in info["names"])
        for unwanted in ("Authenticated Users", "\\Users", "Everyone"):
            falsy(unwanted in joined, f"the private key is still open to {unwanted!r}")

    check("a self-signed certificate can be made and is found again", make_certificate)
    check("the private key is not left open to everyone", hardened_key)

    # --- signing -------------------------------------------------------------- #
    print()
    print("signing")

    sample = scratch / "sign-me.exe"
    signed_result: signer.SignResult | None = None

    def only_the_authority_failed(result) -> bool:
        """True when the one thing that went wrong was that no timestamp authority supplied one.

        This is the distinction three checks below turn on, and it is drawn narrowly on purpose. A
        timestamp authority is the only part of this toolchain that is not on this machine, so "the
        authority did not answer" is a statement about the network rather than about the tool. What
        the tool does when that happens is checked without any network at all, by
        `a timestamp failure leaves the file untouched and unsigned` further down.

        It does not cover everything, and must not: the file has to have been rolled back exactly,
        and the failure has to be one the tool attributed to the authority. A signature by the wrong
        certificate, a file that could not be put back, or any other error stays a failure here.
        """
        if result.ok:
            return False
        blamed_the_authority = ("produced a signature without a timestamp" in result.error
                                or "no timestamp was obtained" in result.error)
        return blamed_the_authority and result.restored is True

    def prepare():
        shutil.copy2(sample_source(args.sample), sample)
        if not pe.strip_signature(sample):
            raise AssertionError("the sample carries no embedded signature to remove")
        falsy(signer.carries_own_signature(sample),
              "the stripped sample still carries a signature of its own")

    def sign_once():
        nonlocal signed_result
        signed_result = signer.sign_file(sample, thumbprint=throwaway.thumbprint)
        if only_the_authority_failed(signed_result):
            raise NotTested(f"no authority supplied a timestamp on this run, and the file was put "
                            f"back: {signed_result.error}")
        truthy(signed_result.ok, f"signing did not succeed: {signed_result.error or signed_result.skipped}")
        truthy(signed_result.signature.timestamped, "the signature carries no timestamp")
        truthy(signed_result.signature.matches(throwaway.thumbprint), "the signer is not the chosen certificate")
        # Which authority answered is a fact about the network, so the check is the property the
        # tool is responsible for: the timestamp came from one of the authorities it was given.
        # Asserting the first one specifically made a flaky first authority look like a defect.
        truthy(signed_result.timestamp_authority in signer.DEFAULT_TIMESTAMP_AUTHORITIES,
               f"the timestamp came from {signed_result.timestamp_authority!r}, which is not one of "
               f"the authorities the tool was given")
        truthy(signed_result.after_hash != signed_result.before_hash,
               "signing changed nothing, so there is no signature in the file")

    def refuse_second_signature():
        # Stated as a precondition rather than assumed: this check needs a signed file, and the
        # signing above can come back without one for a reason that is not this check's business.
        # Left implicit, a missing precondition was reported as "signing an already signed file was
        # allowed" -- which reads as a hole in the rule and is nothing of the sort.
        if not signer.carries_own_signature(sample):
            raise NotTested("there is no signed file to refuse a second signature on, because the "
                            "signing above did not leave one")
        again = signer.sign_file(sample, thumbprint=throwaway.thumbprint)
        falsy(again.ok, "signing an already signed file was allowed")
        truthy("already carries a signature" in again.skipped,
               f"the refusal does not say why: {again.skipped!r}")

    def record_shape():
        if signed_result is None or not signed_result.ok:
            raise NotTested("no successful signing happened, so there is no record to describe")
        record = signed_result.to_record(note="self test")
        for field in ("t", "file", "name", "size", "sha256_signed", "sha256_unsigned",
                      "signer", "thumbprint", "timestamped", "tsa", "note"):
            truthy(field in record, f"the record is missing {field!r}")
        same(record["sha256_signed"], signed_result.after_hash, "the recorded signed hash")
        same(record["sha256_unsigned"], signed_result.before_hash, "the recorded unsigned hash")

    def timestamp_failure_leaves_nothing_behind():
        # The behaviour this rests on was measured before it was relied on: when no authority can be
        # reached, the file must be left exactly as it was rather than carrying a signature that
        # stops verifying when the certificate expires.
        target = scratch / "no-timestamp.exe"
        shutil.copy2(sample_source(args.sample), target)
        pe.strip_signature(target)
        before = ledger.hash_file(target)
        result = signer.sign_file(target, thumbprint=throwaway.thumbprint,
                                  timestamp_authorities=[UNREACHABLE_AUTHORITY],
                                  allow_untimestamped=False)
        falsy(result.ok, "signing with no reachable timestamp authority was reported as success")
        same(ledger.hash_file(target), before, "the file after a failed timestamp")
        falsy(signer.carries_own_signature(target),
              "a timestamp failure left a signature behind, which is the state this test exists to prevent")

    def pinning_line():
        # The end-to-end version of this needs two certificates chosen between; the rule itself is
        # checkable directly, and the branch that enforces it is one comparison away.
        signature = signer.OwnSignature(present=True, thumbprint="AA" * 20)
        truthy(signature.matches("aa" * 20), "a thumbprint in the other case")
        truthy(not signature.matches("BB" * 20), "a different thumbprint must not match")
        truthy(not signer.OwnSignature().matches("AA" * 20), "an absent signer must not match anything")

    def an_authority_without_a_timestamp_does_not_end_the_list():
        # Checked directly rather than end to end, for the same reason as the line above: the state
        # that matters -- an authority that answers but leaves a signature with no timestamp on it --
        # could not be arranged here. A refused connection and a refusal in the timestamp protocol
        # both end the attempt before anything is written, so the only real occurrence was a flaky
        # authority seen once in 125 runs. What the loop does next is a function of the signature and
        # nothing else, so the signature is what gets checked -- including the middle case, which
        # used to stop the loop with authorities still untried.
        stamped = signer.OwnSignature(present=True, thumbprint="AA" * 20, timestamped=True)
        unstamped = signer.OwnSignature(present=True, thumbprint="AA" * 20, timestamped=False)
        same(signer.attempt_outcome(stamped), signer.STAMPED, "a timestamped signature")
        same(signer.attempt_outcome(unstamped), signer.TRY_THE_NEXT,
             "a signature with no timestamp did not pass to the next authority")
        same(signer.attempt_outcome(signer.OwnSignature()), signer.TRY_THE_NEXT,
             "an attempt that left no signature at all")

    check("the sample starts out unsigned", prepare)
    check("signing produces a timestamped signature by the chosen certificate", sign_once)
    check("the same file is refused a second signature", refuse_second_signature)
    check("the record has the shape the ledger expects", record_shape)
    check("a timestamp failure leaves the file untouched and unsigned",
          timestamp_failure_leaves_nothing_behind)
    check("the signer is compared by thumbprint", pinning_line)
    check("an authority that gives no timestamp does not end the list",
          an_authority_without_a_timestamp_does_not_end_the_list)

    # --- discovery and the audit ---------------------------------------------- #
    print()
    print("discovery and the audit")

    project = scratch / "project"
    (project / "dist").mkdir(parents=True)
    (project / "not-built").mkdir()
    (project / "package.json").write_text(
        json.dumps({"build": {"directories": {"output": "not-built"}}}), encoding="utf-8")
    shutil.copy2(sample_source(args.sample), project / "dist" / "thing.exe")
    pe.strip_signature(project / "dist" / "thing.exe")
    (project / "dist" / "readme.txt").write_text("not an artifact", encoding="utf-8")

    def discovery_finds_it_and_says_why():
        found = discover.scan(str(project))
        names = {os.path.basename(candidate.path) for candidate in found.candidates}
        truthy("thing.exe" in names, f"the artifact in dist/ was not proposed at all: {names}")
        candidate = [c for c in found.candidates if os.path.basename(c.path) == "thing.exe"][0]
        truthy(any("dist" in reason for reason in candidate.reasons),
               f"the reason does not name the directory it was found in: {candidate.reasons}")
        truthy(all(pe.signable(c.kind) for c in found.candidates),
               "something that is not an artifact was proposed")

    def discovery_says_why_a_declared_output_is_empty():
        found = discover.scan(str(project))
        truthy(any("not-built" in note for note in found.notes),
               f"nothing was said about the declared but empty output: {found.notes}")

    def discovery_follows_a_declared_directory():
        declared = project / "not-built"
        shutil.copy2(sample_source(args.sample), declared / "built.exe")
        pe.strip_signature(declared / "built.exe")
        found = discover.scan(str(project))
        candidate = [c for c in found.candidates if os.path.basename(c.path) == "built.exe"]
        truthy(candidate, "an artifact in a directory the project declares was not proposed")
        truthy(any("package.json" in reason for reason in candidate[0].reasons),
               f"the reason does not name the file that declared it: {candidate[0].reasons}")

    def audit_separates_the_two_kinds_of_news():
        ledger_path = scratch / "audit.ndjson"
        stripped = scratch / "stripped.exe"
        absent = scratch / "absent.exe"
        shutil.copy2(sample_source(args.sample), stripped)
        pe.strip_signature(stripped)
        # The unchanged case needs a file that is genuinely signed, so it reuses the one the signing
        # section produced. Recording a stripped file's hash as "as signed" would be a record that
        # cannot be true, and the audit is entitled to say so.
        ledger.append(ledger_path, {"t": "2026-01-01T00:00:00Z", "file": str(sample),
                                    "name": sample.name,
                                    "sha256_signed": ledger.hash_file(sample),
                                    "sha256_unsigned": "0" * 64,
                                    "thumbprint": throwaway.thumbprint})
        ledger.append(ledger_path, {"t": "2026-01-02T00:00:00Z", "file": str(stripped),
                                    "name": "stripped.exe", "sha256_signed": "0" * 64,
                                    "sha256_unsigned": ledger.hash_file(stripped)})
        ledger.append(ledger_path, {"t": "2026-01-03T00:00:00Z", "file": str(absent),
                                    "name": "absent.exe", "sha256_signed": "0" * 64,
                                    "sha256_unsigned": "0" * 64})
        report = audit.audit(ledger_path)
        verdicts = {finding.name: finding.verdict for finding in report.findings}
        same(verdicts[sample.name], audit.UNCHANGED, "a signed file that matches its record")
        same(verdicts["stripped.exe"], audit.NOW_UNSIGNED, "a file whose signature was removed")
        same(verdicts["absent.exe"], audit.GONE, "a record whose file is not there")
        # Only the stripped file should be asking for attention: an artifact that no longer carries
        # its signature is the thing this whole record exists to notice. A file that was moved is
        # not a problem, which is why "gone" is reported without calling anyone to action.
        attention = sorted(finding.name for finding in report.needing_attention())
        same(attention, ["stripped.exe"], "which findings ask for attention")
        truthy("0 changed by something this ledger has no record of" in audit.summarise(report),
               "the summary does not separate the routine cases from the alarming one")

    def a_signer_disagreement_is_not_reported_as_a_change():
        # The bytes on disk are exactly the ones that were signed, so nothing was modified -- and the
        # record names a different certificate. That used to be reported as `changed`, under a summary
        # line reading "changed by something this ledger has no record of": an accusation about the
        # bytes, on a file whose bytes are on record, and a non-zero exit code for a pipeline. The
        # reachable cause is an answer that came from somewhere other than the file, and for an MSI
        # that is what happens whenever the package's own stream cannot be read.
        if not signer.carries_own_signature(sample):
            raise NotTested("there is no signed file to disagree about, because the signing above "
                            "did not leave one")
        path = scratch / "signer-mismatch.ndjson"
        ledger.append(path, {"t": "2026-01-01T00:00:00Z", "file": str(sample), "name": "sign-me.exe",
                             "sha256_signed": ledger.hash_file(sample), "sha256_unsigned": "0" * 64,
                             "thumbprint": "AA" * 20})
        report = audit.audit(path)
        finding = report.findings[0]
        same(finding.verdict, audit.SIGNER_DIFFERS, "the verdict when the signer does not agree")
        truthy("the bytes are the ones on record" in finding.detail,
               f"the detail does not say the bytes are unchanged: {finding.detail!r}")
        summary = audit.summarise(report)
        truthy("0 changed by something this ledger has no record of" in summary,
               f"the summary blames the bytes for a signer disagreement: {summary}")
        truthy("1 whose bytes are on record but whose signer is not" in summary,
               f"the summary does not count it: {summary}")
        # Still worth looking at, because the signer is not the one on record -- but for its own
        # reason and under its own name, which is the whole point of giving it its own verdict.
        same([f.name for f in report.needing_attention()], ["sign-me.exe"], "what asks for attention")

    def execute_refuses_to_pretend():
        plan = workflow.Plan(paths=[str(project / "dist" / "thing.exe")],
                             thumbprint=throwaway.thumbprint)
        try:
            workflow.execute(plan, dry_run=True)
        except ValueError:
            return
        raise AssertionError("execute() accepted dry_run instead of sending the caller to preview()")

    def preview_says_what_would_happen():
        plan = workflow.Plan(paths=[str(project / "dist" / "thing.exe")],
                             thumbprint=throwaway.thumbprint)
        lines = workflow.preview(plan)
        truthy(any("would sign" in line for line in lines),
               f"the preview does not say what it would do: {lines}")
        truthy(any("ledger" in line for line in lines),
               "the preview does not say where the record goes")

    check("an artifact is found and the reason is given", discovery_finds_it_and_says_why)
    check("a declared output with nothing in it is explained",
          discovery_says_why_a_declared_output_is_empty)
    check("a directory the project declares is followed", discovery_follows_a_declared_directory)
    check("a signer disagreement is not reported as a change",
          a_signer_disagreement_is_not_reported_as_a_change)
    check("the audit tells the routine cases from the alarming one",
          audit_separates_the_two_kinds_of_news)
    check("a dry run cannot be mistaken for a real one", execute_refuses_to_pretend)
    check("the preview says what would happen", preview_says_what_would_happen)

    # --- the gate that travels with a package --------------------------------- #
    print()
    print("the gate")

    def gate_refuses_to_vouch_for_an_unsigned_package():
        unsigned = scratch / "unsigned-gate.exe"
        shutil.copy2(sample_source(args.sample), unsigned)
        pe.strip_signature(unsigned)
        ready, lines = gate.check(str(unsigned))
        falsy(ready, f"an unsigned package passed the gate's own check: {lines}")

    def gate_pins_the_signer():
        ready, lines = gate.check(str(sample), thumbprint=throwaway.thumbprint)
        truthy(ready, f"a properly signed package did not pass: {lines}")
        ready, lines = gate.check(str(sample), thumbprint="AA" * 20)
        falsy(ready, "a package signed by a different identity passed the gate")

    def gate_files_are_ascii_where_a_script_must_be():
        written = gate.emit(str(sample), thumbprint=throwaway.thumbprint)
        paths = written.paths()
        for key in ("script", "command"):
            raw = open(paths[key], "rb").read()
            truthy(all(byte < 128 for byte in raw),
                   f"{os.path.basename(paths[key])} is not pure ASCII, which is how a PowerShell "
                   f"script gets misread on a machine using another code page")
        same(open(paths["target"], encoding="utf-8").read().strip(), os.path.basename(str(sample)),
             "the name the gate will install")
        truthy(open(paths["notice"], encoding="utf-8").read().strip(), "the notice came out empty")

    def _polluted_module_path() -> dict:
        """An environment that breaks PowerShell 5.1's own modules, if this machine can produce one.

        PowerShell 7 puts its module directories at the front of PSModulePath, and the older
        PowerShell then loads version 7's binary modules, fails, and loses Get-AuthenticodeSignature
        entirely. The gate runs in whatever environment a stranger has, so it is handed the worst
        one here rather than the tidy one this process happens to have.
        """
        environment = dict(os.environ)
        polluted = [part for part in environment.get("PSModulePath", "").split(os.pathsep)
                    if part and "powershell" in part.lower() and os.sep + "7" + os.sep in part.lower()]
        if polluted:
            environment["PSModulePath"] = os.pathsep.join(
                polluted + [environment.get("PSModulePath", "")])
        return environment

    def gate_asks_and_respects_no():
        # Run the script the way a person would, with an answer piped in. Declining must show the
        # notice and must not start anything.
        #
        # The notice is supplied here rather than taken from whatever file the checkout happens to
        # carry. A test that reads the repository's own notice passes or fails according to whose
        # notice is installed, which is a property of the person running it and not of the code.
        script = gate.emit(str(sample), thumbprint=throwaway.thumbprint,
                           notice=GATE_TEST_NOTICE).paths()["script"]
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script],
            input=b"n\n", capture_output=True, env=_polluted_module_path(), timeout=300)
        out = proc.stdout.decode("utf-8", "replace")
        if not out:
            raise AssertionError("the gate produced nothing at all; its error was: "
                                 + proc.stderr.decode("utf-8", "replace")[:300])
        truthy(GATE_NOTICE_MARKER in out, f"the notice was not shown: {out[:300]}")
        truthy("\u2588" in out or "\u2580" in out, "the mark in the notice did not survive the trip")
        truthy("To proceed with installation? (Y/N)" in out, "the question was not asked")
        truthy("cannot be opened from this side" in out, "declining did not stop the installation")
        same(proc.returncode, 0, "the exit code after declining")

    def gate_says_which_signature_it_found():
        # Proof that the checks actually ran, rather than that the script merely did not crash: the
        # signer's thumbprint in the output can only come from reading the file's own signature.
        script = gate.emit(str(sample), thumbprint=throwaway.thumbprint,
                           notice=GATE_TEST_NOTICE).paths()["script"]
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script],
            input=b"n\n", capture_output=True, env=_polluted_module_path(), timeout=300)
        out = proc.stdout.decode("utf-8", "replace")
        truthy(throwaway.thumbprint.upper() in out.upper(),
               f"the gate did not report the signer it found: {out[:400]}")
        truthy(os.path.basename(str(sample)) in out, "the gate did not name the package")
        truthy("stamped" in out, "the gate did not say whether the signature carries a timestamp")

    def gate_refuses_a_package_that_does_not_match():
        # The whole point: a package that claims the identity without carrying it must not get as
        # far as being offered for installation.
        directory = scratch / "gate-tampered"
        directory.mkdir()
        target = directory / "thing.exe"
        shutil.copy2(sample, target)
        written = gate.emit(str(target), thumbprint="AA" * 20, directory=str(directory),
                            notice=GATE_TEST_NOTICE)
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", written.paths()["script"]],
            input=b"y\n", capture_output=True, env=_polluted_module_path(), timeout=300)
        out = proc.stdout.decode("utf-8", "replace")
        truthy("NOT signed by the identity it claims" in out,
               f"a package signed by the wrong identity was let through: {out[:400]}")
        falsy(GATE_NOTICE_MARKER in out,
              "the notice was printed for a package the gate had just refused")
        same(proc.returncode, 1, "the exit code after refusing")

    check("the gate will not vouch for an unsigned package", gate_refuses_to_vouch_for_an_unsigned_package)
    check("the gate pins the signer", gate_pins_the_signer)
    check("the script is ASCII and the names are not", gate_files_are_ascii_where_a_script_must_be)
    check("the gate asks, and respects a no", gate_asks_and_respects_no)
    check("the gate reports the signature it found", gate_says_which_signature_it_found)
    check("the gate refuses a package signed by someone else", gate_refuses_a_package_that_does_not_match)

    # --- the notice ----------------------------------------------------------- #
    print()
    print("the notice")

    def notice_prefers_a_local_file_and_the_asked_language():
        # The rule, stated once: somebody's own notice beats anything the repository ships, and
        # within that the language that was asked for wins. Tested against a directory of its own so
        # that the answer does not depend on what happens to be installed in this checkout.
        where = scratch / "notice"
        where.mkdir()
        (where / "NOTICE.txt").write_text("shipped, neutral\n", encoding="utf-8")
        (where / "NOTICE.local.txt").write_text("mine, either language\n", encoding="utf-8")
        (where / "NOTICE.local.zh.txt").write_text("我的，中文\n", encoding="utf-8")
        original = notice_module._directories
        notice_module._directories = lambda: [str(where)]
        notice_module._cached.clear()
        try:
            same(notice_module.text("zh").strip(), "我的，中文",
                 "Chinese, from the local file, when Chinese was asked for")
            same(notice_module.text("en").strip(), "mine, either language",
                 "the local file when it has no English one of its own")
            same(notice_module.source("zh"), str(where / "NOTICE.local.zh.txt"), "where it came from")

            (where / "NOTICE.local.zh.txt").unlink()
            notice_module._cached.clear()
            same(notice_module.text("zh").strip(), "mine, either language",
                 "a real notice rather than a shipped placeholder, when the language has no file")
        finally:
            notice_module._directories = original
            notice_module._cached.clear()

    def notice_is_not_shown_to_a_pipe():
        # A banner inside a machine-readable stream is a bug, not friendliness.
        import io
        quiet = io.StringIO()
        notice_module.show(quiet)
        same(quiet.getvalue(), "", "nothing written when stdout is not a terminal")
        notice_module.show(quiet, quiet=True)
        same(quiet.getvalue(), "", "nothing written when silence was asked for")

    check("the notice is chosen by owner first, then by language",
          notice_prefers_a_local_file_and_the_asked_language)
    check("the notice is not printed into a pipe", notice_is_not_shown_to_a_pipe)


    # --- reading a container -------------------------------------------------- #
    print()
    print("a signature inside a container")

    def _tiny_cfb(payload: bytes, claimed_size: int | None = None, sector: int = 512,
                  directory_loop: bool = False) -> bytes:
        """A compound file built by hand, a few KB of it.

        Hand-built on purpose. The first version of this reader was pointed straight at a real signed
        MSI, and a length field it had misread turned into an allocation of tens of gigabytes -- the
        kind of bug a large input finds and a small one does not. A file this size cannot hurt
        anything, and every field in it was written here, so the reader is checked against something
        known rather than against whatever a real package happens to contain.

        Built at more than one sector size because the arithmetic that finds a sector only agrees
        between them when the sector is 512 bytes. A reader tested at 512 alone passed while reading
        every 4096-byte package wrongly -- it took a wrong stride into the middle of the allocation
        table, followed a table that described something else, and reported entries that were never
        in the file. One size would have kept hiding that, so both are built and both are read.
        """
        import struct
        SECTOR = sector
        FREE, END, FAT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD
        header = bytearray(SECTOR)
        header[0:8] = container.CFB_MAGIC
        struct.pack_into("<H", header, 24, 0x003E)
        # Version 4 is the one that uses 4096-byte sectors, and it is also the version whose header
        # states the directory's sector count instead of leaving it to the chain.
        struct.pack_into("<H", header, 26, 0x0004 if SECTOR > 512 else 0x0003)
        struct.pack_into("<H", header, 28, 0xFFFE)
        struct.pack_into("<H", header, 30, SECTOR.bit_length() - 1)
        struct.pack_into("<H", header, 32, 6)
        struct.pack_into("<I", header, 40, 1 if SECTOR > 512 else 0)
        struct.pack_into("<I", header, 44, 1)
        struct.pack_into("<I", header, 48, 0)
        struct.pack_into("<I", header, 56, 4096)
        struct.pack_into("<I", header, 60, END)
        struct.pack_into("<I", header, 68, END)
        struct.pack_into("<I", header, 76, 1)
        for index in range(1, 109):
            struct.pack_into("<I", header, 76 + 4 * index, FREE)

        directory = bytearray(SECTOR)

        def entry(index: int, name: str, kind: int, start: int, size: int) -> None:
            base = index * 128
            raw = name.encode("utf-16-le") + bytes(2)
            directory[base:base + len(raw)] = raw
            struct.pack_into("<H", directory, base + 64, len(raw))
            directory[base + 66] = kind
            struct.pack_into("<I", directory, base + 116, start)
            struct.pack_into("<Q", directory, base + 120, size)

        entry(0, "Root Entry", 5, END, 0)
        entry(1, container.MSI_SIGNATURE_STREAM, 2, 2,
              len(payload) if claimed_size is None else claimed_size)

        count = (len(payload) + SECTOR - 1) // SECTOR
        # The first entry describes sector 0, which holds the directory; the second describes sector
        # 1, which holds this table. A loop here is what a wrong stride looked like from inside the
        # reader: sector 0 pointing back at itself, walked until a byte cap rather than until an end.
        values = [0 if directory_loop else END, FAT]
        values += [2 + i + 1 for i in range(count - 1)] + [END]
        values += [FREE] * (SECTOR // 4 - len(values))
        fat = bytearray(SECTOR)
        for index, value in enumerate(values):
            struct.pack_into("<I", fat, 4 * index, value)
        return bytes(header) + bytes(directory) + bytes(fat) + payload + bytes(SECTOR)

    def container_reads_a_stream_it_was_given():
        payload = bytes(range(256)) * 16
        for sector in (512, 4096):
            parsed = container.CompoundFile(_tiny_cfb(payload, sector=sector))
            same(parsed.sector_size, sector, "the sector size the reader took from the header")
            # Every slot in the directory is an entry, filled or not, and a sector holds one slot
            # per 128 bytes -- so this number is also the check that no more than the declared
            # number of directory sectors was read.
            same(len(parsed.directory()), sector // 128,
                 f"directory entries in a {sector}-byte-sector file")
            blob = parsed.stream(container.MSI_SIGNATURE_STREAM)
            truthy(blob is not None, f"the signature stream was not found at {sector}-byte sectors")
            same(len(blob), len(payload), "the length of the stream that came back")
            truthy(blob == payload, "the bytes are not the ones that went in")
            same(parsed.stream("no such stream"), None, "a stream that is not there")

    def container_does_not_follow_a_chain_that_loops():
        # The shape of the real failure, made small: a directory chain pointing back at its own
        # first sector. A bound on steps does not catch it, because walking to the bound is exactly
        # what a loop does -- the entries beyond the structure parse as entries that were never
        # written, and a 1.2 MB package came back with 64 MB of them.
        payload = bytes(range(256)) * 16
        parsed = container.CompoundFile(_tiny_cfb(payload, directory_loop=True))
        try:
            entries = parsed.directory()
        except container.NotAContainer:
            return
        raise AssertionError(
            f"a directory chain that revisits its own first sector produced {len(entries)} entries"
        )

    def container_does_not_believe_a_claimed_length():
        # The incident, as a test: a length field saying 2^62 must cost nothing. Bounding loop steps
        # is not enough; without a bound on bytes this is where the process dies.
        payload = bytes(range(256)) * 16
        parsed = container.CompoundFile(_tiny_cfb(payload, claimed_size=1 << 62))
        started = time.time()
        blob = parsed.stream(container.MSI_SIGNATURE_STREAM)
        elapsed = time.time() - started
        truthy(elapsed < 5, f"reading a doctored length took {elapsed:.1f}s")
        truthy(blob is None or len(blob) <= len(_tiny_cfb(payload, claimed_size=1 << 62)),
               "a doctored length produced more bytes than the file holds")

    def container_refuses_what_is_not_one():
        try:
            container.CompoundFile(b"not a compound file at all" + bytes(600))
        except container.NotAContainer:
            return
        raise AssertionError("a file that is not a compound file was accepted")

    check("a stream is read out of a compound file at either sector size",
          container_reads_a_stream_it_was_given)
    check("a claimed length is not believed", container_does_not_believe_a_claimed_length)
    check("a directory chain that loops is refused", container_does_not_follow_a_chain_that_loops)
    check("something that is not a container is refused", container_refuses_what_is_not_one)

    def overwriting_peels_the_signature_off_first():
        # The rule that used to be absolute: a file is never signed twice, because an appended
        # signature makes the record's "before signing" hash describe the previous signature's
        # output -- and that field is the one that says what the build was. Overwriting is allowed
        # now, and what makes it sound is that the old signature is removed before anything is
        # measured. This check is the removal itself, which is the half that needs neither a
        # certificate nor an authority.
        #
        # The two formats peel differently and that difference is the point: a PE signature is a
        # table appended after everything else, so removing it shortens the file; an MSI signature is
        # a stream inside a compound file, so removing it clears a directory entry and the length of
        # the file does not change at all.
        signed = scratch / "peel-me.exe"
        shutil.copy2(sample_source(args.sample), signed)
        truthy(signer.carries_own_signature(signed), "the sample carries no signature to peel")
        size_before = os.path.getsize(signed)
        peeled, detail = signer.peel_signature(signed, pe.KIND_PE)
        truthy(peeled, f"the PE's signature was not removed: {detail}")
        falsy(signer.carries_own_signature(signed),
              "the file still reports a signature after its signature was peeled")
        truthy(os.path.getsize(signed) < size_before,
               "peeling a PE has to shorten it -- its signature sits after everything else")

        # A package, built here rather than found, so what is peeled is known byte for byte.
        package = scratch / "peel-me.msi"
        payload = bytes(range(256)) * 16
        package.write_bytes(_tiny_cfb(payload))
        before_cfb = container.CompoundFile(package.read_bytes())
        truthy(before_cfb.stream(container.MSI_SIGNATURE_STREAM) is not None,
               "the fixture does not carry a signature stream to peel")
        size_before = os.path.getsize(package)
        peeled, detail = signer.peel_signature(package, pe.KIND_MSI)
        truthy(peeled, f"the package's signature was not removed: {detail}")
        same(os.path.getsize(package), size_before,
             "clearing a package's signature stream drops no bytes -- there is no table to truncate")
        after_cfb = container.CompoundFile(package.read_bytes())
        same(after_cfb.stream(container.MSI_SIGNATURE_STREAM), None,
             "the signature stream after its entry was cleared")
        same(len(after_cfb.directory()), len(before_cfb.directory()),
             "directory entries after clearing -- the entry stays, it just names nothing now")

        # And a format whose signature this tool cannot reach says so instead of reporting success.
        cabinet = scratch / "peel-me.cab"
        cabinet.write_bytes(b"MSCF" + bytes(700))
        peeled, detail = signer.peel_signature(cabinet, pe.KIND_CAB)
        falsy(peeled, f"a cabinet was reported as peeled: {detail}")
        truthy("cannot reach" in detail, f"the refusal does not say why: {detail!r}")

    check("overwriting peels the old signature off before signing",
          overwriting_peels_the_signature_off_first)

    def the_ranges_are_the_bytes_the_format_path_produces():
        # Describing a signature as ranges is worth having only if those ranges name the same bytes
        # the format path reads, so this compares the two rather than trusting either one.
        #
        # The assertion that carries the design is the range count. A PE's signature is one range at
        # the end of the file; a package's is several ranges inside it, because it is a stream laid
        # out in sectors. A layer that assumed one range would work on every PE and on no package,
        # which is exactly the shape of mistake this abstraction exists to keep out -- and it is
        # invisible from a PE alone, which is why both are asked here.
        from onlysign.engine import slot as slot_module

        signed_pe = scratch / "slot-pe.exe"
        shutil.copy2(sample_source(args.sample), signed_pe)
        found = slot_module.locate(signed_pe)
        truthy(found is not None, "a signed PE has no slot")
        same(len(found.payload), 1, "the number of ranges a PE's signature occupies")
        truthy(found.appended, "a PE's signature is appended, so removing it truncates the file")
        same(slot_module.read(signed_pe, found), pe.signature_blob(signed_pe),
             "the bytes the ranges name against the bytes the format path reads")

        package = scratch / "slot-msi.bin"
        package.write_bytes(_tiny_cfb(bytes(range(256)) * 16))
        found = slot_module.locate(package)
        truthy(found is not None, "a package carrying a signature has no slot")
        truthy(len(found.payload) > 1,
               f"a package's signature came back as {len(found.payload)} range(s); it is a stream of "
               f"sectors, so it has to be several -- one range would mean the description had lost "
               f"something a caller needs")
        falsy(found.appended, "a package's signature is inside, so removing it drops no bytes")
        expected = container.CompoundFile(package.read_bytes()).stream(container.MSI_SIGNATURE_STREAM)
        same(slot_module.read(package, found), expected,
             "the bytes the ranges name against the bytes the container reads")

        # Clearing through the ranges has to be the same operation as peeling, size and all.
        size_before = package.stat().st_size
        truthy(slot_module.clear(package, found), "the ranges would not clear the signature")
        same(package.stat().st_size, size_before, "clearing a package's signature by ranges dropped bytes")
        same(slot_module.locate(package), None, "the package still reports a slot after clearing it")
        same(container.CompoundFile(package.read_bytes()).stream(container.MSI_SIGNATURE_STREAM), None,
             "the package still carries a signature stream after clearing it")

    check("the ranges name the bytes the format path produces",
          the_ranges_are_the_bytes_the_format_path_produces)

    # --- a mark in the one place every PC can read ---------------------------- #
    print()
    print("a mark in a boot sector")

    # A test's own names, so what the sector does with a mark is checked without depending on whose
    # name happens to be configured where this runs.
    boot_mark_text = "ONLYSIGN-MARK v1 | (c) TEST-PRIMARY [TEST-SECONDARY] | kind:boot-sector"

    def boot_mark_round_trip():
        sector = bootmark.build(boot_mark_text)
        same(len(sector), bootmark.SECTOR_SIZE, "the size of the sector")
        same(sector[510:512], bootmark.BOOT_SIGNATURE, "what firmware looks for at offset 510")
        # The one thing in here that could be wrong silently. `mov si, imm` is assembled against the
        # length of the code, so an edit to the code that is not reassembled leaves a sector that is
        # perfectly well formed and prints from the wrong address. This check exists because it did
        # catch exactly that: the immediate was read from one byte too late.
        truthy(bootmark.text_offset_matches(),
               "the code does not load its text from where the text begins")
        report = bootmark.read(sector)
        same(report["problems"], [], "what reading the sector back complained about")
        truthy(report["is_sector"], "the sector was not recognised as one")
        truthy(report["our_code"], "the code in the sector is not the code this tool writes")
        truthy(report["carries_mark"], "no mark was found in the sector")
        same(report["text"], boot_mark_text, "the text that came back out of the sector")
        # Refused rather than truncated: a mark that has been quietly shortened still parses as a
        # mark, and would name a party that never agreed to what it now says.
        try:
            bootmark.build("x" * (bootmark.MAX_TEXT_BYTES + 1))
        except bootmark.MarkDoesNotFit:
            pass
        else:
            raise AssertionError("a mark too long for a boot sector was accepted rather than refused")

    def boot_mark_executes():
        try:
            from unicorn import (  # noqa: PLC0415 - the check reports untested without it
                UC_ARCH_X86, UC_HOOK_CODE, UC_HOOK_INSN, UC_HOOK_INTR, UC_MODE_16, Uc,
            )
            from unicorn.x86_const import (  # noqa: PLC0415
                UC_X86_INS_OUT, UC_X86_REG_AX, UC_X86_REG_CS, UC_X86_REG_IP,
            )
        except ImportError:
            raise NotTested(
                "unicorn is not installed, so the sector's machine code cannot be executed here; "
                "what the sector is made of is still checked above")
        sector = bootmark.build(boot_mark_text)
        uc = Uc(UC_ARCH_X86, UC_MODE_16)
        uc.mem_map(0x0000, 0x10000)                 # the first 64 KB: real mode's whole world
        uc.mem_write(bootmark.LOAD_ADDRESS, sector)
        uc.reg_write(UC_X86_REG_CS, 0)
        uc.reg_write(UC_X86_REG_IP, bootmark.LOAD_ADDRESS)
        screen: list[str] = []
        serial: list[str] = []
        halted = {"value": False}
        lcr = {"dlab": False}

        def on_interrupt(uc_, intno, _user):
            # Unicorn hands the interrupt to this callback instead of executing it, and by then IP is
            # already past the two-byte `int`. Advancing it here as well steps over the `out dx, al`
            # that follows and lands on the 0xF4 inside a `jmp` -- which halts the CPU after exactly
            # one character. Getting this wrong therefore looks like success, which is why the
            # comparison below is against the whole mark and not against "something was printed".
            if intno == bootmark.BIOS_TELETYPE:
                ax = uc_.reg_read(UC_X86_REG_AX)
                if (ax >> 8) & 0xFF == 0x0E:
                    screen.append(chr(ax & 0xFF))

        def on_out(uc_, port, size, value, _user):
            if port == 0x3FB:                        # line control: bit 7 is the divisor latch
                lcr["dlab"] = bool(value & 0x80)
            elif port == bootmark.COM1 and not lcr["dlab"]:
                # While the divisor latch is on, a write to 0x3F8 is the baud divisor rather than a
                # character. Without this the sector's own setup byte is captured as if printed.
                serial.append(chr(value & 0xFF))

        def on_code(uc_, address, size, _user):
            # Unicorn will not hook HLT as an instruction, so it is recognised by its opcode -- which
            # is the byte the CPU would decode either way.
            if uc_.mem_read(address, 1) == b"\xf4":
                halted["value"] = True
                uc_.emu_stop()

        uc.hook_add(UC_HOOK_INTR, on_interrupt)
        uc.hook_add(UC_HOOK_INSN, on_out, None, 1, 0, UC_X86_INS_OUT)
        uc.hook_add(UC_HOOK_CODE, on_code)
        uc.emu_start(bootmark.LOAD_ADDRESS, 0, count=200000)   # capped, so a bad loop cannot spin
        expected = boot_mark_text + "\r\n"

        def excerpt(value: str) -> str:
            """A capture, shortened for a message. A loop that never reaches its NUL writes padding
            for as long as the cap allows, so the failure of this check used to print a hundred
            thousand NULs into the transcript -- a check that buries the report it is part of."""
            return value if len(value) <= 160 else value[:160] + f"... [{len(value)} characters]"

        for path, captured in (("COM1", "".join(serial)), ("the screen", "".join(screen))):
            if captured != expected:
                raise AssertionError(
                    f"what the sector wrote to {path} is not the mark: got {excerpt(captured)!r}, "
                    f"expected {expected!r}")
        truthy(halted["value"], "the sector never halted, so it is still looping")

    check("a mark fits in a boot sector and reads back", boot_mark_round_trip)
    check("the sector's own code prints the mark and stops", boot_mark_executes)

    # --- the mark, from the command a person types ----------------------------- #
    print()
    print("marking a file that has nowhere to sign")

    # A test's own identity, so what the mark says is checked without depending on whose names
    # happen to be configured where this runs.
    mark_identity = scratch / "mark-identity.json"
    mark_identity.write_text(json.dumps({"primary": "TEST-PRIMARY",
                                         "secondary": ["TEST-SECONDARY"]}), encoding="utf-8")
    mark_work = scratch / "marking"
    mark_work.mkdir()

    def run_cli(*arguments: str) -> tuple[int, str]:
        """Run the command line as a person would, and capture what it says."""
        import io
        import contextlib
        from onlysign import cli
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = cli.main(list(arguments))
        return code, buffer.getvalue()

    def a_zip_carries_the_mark_and_the_digest_guards_it():
        import zipfile
        archive = mark_work / "marked.zip"
        (mark_work / "payload.txt").write_text("something to put in a zip\n", encoding="utf-8")
        with zipfile.ZipFile(archive, "w") as zipped:
            zipped.write(mark_work / "payload.txt", "payload.txt")

        code, said = run_cli("mark", str(archive), "--identity", str(mark_identity), "--year", "2026")
        same(code, 0, f"the mark command's exit code ({said.strip()!r})")
        found = mark.read_zip_mark(str(archive))
        truthy(found.get("marked"), f"no mark was found in the archive: {said!r}")
        same(found.get("holder"), "(c) 2026 TEST-PRIMARY [TEST-SECONDARY]",
             "who the mark names, and with the secondary in brackets")
        same(found.get("kind"), "hash-record", "the kind, which says how strong the mark is")
        # The archive still opens: writing a comment must not damage an archive.
        same(len(zipfile.ZipFile(archive).namelist()), 1, "entries still readable in the archive")

        # And the digest has to guard something, or it is decoration. The comment is inside the file
        # it describes, so what it hashes is the archive without the comment -- which is why this is
        # reproducible at all, and why a change to the archive shows up here and not in the text.
        same(found.get("digest_matches"), True, "the digest against the archive it was taken from")
        with open(archive, "r+b") as handle:
            first = handle.read(1)
            handle.seek(0)
            handle.write(bytes([first[0] ^ 0x01]))
        after = mark.read_zip_mark(str(archive))
        same(after.get("raw"), found.get("raw"), "the mark text after the archive was altered")
        same(after.get("digest_matches"), False,
             "the digest after one byte of the archive was flipped -- it has to notice")
        with open(archive, "r+b") as handle:                     # put it back for the checks below
            handle.seek(0)
            handle.write(first)

    def a_format_that_can_be_signed_is_refused():
        # The boundary decision, as behaviour rather than as a paragraph: a PE has a slot a signature
        # goes in, so marking it would put an unvouched claim beside a vouched one.
        target = mark_work / "signable.exe"
        shutil.copy2(sample_source(args.sample), target)
        pe.strip_signature(target)
        code, said = run_cli("mark", str(target), "--identity", str(mark_identity))
        same(code, 0, f"refusing is not failing ({said.strip()!r})")
        truthy("has a signature slot" in said, f"the refusal does not say why: {said!r}")
        falsy(mark.read_zip_mark(str(target)).get("marked"),
              "something was written into a format that should have been left alone")

    def the_mark_command_writes_a_boot_sector():
        out = mark_work / "sector.bin"
        code, said = run_cli("mark", "--sector", str(out), "--identity", str(mark_identity))
        same(code, 0, f"the sector's exit code ({said.strip()!r})")
        sector = out.read_bytes()
        same(len(sector), bootmark.SECTOR_SIZE, "the size of what it wrote")
        same(sector[510:512], bootmark.BOOT_SIGNATURE, "the boot signature")
        report = bootmark.read(sector)
        same(report["problems"], [], "what reading the sector back complained about")
        truthy(report["text"].startswith(mark.MARK_PREFIX), f"what the sector carries: {report['text']!r}")
        truthy("TEST-PRIMARY" in report["text"], "the mark does not name the configured primary")
        truthy("TEST-SECONDARY" in report["text"], "the secondary mark is missing")

    def a_pc98_medium_has_the_geometry_pc98_has():
        # A PC-98 floppy is not an IBM floppy with a different label: 1024-byte sectors, eight to a
        # track, two heads, seventy-seven tracks -- 1232 sectors, 1,261,568 bytes. Nothing on this
        # machine writes one (`mformat -f 1200` produces the ISO variant, 512-byte sectors and 15 to a
        # track), so `tests/pc98.py` writes the bytes and this reads them back. The image is not
        # committed: a megabyte of zeros is a build product, and what is checked here is the code.
        import struct

        from tests import pc98                                     # noqa: PLC0415 - a sample

        image = pc98.build()
        same(len(image), pc98.TOTAL_SECTORS * pc98.SECTOR, "the size of a PC-98 1.2 MB image")
        same(struct.unpack_from("<H", image, 11)[0], pc98.SECTOR, "bytes per sector in the BPB")
        same(struct.unpack_from("<H", image, 24)[0], pc98.SECTORS_PER_TRACK,
             "sectors per track in the BPB")
        same(struct.unpack_from("<H", image, 26)[0], pc98.HEADS, "head count in the BPB")
        same(image[21], pc98.MEDIA_DESCRIPTOR, "the media descriptor")

        # The FAT has to be big enough for every cluster it claims to describe, and the BPB has to
        # agree with that same layout. A FAT sized from one geometry and a data area placed by
        # another is the failure that looks like a working image until something reads the root
        # directory as cluster data.
        clusters = pc98.TOTAL_SECTORS - pc98.DATA_START
        fat_bytes = pc98.FAT_SECTORS * pc98.SECTOR
        truthy(fat_bytes * 2 // 3 >= clusters + 2,
               f"a {pc98.FAT_SECTORS}-sector FAT cannot describe {clusters} cluster(s)")
        reserved = struct.unpack_from("<H", image, 14)[0]
        fat_count = image[16]
        fat_each = struct.unpack_from("<H", image, 22)[0]
        same(reserved + fat_count * fat_each + pc98.ROOT_SECTORS, pc98.DATA_START,
             "where the data starts, against where the BPB puts it")

        # This image is a filesystem and says so, but it does not pretend to be bootable: the 0x55AA
        # signature is deliberately absent. The distinction matters here because the boot mark this
        # toolchain writes DOES carry that signature, and a medium that carries one without a loader
        # behind it is a medium that looks like something it is not.
        same(image[510:512], b"\x00\x00",
             "the 0x55AA signature, which would claim this sector is bootable")
        same(image[0:3], b"\xeb\x3c\x90", "the jump at the start of the boot record")
        truthy(image[43:54].startswith(b"PC98 MEDIA"), "the volume label")
        same(image[54:62], pc98.FILESYSTEM_TYPE, "the filesystem type field")

        # mtools is asked for an independent opinion when it is here -- it wrote none of these bytes.
        # Its absence is not a reason to report this check untested: the assertions above ARE the
        # check, and they have already run. Reporting untested would drop a working repository below
        # the number its own page advertises, which is the mismatch this file exists to refuse.
        mdir = shutil.which("mdir")
        if mdir:
            written = scratch / "pc98-sample.img"
            written.write_bytes(image)
            shown = subprocess.run([mdir, "-i", str(written), "::"], capture_output=True,
                                   text=True, encoding="utf-8", errors="replace", timeout=60)
            same(shown.returncode, 0,
                 f"what mtools made of the image ({shown.stderr.strip()!r})")
            truthy("ONLYSIGN" in shown.stdout,
                   f"the directory entry mtools read back: {shown.stdout.strip()!r}")

    def a_dos_floppy_boots_and_reads_back_as_a_filesystem_after_it_boots():
        # Two halves, and the point of the check is that this medium is both at once. A disk that
        # boots but carries no BPB is one a DOS machine can start and cannot read: the mark would be
        # visible only while the machine is starting, and everything anyone did with the disk
        # afterwards would be done to a blank surface. The text is written down twice for the same
        # reason it is printed twice elsewhere -- the firmware and the operating system that arrive
        # at different moments cannot see each other's copy.
        import struct

        from onlysign.engine import dosboot                        # noqa: PLC0415 - a sample

        image = dosboot.build_image("ONLYSIGN-MARK v1 | dos")
        same(len(image), dosboot.IMAGE_BYTES, "the size of a 1.44 MB image")

        # The header DOS tools parse, and the geometry the rest of this check walks through.
        same(image[0:3], b"\xEB\x3C\x90", "the jump over the header")
        same(image[3:11], dosboot.OEM_NAME, "the OEM name")
        same(len(dosboot.bpb()), dosboot.CODE_OFFSET - 11, "the size of the BPB")
        same(struct.unpack_from("<H", image, 11)[0], dosboot.SECTOR, "bytes per sector")
        same(struct.unpack_from("<H", image, 19)[0], dosboot.TOTAL_SECTORS, "total sectors")
        same(image[21], dosboot.MEDIA_DESCRIPTOR, "the media descriptor")
        same(struct.unpack_from("<H", image, 22)[0], dosboot.SECTORS_PER_FAT, "sectors per FAT")
        same(struct.unpack_from("<H", image, 24)[0], dosboot.SECTORS_PER_TRACK, "sectors a track")
        same(struct.unpack_from("<H", image, 26)[0], dosboot.HEADS, "head count")

        # The one position-dependent constant in the code. `bootmark` puts the text right after the
        # code at offset 0; this layout puts both behind the header, so the immediate has to name
        # the moved address. A sector whose `si` still pointed at the bare layout would run and
        # print the wrong bytes, which reads as working firmware and is worse than one that stops.
        same(struct.unpack_from("<H", image, dosboot.TEXT_IMMEDIATE_AT)[0],
             0x7C00 + dosboot.TEXT_OFFSET, "the address the code prints from")

        # Both FATs, identical, with the two reserved entries a reader treats as used space.
        first = dosboot.RESERVED * dosboot.SECTOR
        second = (dosboot.RESERVED + dosboot.SECTORS_PER_FAT) * dosboot.SECTOR
        span = dosboot.SECTORS_PER_FAT * dosboot.SECTOR
        same(image[first:first + span], image[second:second + span],
             "the two FATs, which a reader treats as interchangeable")
        same(image[first:first + 3], b"\xF0\xFF\xFF", "the two reserved FAT entries")

        # One root entry naming one file, and the cluster it names holds the mark.
        root_at = (dosboot.RESERVED + dosboot.FAT_COUNT * dosboot.SECTORS_PER_FAT) * dosboot.SECTOR
        same(image[root_at:root_at + 11], b"ONLYSIGNTXT", "the name in the root directory")
        first_cluster = struct.unpack_from("<H", image, root_at + 26)[0]
        size = struct.unpack_from("<I", image, root_at + 28)[0]
        data_at = dosboot.DATA_START + (first_cluster - 2) * dosboot.SECTORS_PER_CLUSTER
        data_at *= dosboot.SECTOR
        same(image[data_at:data_at + size], b"ONLYSIGN-MARK v1 | dos\r\n", "the file's bytes")

        # And the signature, which is the one thing this shares with the bare sector: from here on
        # the firmware has somewhere to jump to.
        same(image[510:512], b"\x55\xAA", "the boot signature")

    def every_verb_the_command_line_offers_is_reachable():
        # The entry point that gets packaged decides between the window and the command line, and it
        # held its own literal set of verbs. That literal was wrong in BOTH directions: it was missing
        # `mark`, so the built executable handed the new verb to the window and only
        # `python -m onlysign` had it; and it contained `selftest`, which is not a command line verb
        # at all -- that one runs as `python -m onlysign.selftest`. It reads the parser now, and this
        # is the check that would have caught the first mistake on the day it was made.
        from OnlySign import COMMANDS                                  # noqa: PLC0415 - the entry point
        from onlysign import cli                                       # noqa: PLC0415
        same(sorted(COMMANDS), cli.command_names(),
             "what the executable dispatches against what the parser offers")
        truthy("mark" in COMMANDS, "the executable cannot reach a verb the command line offers")
        falsy("selftest" in COMMANDS,
              "the executable dispatches a name the command line does not offer")

    def a_tar_carries_the_mark_as_a_member():
        # A tar has no comment field, so the mark goes in as an appended member: every reader shows it
        # without knowing this tool, and nothing already in the archive is touched. The digest is taken
        # over the member region rather than the file, which is what makes it the same number before
        # and after marking -- and therefore checkable from the marked file alone.
        import tarfile
        archive = mark_work / "marked.tar"
        payload = mark_work / "tar-payload.bin"
        payload.write_bytes(b"y" * 2000)
        with tarfile.open(archive, "w") as made:
            made.add(payload, "payload.bin")
        before = mark.tar_body_digest(str(archive))
        code, said = run_cli("mark", str(archive), "--identity", str(mark_identity))
        same(code, 0, f"the mark command on a tar ({said.strip()!r})")
        found = mark.read_tar_mark(str(archive))
        truthy(found.get("marked"), f"no mark was found in the tar: {said!r}")
        same(found.get("holder"), "(c) TEST-PRIMARY [TEST-SECONDARY]", "who the mark names")
        same(found.get("digest_matches"), True, "the digest against the archive it was taken from")
        same(mark.tar_body_digest(str(archive)), before,
             "the digest after marking -- marking must not change the number it records")
        with tarfile.open(archive) as opened:
            names = opened.getnames()
        truthy(mark.TAR_MEMBER in names, f"the mark member is not in the archive: {names}")
        truthy("payload.bin" in names, f"the archive's own member is gone: {names}")

        # Marking again replaces rather than stacks: a second member would leave the first one in the
        # file for every reader to find. And the digest still describes the same archive.
        mark.mark_tar(str(archive), primary="TEST-PRIMARY", secondary=["TEST-SECONDARY"])
        with tarfile.open(archive) as opened:
            after = opened.getnames()
        same(len(after), len(names), "the member count after marking twice")
        same(mark.tar_body_digest(str(archive)), before, "the digest after marking twice")

        # And a changed archive has to stop matching, or the digest is decoration.
        with open(archive, "r+b") as handle:
            first = handle.read(1)
            handle.seek(0)
            handle.write(bytes([first[0] ^ 0x01]))
        changed = mark.read_tar_mark(str(archive))
        same(changed.get("raw"), found.get("raw"), "the mark text after the archive was altered")
        same(changed.get("digest_matches"), False, "the digest after the archive was altered")

    def an_iso_carries_the_mark_in_its_application_use_field():
        # The one part of an ISO that the standard sets aside for the application, so nothing the
        # filesystem cares about is touched -- and the check that matters is the last one: a real ISO
        # reader still opens the image and still reads the file inside it afterwards.
        try:
            import pycdlib
        except ImportError:
            raise NotTested(
                "pycdlib is not installed, so there is no way to make a real ISO here; writing a "
                "lookalike would test the reader against a fixture it was written from")
        import io
        archive = mark_work / "marked.iso"
        if archive.exists():
            archive.unlink()
        image = pycdlib.PyCdlib()
        image.new(interchange_level=3, vol_ident="ONLYSIGN-TEST")
        inside = b"hello from inside an iso\n"
        # The length is not decorative: pycdlib stores exactly this many bytes, and 24 against a
        # 25-byte payload silently drops the newline -- which is how this check first failed.
        image.add_fp(io.BytesIO(inside), len(inside), "/HELLO.TXT;1")
        image.write(str(archive))
        image.close()

        truthy(mark.iso_app_use_offset(str(archive)) is not None, "the ISO was not recognised as one")
        before = mark.iso_body_digest(str(archive))
        code, said = run_cli("mark", str(archive), "--identity", str(mark_identity), "--year", "2026")
        same(code, 0, f"the mark command on an ISO ({said.strip()!r})")
        found = mark.read_iso_mark(str(archive))
        truthy(found.get("marked"), f"no mark was found in the ISO: {said!r}")
        same(found.get("digest_matches"), True, "the digest against the image it was taken from")
        same(mark.iso_body_digest(str(archive)), before,
             "the digest after marking -- zeroing the field is what keeps the number the same")

        # A real reader, which knows nothing about this tool, must still be able to use the image.
        reopened = pycdlib.PyCdlib()
        reopened.open(str(archive))
        same(reopened.pvd.volume_identifier.decode().strip(), "ONLYSIGN-TEST",
             "the volume identifier after marking")
        out = io.BytesIO()
        reopened.get_file_from_iso_fp(out, iso_path="/HELLO.TXT;1")
        same(out.getvalue(), b"hello from inside an iso\n", "the file inside the image")
        reopened.close()

        # And a change elsewhere in the image has to stop the digest matching.
        size = os.path.getsize(archive)
        with open(archive, "r+b") as handle:
            handle.seek(size - 1)
            last = handle.read(1)
            handle.seek(size - 1)
            handle.write(bytes([last[0] ^ 0x01]))
        changed = mark.read_iso_mark(str(archive))
        same(changed.get("raw"), found.get("raw"), "the mark text after the image was altered")
        same(changed.get("digest_matches"), False, "the digest after the image was altered")

    def no_identity_means_no_mark():
        target = mark_work / "anonymous.zip"
        target.write_bytes(b"PK\x05\x06" + bytes(18))
        code, said = run_cli("mark", str(target))
        truthy(code != 0, "marking without an identity was accepted")
        truthy("no identity" in said, f"the refusal does not say why: {said!r}")
        falsy(mark.zip_comment(str(target)), "a mark was written with no identity configured")

    def one_decision_about_which_carrier_applies():
        # Which carrier a file takes is a judgement, and a judgement made twice is two judgements:
        # the window and the command line would drift and the drift would be silent -- one marking a
        # file as a zip while the other called it unmarkable. So the decision is asked, once. This is
        # the check that would notice a second copy of it appearing, in the one place it was copied
        # to first.
        import re
        from onlysign import cli as cli_module
        index = Path(cli_module.__file__).read_text(encoding="utf-8")
        truthy("marks.carrier_for(" in index,
               "the command line does not ask which carrier applies, so it decides for itself")
        for name in ("zip_eocd_at", "tar_mark_offset", "iso_app_use_offset"):
            falsy(re.search(rf"^\s*(el)?if\w*.*{name}\(", index, re.MULTILINE),
                  f"the command line decides for itself again, with {name}")
        # The window has the same rule, and the difference matters more there: a window that decided
        # for itself would be the only place a person could see the answer without a terminal.
        window = Path(gui_module.__file__).read_text(encoding="utf-8")
        truthy("mark.carrier_for(" in window, "the window decides for itself which carrier applies")

        # And the decision itself, on every carrier there is plus the one that is refused.
        def carrier_of(path):
            kind = pe.identify(str(path))
            return mark.carrier_for(str(path), signable=pe.signable(kind))[0]

        same(carrier_of(mark_work / "marked.zip"), mark.KIND_ZIP, "the carrier of a zip")
        same(carrier_of(mark_work / "marked.tar"), mark.KIND_TAR, "the carrier of a tar")
        iso = mark_work / "marked.iso"
        if iso.exists():
            same(carrier_of(iso), mark.KIND_ISO, "the carrier of an ISO")
        signable = mark_work / "signable.exe"
        if signable.exists():
            same(carrier_of(signable), mark.KIND_SIGNED, "the carrier of a format that is signed")
        not_a_carrier = mark_work / "nothing.bin"
        not_a_carrier.write_bytes(b"not any of the formats this tool knows")
        same(carrier_of(not_a_carrier), mark.KIND_NO_CARRIER, "the carrier of an unknown format")

    check("a zip carries the mark and its digest guards the archive",
          a_zip_carries_the_mark_and_the_digest_guards_it)
    check("a tar carries the mark as a member", a_tar_carries_the_mark_as_a_member)
    check("an ISO carries the mark in its Application Use field",
          an_iso_carries_the_mark_in_its_application_use_field)
    check("a format that can be signed is refused", a_format_that_can_be_signed_is_refused)
    check("the mark command writes a boot sector", the_mark_command_writes_a_boot_sector)
    check("a PC-98 medium has the geometry PC-98 has", a_pc98_medium_has_the_geometry_pc98_has)
    check("a DOS floppy is a filesystem and a boot sector at once",
          a_dos_floppy_boots_and_reads_back_as_a_filesystem_after_it_boots)
    check("no identity means no mark", no_identity_means_no_mark)
    check("which carrier applies is decided in one place",
          one_decision_about_which_carrier_applies)
    check("every verb the command line offers reaches the executable",
          every_verb_the_command_line_offers_is_reachable)

    def asking_for_help_answers_about_the_command_line():
        # One executable, two doors. `--help` is not a verb, so it used to fall through to the
        # window: the answer a person got listed `--check`, `--tabs` and `--geometry` -- the switches
        # of a door they had not opened -- and not one of the verbs this build exists to offer.
        import contextlib
        import io
        import OnlySign
        from onlysign import cli as cli_module

        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            try:
                OnlySign.main(["--help"])
            except SystemExit:
                pass
        text = captured.getvalue()
        truthy(text.strip(), "asking the executable for --help printed nothing")
        # The usage line, not the whole text: the command line's help names the window on purpose,
        # to say where the window's own switches are listed. What must not happen is the usage line
        # itself reading `onlysign-gui`, which is what an answer from the wrong door looks like.
        falsy("usage: onlysign-gui" in text,
              f"--help was answered in the window's voice: {text[:300]!r}")
        truthy("usage: onlysign " in text or "usage: onlysign\n" in text,
               f"--help is not in the command line's voice: {text[:300]!r}")
        truthy("onlysign-gui --help" in text,
               "the command line's help does not say where the window's own switches are listed")
        for verb in cli_module.command_names():
            truthy(verb in text, f"the help does not mention the verb {verb!r}")

    check("asking for help answers about the command line",
          asking_for_help_answers_about_the_command_line)

    def a_release_list_is_a_file_anything_can_verify():
        # Some formats have nowhere inside themselves to put a signature. The answer that everything
        # already reads is a list of digests shipped beside the artifacts, with the signature on the
        # list -- so this writes that list in the format `sha256sum -c` reads, and nothing fancier.
        import hashlib
        import re

        work = scratch / "manifest"
        work.mkdir()
        (work / "b.exe").write_bytes(b"second")
        (work / "a.exe").write_bytes(b"first")
        text = manifest_module.build([work / "b.exe", work / "a.exe"])

        lines = text.splitlines()
        same(len(lines), 2, "the number of lines")
        truthy(lines[0].endswith("  a.exe"), f"the first line is not a.exe: {lines[0]!r}")
        truthy(lines[1].endswith("  b.exe"), f"the second line is not b.exe: {lines[1]!r}")
        for line in lines:
            truthy(re.fullmatch(r"[0-9a-f]{64}  [^ ].*", line),
                   f"this is not a line sha256sum would read: {line!r}")
        # No carriage returns: a list is compared with a diff as often as it is verified.
        falsy("\r" in text, "the list carries carriage returns")
        # And the digest is the file's, not something that merely looks like one.
        truthy(hashlib.sha256(b"first").hexdigest() in lines[0],
               f"the first line does not carry the digest of its file: {lines[0]!r}")

        # The order belongs to the names, not to how the caller listed them: two machines building
        # the same release have to write the same bytes or the signature covers nothing portable.
        same(manifest_module.build([work / "a.exe", work / "b.exe"]), text,
             "the list changed when the input order did")

        report = manifest_module.check(text, work)
        truthy(report.ok, f"an unchanged directory did not match its own list: {report.describe()}")
        same(report.checked, 2, "the number of files that matched")

        # A changed file and a missing one are two different facts and are reported as two.
        (work / "a.exe").write_bytes(b"first, but not really")
        report = manifest_module.check(text, work)
        falsy(report.ok, "a changed file was reported as matching")
        same(report.changed, ["a.exe"], "the files reported as changed")
        falsy(report.missing, "nothing was missing, and one was reported missing")
        (work / "a.exe").write_bytes(b"first")
        (work / "b.exe").unlink()
        report = manifest_module.check(text, work)
        falsy(report.ok, "a missing file was reported as matching")
        same(report.missing, ["b.exe"], "the files reported as missing")

        # A line that is not the format is refused rather than guessed at: a name that swallowed a
        # third field would be opened under the wrong name and simply not found.
        for bad in ("deadbeef  a.exe", "not a digest line", "a" * 64 + " a.exe"):
            try:
                manifest_module.read(bad)
            except ValueError:
                continue
            raise AssertionError(f"this line was accepted and should not be: {bad!r}")

    check("a release list is a file anything can verify",
          a_release_list_is_a_file_anything_can_verify)

    detached_work = scratch / "detached"

    def a_detached_signature_says_which_bytes_it_covers():
        # A detached signature carries no content: it names the type and expects the bytes to come
        # from somewhere else. The thing worth proving is that the verifier reads the caller's
        # bytes, because the failure that looks fine is one that checks the block against itself.
        #
        # One trap is recorded here because it cost a pass. `cryptography` writes the signature as
        # S/MIME unless told otherwise, and S/MIME's canonical form turns a line feed into a
        # carriage return and line feed -- so the digest inside the signature is a digest of bytes
        # nobody asked it to sign. `PKCS7Options.Binary` is what makes it cover the bytes as they
        # lie, and without it this check fails with the message about the attributes having been
        # moved, which is true and is about the wrong thing.
        try:
            import datetime

            from cryptography import x509
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import rsa
            from cryptography.hazmat.primitives.serialization import Encoding, pkcs7
            from cryptography.x509.oid import NameOID
        except ImportError:
            raise NotTested(
                "cryptography is not installed, so there is no signing library here to make a "
                "detached signature with; hand-building one would be a fixture written from the "
                "same understanding the verifier was written from")

        import hashlib

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OnlySign detached check")])
        now = datetime.datetime.now(datetime.timezone.utc)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256())
        )

        covered = b"0000  a.exe\n1111  b.exe\n"
        blob = (
            pkcs7.PKCS7SignatureBuilder()
            .set_data(covered)
            .add_signer(certificate, key, hashes.SHA256())
            .sign(Encoding.DER,
                  [pkcs7.PKCS7Options.DetachedSignature, pkcs7.PKCS7Options.Binary])
        )

        report = portable.verify_detached(blob, covered)
        truthy(report.ok, f"a detached signature over these bytes did not hold: {report.describe()}")
        same(report.signer.message_digest, hashlib.sha256(covered).digest(),
             "the digest the signature carries")
        truthy(report.content_identified,
               "the report does not say the digest was compared with the bytes supplied")

        # One different byte and it is not a signature over what was handed in.
        altered = portable.verify_detached(blob, covered + b"\n")
        falsy(altered.ok, "a detached signature held over bytes it was not made for")

        # And asking it to verify itself -- without the bytes -- refuses rather than guessing: an
        # empty content is not the same claim as the caller's content.
        alone = portable.verify(blob)
        falsy(alone.ok, "a detached signature verified with no content to check against")
        truthy(any("no content" in problem for problem in alone.problems),
               f"the refusal does not say the content is missing: {alone.problems}")

        # Left behind as files, because the next check is not about this function: it is about two
        # verbs handing one artifact to another, and a signature that only ever existed in memory
        # would test the engine a second time instead of the path a person takes.
        detached_work.mkdir(exist_ok=True)
        (detached_work / "SHA256SUMS").write_bytes(covered)
        (detached_work / "SHA256SUMS.p7").write_bytes(blob)

    check("a detached signature says which bytes it covers",
          a_detached_signature_says_which_bytes_it_covers)

    def the_digest_list_survives_a_round_trip():
        # The module has its own check already. This one is about the door, because a list nobody
        # can produce without writing Python is a list somebody will produce by hand -- and the
        # hand-written version is where the two-space separator becomes one space.
        folder = scratch / "digests"
        folder.mkdir()
        for name, body in (("b.bin", b"bravo"), ("a.bin", b"alpha")):
            (folder / name).write_bytes(body)
        listed = folder / "SHA256SUMS"

        # Named in the order b, a -- and expected back in the order a, b. Sorting is the point: two
        # machines building the same release have to write the same bytes here, and the order a
        # person happened to type is not something the other machine can know.
        code, said = run_cli("digests", str(folder / "b.bin"), str(folder / "a.bin"),
                             "--root", str(folder), "--out", str(listed))
        same(code, 0, f"the digests command's exit code ({said.strip()!r})")
        lines = listed.read_text(encoding="utf-8").splitlines()
        same([line.split("  ", 1)[1] for line in lines], ["a.bin", "b.bin"],
             "the order the list puts the files in")
        same(len(lines[0].split("  ", 1)[0]), 64, "the digest width")
        same(b"\r\n" in listed.read_bytes(), False,
             "a carriage return in the list, which would make the file a Windows file")

        code, said = run_cli("digests", "--check", str(listed))
        same(code, 0, f"checking a list nothing has touched ({said.strip()!r})")

        # Two facts told apart. A file that was edited and a file that is gone call for two
        # different repairs; a single "mismatch" line is what sends a person after the wrong one.
        (folder / "a.bin").write_bytes(b"ALPHA")
        (folder / "b.bin").unlink()
        code, said = run_cli("digests", "--check", str(listed))
        same(code, 1, f"checking a list against a folder that moved ({said.strip()!r})")
        truthy("changed: a.bin" in said, f"the edited file is not named as changed: {said!r}")
        truthy("gone:    b.bin" in said, f"the missing file is not named as gone: {said!r}")

    check("the digest list is written and checked from the command line",
          the_digest_list_survives_a_round_trip)

    def the_detached_signature_is_checked_from_the_command_line():
        if not (detached_work / "SHA256SUMS.p7").is_file():
            raise NotTested(
                "no detached signature reached the disk, because the check that makes one did not "
                "run; cryptography is the dependency that decides it")

        code, said = run_cli("verify", str(detached_work / "SHA256SUMS.p7"),
                             "--data", str(detached_work / "SHA256SUMS"))
        same(code, 0, f"verifying a signature against the bytes it covers ({said.strip()!r})")
        truthy("the digest it carries is this file's" in said,
               f"the report does not say the digest was compared with the file: {said!r}")

        other = detached_work / "SHA256SUMS.other"
        other.write_bytes((detached_work / "SHA256SUMS").read_bytes() + b"\n")
        code, said = run_cli("verify", str(detached_work / "SHA256SUMS.p7"),
                             "--data", str(other))
        same(code, 1, f"verifying a signature against bytes it was not made for ({said.strip()!r})")
        # The sentence has to name the bytes that were handed in. The embedded wording -- that the
        # attributes were moved to a different content -- is true of an embedded block and false
        # here, where the attributes sit exactly where the signature put them and the bytes are
        # whatever the caller brought. A refusal that blames the wrong party is worse than a terse
        # one, because it is actionable and points the wrong way.
        truthy("bytes handed in" in said,
               f"the refusal blames something other than the bytes handed in: {said!r}")

    check("a detached signature is checked from the command line",
          the_detached_signature_is_checked_from_the_command_line)

    # --- the window's structure, without needing a display -------------------- #
    print()
    print("what the window says it offers")

    def every_tab_string_names_a_declared_page():
        # A missing page is invisible from inside the window: `--tabs` catches a page that was
        # written and never added, but it cannot catch a page whose name is a key nothing loads,
        # because the notebook would simply show the key itself. This is the other half, and it does
        # not need a display -- which matters, since the window cannot be opened everywhere the
        # self-test runs.
        keys = [key for key in i18n.STRINGS if key.startswith("tab.")]
        same(sorted(keys), sorted(gui_module.TAB_KEYS),
             "the tab strings the table defines against the pages the window declares")
        for key in gui_module.TAB_KEYS:
            for language in i18n.LANGUAGES:
                text = i18n.translate(key, language)
                truthy(text and text != key,
                       f"the page {key} has no name in {language}, so the notebook would show the key")
        names = [name for _, name in gui_module.TABS]
        same(len(names), len(set(names)), "the page names inside the code are unique")

    check("every tab string names a page, in every language",
          every_tab_string_names_a_declared_page)

    def the_version_is_written_down_once():
        # There were two numbers and they had drifted: the executables (and therefore the installer,
        # which reads its version from them) said 1.0.0 while pyproject.toml said 0.1.0. A third was
        # about to appear in the installer. This is the check that would have caught it, and it reads
        # the same two files `tools/build.py` refuses to build across.
        import re
        declared = re.search(r'^version\s*=\s*"([^"]+)"',
                             (ROOT / "pyproject.toml").read_text(encoding="utf-8"),
                             re.MULTILINE)
        truthy(declared, "pyproject.toml declares no version")
        identity_path = ROOT / "IDENTITY.local.json"
        if not identity_path.is_file():
            raise NotTested(
                "IDENTITY.local.json is gitignored and absent, which is the published state: there "
                "is no second version to disagree with")
        identity = json.loads(identity_path.read_text(encoding="utf-8"))
        same(declared.group(1), str(identity.get("version", "")),
             "the version in pyproject.toml against the one the binaries are built with")

    check("the version is written down in one place", the_version_is_written_down_once)

    def the_signing_template_is_written_in_one_place():
        # Two toolchains meet in this repository, and one signing identity is carried by both: the
        # template is the default subject in smyt/smyt-sign.ps1, and smyt/README.md quotes it so that
        # a reader knows what a signature will say before making one. They had already drifted -- the
        # page still named a subject the machine does not hold ('... Code Signing') while the script
        # had moved on to the one it does, and nothing asked, because a paragraph is not a check.
        #
        # What this can establish and what it cannot, stated rather than implied: the agreement
        # between the two files is mechanical and asked here. Whether the certificate in the store
        # really carries that subject is a fact about one machine, so it stays out of a check that has
        # to pass on a checkout with no certificate at all. A checker that required the store would be
        # reporting the machine's state as if it were the repository's.
        import re

        script_path = ROOT / "smyt" / "smyt-sign.ps1"
        page_path = ROOT / "smyt" / "README.md"
        if not script_path.is_file() or not page_path.is_file():
            raise NotTested(
                "the smyt toolchain is not in this checkout, so there is no second copy of the "
                "template to disagree with")
        declared = re.search(r"\[string\]\$Subject\s*=\s*'([^']*)'",
                             script_path.read_text(encoding="utf-8"))
        truthy(declared, "smyt-sign.ps1 declares no default subject")
        quoted = re.search(r"^subject\s*:\s*(.+?)\s*$",
                           page_path.read_text(encoding="utf-8"), re.MULTILINE)
        truthy(quoted, "smyt/README.md names no subject, so a reader cannot know what a signature says")
        same(quoted.group(1), declared.group(1),
             "the subject the page quotes against the one the script signs with")

    check("the signing template is written in one place",
          the_signing_template_is_written_in_one_place)

    def both_toolchains_agree_on_what_a_digest_and_a_signature_are():
        # The template is copied rather than shared, so the copies can drift. This is the second half
        # of that check -- the first half being the subject the two make signatures with -- and it
        # covers the two things whose drift would make a release impossible to verify.
        #
        # The digest: a downloader compares one toolchain's number against the other's, so the same
        # bytes have to produce the same hex. That is checkable here because both sides have a
        # sha256 implementation and neither needs the network to run it.
        #
        # The signature: a signature means what the platform says it means, so both sides have to
        # reach the SDK's signer with the same hash algorithm rather than each deciding for itself.
        # They do not have to pick the same default -- the engine prefers the Windows cmdlet and the
        # other toolchain prefers signtool, and both are correct -- but the signtool path has to be
        # asking for SHA256 on both, because that is the part a verifier reads back.
        #
        # What this cannot check is whether either one is *right*. That is what the behaviour
        # vectors and the real-package runs are for. This asks only that they have not diverged.
        target = scratch / "cross-toolchain.bin"
        target.write_bytes(bytes(range(256)) * 16)
        mine = ledger.hash_file(target).upper()
        theirs = str(ps.one("(Get-FileHash -LiteralPath " + ps.literal(str(target)) +
                            " -Algorithm SHA256).Hash")).upper()
        same(theirs, mine, "the digest the two toolchains compute for the same bytes")

        second = (ROOT / "smyt" / "smyt-sign.ps1").read_text(encoding="utf-8")
        first = (ROOT / "onlysign" / "engine" / "signer.py").read_text(encoding="utf-8")
        for label, text in (("smyt/smyt-sign.ps1", second), ("onlysign/engine/signer.py", first)):
            truthy("SHA256" in text,
                   f"{label} names no SHA256, so the two can be signing with different algorithms")
        truthy("/fd" in second,
               "the second toolchain passes no hash algorithm to the SDK signer")
        truthy('"/fd"' in first,
               "the engine's signtool backend passes no hash algorithm to the SDK signer")

    check("both toolchains agree on what a digest and a signature are",
          both_toolchains_agree_on_what_a_digest_and_a_signature_are)

    def a_backend_says_what_it_cannot_do():
        # Three questions go to the operating system here -- sign, read the signature the file
        # carries, ask this machine whether it trusts it -- and on this machine one library answers
        # all three, which makes them look inseparable. They are not: a machine with no Windows on
        # it can sign, and cannot answer either of the other two. The shape worth checking is that
        # the gap is a stated claim rather than an exception, because the alternative is an engine
        # that finds out too late, or -- as it did until now -- finishes signing and then throws
        # while reporting the result.
        #
        # The machine that lacks Windows cannot be borrowed for a check, so the missing answer is
        # simulated by wrapping the live backend in one with a hole in it. That is honest here
        # because what is missing is a callable slot, and everything else -- the signing, the
        # reading, the file -- stays real.
        live = backends.select()
        for verb in backends.ACTIONS:
            truthy(live.can(verb), f"the backend chosen on this machine cannot {verb}")
            same(live.why(verb), "", f"the backend gave a reason for a verb it can do: {verb}")

        sdk = backends.get(signer.BACKEND_SIGNTOOL)
        falsy(sdk.can(backends.READ), "signtool claims to read a signature out of a file")
        truthy(sdk.why(backends.READ),
               "signtool declines to read a signature and gives no reason, which reads as an oversight")
        for verb in sdk.missing():
            truthy(sdk.why(verb), f"signtool cannot {verb} and does not say why")

        target = scratch / "no-trust-store.exe"
        shutil.copy2(sample_source(args.sample), target)
        pe.strip_signature(target)

        # A backend that can sign but cannot read: refused before the file is touched, because the
        # rule that a file is never signed twice rests entirely on being able to read the one it
        # carries. Signing blind would append a second signature to any file that already had one,
        # so the refusal is the safe answer rather than a limitation to work around.
        before = ledger.hash_file(target)
        thumbprint = throwaway.thumbprint if throwaway else "0" * 40
        half = backends.Backend(
            name="half", label="a stand-in that can sign and cannot read",
            actions={backends.SIGN: live.require(backends.SIGN)},
            why_not={backends.READ: "cannot read a signature back"})
        refused = signer.sign_file(target, thumbprint=thumbprint, backend=half)
        falsy(refused.ok, "a backend that cannot read was allowed to sign")
        truthy("read a signature" in refused.error,
               f"the refusal does not name the missing verb: {refused.error!r}")
        same(ledger.hash_file(target), before, "the file after a run with a backend that cannot read")

        # And one that can do nothing names the first verb it was asked for.
        nothing = backends.absent("nothing is installed here")
        blocked = signer.sign_file(target, thumbprint=thumbprint, backend=nothing)
        falsy(blocked.ok, "a backend that can do nothing was allowed to report a signing")
        truthy("can sign" in blocked.error, f"the refusal does not name signing: {blocked.error!r}")
        same(ledger.hash_file(target), before, "the file after a run with no usable backend")

        # The same hole, one verb smaller: sign and read, no trust store. That is the shape a
        # machine without Windows has, and what it must do is sign and then say it cannot answer.
        if throwaway is None:
            raise NotTested("no throwaway certificate, so there is nothing to sign with")
        no_trust = backends.Backend(
            name="no-trust", label="a signing key with no trust store",
            actions={backends.SIGN: live.require(backends.SIGN),
                     backends.READ: live.require(backends.READ)},
            why_not={backends.VERDICT: "this backend asks no trust store"})
        signed = signer.sign_file(
            target, thumbprint=throwaway.thumbprint, backend=no_trust,
            timestamp_authorities=[UNREACHABLE_AUTHORITY], allow_untimestamped=True)
        truthy(signed.ok, f"a backend that can sign did not: {signed.error or signed.skipped}")
        same(signed.backend, "no-trust", "the backend named on the result")
        truthy(signed.verdict is None, "a verdict appeared from a backend that asks no trust store")
        same(signed.verdict_absent, "this backend asks no trust store",
             "the sentence explaining why there is no verdict")

        # And the run that cannot start says so once, in its notes, without walking the file list.
        impossible = workflow.Plan(paths=[str(target)], thumbprint=throwaway.thumbprint,
                                   backend=backends.absent("nothing on this machine can sign"))
        outcome = workflow.execute(impossible, dry_run=False)
        falsy(outcome.results, "a run with no usable backend still went through the file list")
        truthy(any("nothing on this machine can sign" in note for note in outcome.notes),
               f"a run with no usable backend said nothing about it: {outcome.notes}")

    check("a backend says what it cannot do, and the gap is a sentence",
          a_backend_says_what_it_cannot_do)

    def a_signature_holds_without_asking_any_windows():
        # The verifier this engine has had until now answers "does this machine trust it", and only
        # a trust store on this machine can answer that. This is the other question, and it needs no
        # trust store at all: was this block produced by the key its own certificate names, over the
        # content the block carries.
        #
        # The fixture is a real signature block, taken from a shipped build of this repository. It
        # cannot be regenerated the way the other fixtures are -- producing one takes a certificate
        # and a signer -- so it is committed as bytes and this says so.
        fixture = ROOT / "tests" / "fixtures" / "authenticode-signed.p7b"
        if not fixture.is_file():
            raise NotTested("no signed-block fixture is in this checkout")
        blob = fixture.read_bytes()

        report = portable.verify(blob)
        truthy(report.parsed, f"a real signature block did not parse: {report.problems}")
        truthy(report.ok, f"a real signature did not hold: {report.describe()}")
        truthy("S.M.Y.T." in report.signer.subject,
               f"the signer it reports is {report.signer.subject!r}")
        same(report.signer.digest_algorithm, "sha256", "the digest the signature names")
        truthy(report.signer.key_bits >= 2048,
               f"a code-signing key of {report.signer.key_bits} bits is smaller than any real one")
        # The report has to say which question it answered. A verifier that prints "valid" without
        # saying "and I did not compare it with any file" is the failure this check exists for.
        falsy(report.content_identified,
              "the report claims to have identified a file, which it cannot do on its own")
        truthy("has not been compared" in report.describe(),
               f"the report does not say what it left undone: {report.describe()!r}")

        data = portable._skip_win_certificate(blob)
        info, _end = der.parse(data, 0)
        signed_data = info.children[1].children[0]
        content = signed_data.at(2).at(1).at(0)
        base = len(blob) - len(data)

        # One byte in the middle of the signed content: the digest inside the authenticated
        # attributes stops matching, and that has to be caught rather than reported as a signature.
        at = data.index(content.value) + len(content.value) // 2
        altered_content = bytearray(blob)
        altered_content[base + at] ^= 0xFF
        caught = portable.verify(bytes(altered_content))
        falsy(caught.ok, "a signature over altered content was reported as holding")
        truthy(caught.problems, "it was refused without saying why")

        # One byte inside the encrypted digest itself: the RSA check is what has to catch this one.
        signature = signed_data.children[-1].children[0].at(5)
        at = data.index(signature.raw) + len(signature.raw) // 2
        altered_signature = bytearray(blob)
        altered_signature[base + at] ^= 0xFF
        refused = portable.verify(bytes(altered_signature))
        falsy(refused.ok, "an altered signature was reported as holding")
        truthy(refused.problems, "it was refused without saying why")

    check("a signature holds without asking any Windows",
          a_signature_holds_without_asking_any_windows)

    def a_signature_says_this_file_is_the_one():
        # The block above proves a signature was made by the key its certificate names. It does not
        # prove the signature is about this file: Authenticode signs a structure that names a digest
        # of the image, and the second step is comparing that digest against the image.
        #
        # A built binary is needed, because the signature has to be inside an image whose body can be
        # hashed. dist/ is not in version control, so a checkout that has not been built reports not
        # tested rather than passing on nothing.
        candidates = [ROOT / "dist" / "OnlySign.exe", ROOT / "dist" / "OnlySign-console.exe"]
        path = next((candidate for candidate in candidates if candidate.is_file()), None)
        if path is None:
            raise NotTested("this checkout has no built binary to hold a file-level signature")

        report = portable.verify_file(path)
        truthy(report.ok, f"a real signed binary did not verify: {report.describe()}")
        truthy(report.content_identified,
               "the digest the signature carries was never compared with the file")
        truthy("is this file's" in report.describe(),
               f"the report does not say the digest matched: {report.describe()!r}")

        data = path.read_bytes()
        _checksum, _entry, table_offset, table_size = portable._pe_layout(data)
        intact = portable.authenticode_digest(data, "sha256")

        # Changing the certificate table must not change the image digest: that range is one of the
        # three the specification leaves out, and a version that hashed it would report every signed
        # file as altered the moment it was signed.
        moved_signature = bytearray(data)
        moved_signature[table_offset + table_size // 2] ^= 0xFF
        same(portable.authenticode_digest(bytes(moved_signature), "sha256"), intact,
             "the image digest changed when only the signature block did")

        # Changing the body must change it, and the file-level verdict must stop holding.
        holes = [( _checksum, _checksum + 4), (_entry, _entry + 8), (table_offset,
                table_offset + table_size)]
        position = table_offset // 2
        for start, end in holes:
            if start <= position < end:
                position = start - 16
        altered = bytearray(data)
        altered[position] ^= 0xFF
        falsy(portable.authenticode_digest(bytes(altered), "sha256") == intact,
              "the image digest did not change when the body did")

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / path.name
            target.write_bytes(bytes(altered))
            caught = portable.verify_file(target)
        falsy(caught.ok, "a signature was reported as describing a file whose body was altered")
        truthy(caught.problems, "it was refused without saying why")

    check("a signature says this file is the one it was made for",
          a_signature_says_this_file_is_the_one)

    def the_readme_describes_this_repository_truthfully():
        # A page that describes the code is part of the code's surface, and every claim on it has gone
        # stale at least once: the count said 52 while 53 ran, and a topic on the repository page named a
        # format the engine has never had. The claims below are answerable from this repository, so they
        # are asked here rather than left to whoever remembers to diff the page by hand.
        import re
        readme = (ROOT / "README.md").read_text(encoding="utf-8")

        # Everything the page shows must exist. A missing file does not fail anything on a repository
        # page; it draws a broken image, which is worse than showing nothing because a reader cannot tell
        # a missing picture from a broken repository.
        shown = sorted(set(re.findall(r"!\[[^\]]*\]\(([^)]+)\)", readme))
                       | set(re.findall(r'<img[^>]+src="([^"]+)"', readme)))
        absent = [ref for ref in shown if not (ROOT / ref).is_file()]
        falsy(absent, f"the readme shows {absent}, which is not there")

        # A path in backticks reads as "this is in the repository". Tried as written and under tools/,
        # because the page names some scripts bare -- `terminal-probe.ps1` is `tools/terminal-probe.ps1`.
        named = sorted(set(re.findall(r"`([A-Za-z0-9_./-]+\.(?:py|ps1))`", readme)))
        missing = [name for name in named
                   if not (ROOT / name).is_file() and not (ROOT / "tools" / name).is_file()]
        falsy(missing, f"the readme names {missing}, which is not in the repository")

        # The count is the claim most likely to go stale, because adding a check is exactly the moment
        # nobody is looking at the page. Both sets are counted rather than taken from the page: the
        # engine's from `REGISTERED` -- which already holds this check, because `check` records before it
        # runs -- and the window's from the calls in `tools/gui_smoke.py`.
        #
        # Every number the page states must be one of those two. An earlier version of this check only
        # asked that the engine's number appeared somewhere, and it passed when three of the four places
        # still said the old figure; a claim is not checked by finding one copy of it that is right.
        engine = len(REGISTERED)
        gui = len(re.findall(r"^\s+check\(",
                             (ROOT / "tools" / "gui_smoke.py").read_text(encoding="utf-8"),
                             re.MULTILINE))
        # Two counts, and deliberately not three. The toolchain under smyt/ has checks of its own, and
        # this page names none of them: four of those are built inside a foreach and two more are
        # skipped unless a switch is passed, so its total is what a run produces rather than something
        # that can be counted out of the source the way these two can. A number nobody can recount from
        # the repository is the shape of claim this check exists to refuse, so the page stays quiet
        # about that one instead of quoting it approximately.
        allowed = {engine, gui}
        claimed = {int(n) for n in re.findall(r"(\d+) checks", readme)}
        wrong = claimed - allowed
        falsy(wrong,
              f"the readme states {sorted(wrong)} check(s); there are {engine} in the engine and "
              f"{gui} in the window, so the only numbers it may give are {sorted(allowed)}")

        # The same claim in the other shape it is written in. The pattern above matches the plural
        # ("54 checks"); the page also quotes what a run prints, which is "NN check(s) passed" --
        # and that is the shape a reader takes as the tool's current state. It said 38, a figure from
        # before the checks grew, and nothing asked, because only the plural was looked for. A number
        # quoted as output is a claim about this repository in exactly the same way.
        passing = {int(n) for n in re.findall(r"(\d+) check\(s\) passed", readme)}
        wrong_output = passing - allowed
        falsy(wrong_output,
              f"the readme quotes {sorted(wrong_output)} as the number a run prints; the only "
              f"numbers a run can print are {sorted(allowed)}")

        # The plan carries the same number, and it drifted for exactly the reason this check exists:
        # nothing read it. It said 66 checks while 68 ran, in two places -- the status summary and a
        # goal title -- and neither was read by anything. A number on a page no check reads is a number
        # that stops being true quietly, and `design/PLAN.json` is a page: it is the one a reader opens
        # to find out what this repository is made of.
        #
        # Asked about here rather than in a check of its own, because both need the final total and
        # `check` registers a name before it runs its body. Two checks that each wanted the total would
        # each read a total short by one, in whichever order they were registered -- a check that
        # asserts the wrong number while passing is worse than the drift it was meant to catch. One
        # check asking two pages cannot make that mistake.
        plan = json.loads((ROOT / "design" / "PLAN.json").read_text(encoding="utf-8"))
        in_summary = [int(n) for n in re.findall(r"引擎自测 (\d+) 项", plan["status"]["summary"])]
        truthy(in_summary, "the plan's summary no longer says how many checks the engine runs")
        same(in_summary, [engine] * len(in_summary),
             "what the plan's status summary claims the engine runs")
        in_titles = [int(n)
                     for goal in plan["goals"]
                     for n in re.findall(r"引擎自测：(\d+) 项", goal.get("title", ""))]
        truthy(in_titles, "no goal title in the plan says how many checks the engine runs")
        same(in_titles, [engine] * len(in_titles),
             "what the plan's goal titles claim the engine runs")

        # A command on the page is an instruction, and one that does not parse is worse than a
        # missing file: the reader runs it, gets a usage error and concludes the tool is broken.
        # Two shapes are named -- `python -m onlysign.<module>` for the parts that are their own
        # entry point, and `python -m onlysign <verb>` for the command line's own verbs. The verb
        # pattern requires the space, so that the fixed `onlysign.selftest` is not read as a verb
        # called `selftest`; missing that distinction is what this check was extended for.
        import importlib.util

        from onlysign import cli

        for module in sorted(set(re.findall(r"python -m onlysign\.([A-Za-z0-9_]+)", readme))):
            falsy(importlib.util.find_spec("onlysign." + module) is None,
                  "the readme says `python -m onlysign." + module + "`, which is not a module in "
                  "this repository")
        verbs = sorted(set(re.findall(r"python -m onlysign ([a-z][a-z-]*)", readme)))
        unknown = [verb for verb in verbs if verb not in cli.command_names()]
        falsy(unknown,
              f"the readme says `python -m onlysign {unknown}`, which the command line does not "
              f"accept; its verbs are {cli.command_names()}")

    # Registered last on purpose: it is the only check that needs to know how many there are, and it is
    # the only one whose own presence changes the number it is checking.
    check("the readme describes this repository truthfully",
          the_readme_describes_this_repository_truthfully)

    # --- cleaning up after itself --------------------------------------------- #
    if throwaway is not None:
        ps.call("Get-ChildItem ('Cert:\\CurrentUser\\My\\' + " + ps.literal(throwaway.thumbprint) +
                 ") | Remove-Item -Force\n'test certificate removed'")

    print()
    # The wording is left alone when nothing was untested, so that a run that tested everything
    # reads exactly as it always has -- and a run that did not is visibly different rather than
    # passing for a number that quietly got smaller.
    if UNTESTED:
        print(f"{PASSED} check(s) passed, {FAILED} failed, {UNTESTED} not tested")
        print("  a check is not tested when the network could not supply what it needs; the tool's "
              "behaviour in that case is checked without the network")
    else:
        print(f"{PASSED} check(s) passed, {FAILED} failed")
    if args.keep:
        print(f"the scratch directory was kept at {scratch}")
    else:
        shutil.rmtree(scratch, ignore_errors=True)
    return 1 if FAILED else 0


def sample_source(explicit: str) -> str:
    """A signed PE to strip. Any signed file will do; these are on every Windows and belong to nobody."""
    if explicit:
        if not os.path.isfile(explicit):
            raise SystemExit(f"no sample file at {explicit}")
        return explicit
    for candidate in SAMPLE_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate
    raise SystemExit("no signed sample file found; pass --sample <a signed PE>")


if __name__ == "__main__":
    raise SystemExit(main())
