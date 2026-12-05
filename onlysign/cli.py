"""The command line, which is the engine with a keyboard instead of a window.

The window will call the same three functions this calls -- ``discover.scan``, ``preview`` and
``execute`` -- so anything that can be done from here can be done from there, and the tests that
cover this cover both.

    python -m onlysign scan  <project>            propose artifacts, with the reason for each
    python -m onlysign certs                      what could sign
    python -m onlysign sign  <file>...            sign, and record what was signed
    python -m onlysign check                      compare the ledger against the files
    python -m onlysign digests <file>...          write the digest list a release ships
    python -m onlysign verify <sig> --data <f>    check a signature kept apart from the bytes
    python -m onlysign trust                     show what the trust stores hold

Exit codes are meant to be used: 0 when everything asked for happened, 1 when something did not, and
2 for a usage error.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from . import manifest
from . import mark as marks
from . import notice
from . import phrases
from .notice import text as notice_text
from .engine import (audit, bootmark, certs, discover, gate, ledger, pe, portable, signer,
                     trust, workflow)
from .engine import backend as backends


def _print_certificates() -> int:
    certificates = certs.list_certificates()
    if not certificates:
        print("no certificate on this machine has a private key, so nothing here can sign.")
        print("A self-signed one can be made with:  python -m onlysign certs --create \"CN=Your Name\"")
        return 0
    for certificate in certificates:
        state = "expired" if certificate.expired else f"{certificate.days_left()} days left"
        flags = []
        if not certificate.permits_code_signing:
            flags.append("does not permit code signing")
        if certificate.self_signed:
            flags.append("self-signed")
        if not certificate.usage_restricted:
            flags.append("no usage restriction")
        note = ("  (" + ", ".join(flags) + ")") if flags else ""
        print(f"{certificate.thumbprint}")
        print(f"    {certificate.subject}")
        print(f"    {state}, in {certificate.store}{note}")
    return 0


def _create_certificate(subject: str, years: int, out_dir: str) -> int:
    os.makedirs(out_dir, exist_ok=True)
    stem = "".join(ch if ch.isalnum() else "-" for ch in subject.split("CN=")[-1]) or "certificate"
    pfx = os.path.join(out_dir, stem + ".pfx")
    cer = os.path.join(out_dir, stem + ".cer")
    password = _random_password()
    certificate = certs.create_self_signed(subject, years=years, password=password,
                                           pfx_path=pfx, cer_path=cer)
    print(f"created {certificate.subject}")
    print(f"  thumbprint : {certificate.thumbprint}")
    print(f"  valid to   : {certificate.not_after.date()}")
    print(f"  cer        : {cer}   (the public half -- this is the one to publish)")
    print(f"  pfx        : {pfx}   (the private key -- never publish this)")
    print(f"  password   : {password}")
    print()
    print("The password is shown once and is not stored anywhere; write it down now.")
    print("The key file's permissions have been narrowed to your account, the administrators and "
          "the system.")
    return 0


def _random_password() -> str:
    import base64
    import secrets
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def _cmd_scan(args: argparse.Namespace) -> int:
    result = discover.scan(args.repo, args.artifacts)
    if args.json:
        print(json.dumps({
            "repo": result.repo,
            "examined": result.examined,
            "notes": result.notes,
            "candidates": [candidate.__dict__ for candidate in result.candidates],
        }, ensure_ascii=False, indent=2))
        return 0
    print(f"examined {result.examined} file(s) under {result.repo or args.artifacts}")
    if result.candidates:
        by_source = result.by_source()
        print("found " + ", ".join(f"{count} by {source}" for source, count in sorted(by_source.items())))
        print()
    for candidate in result.candidates:
        print(candidate.describe())
    for note in result.notes:
        print(f"\nnote: {note}")
    return 0


def _cmd_certs(args: argparse.Namespace) -> int:
    if args.create:
        return _create_certificate(args.create, args.years, args.out)
    return _print_certificates()


def _cmd_sign(args: argparse.Namespace) -> int:
    paths = list(args.paths)
    if args.repo or args.artifacts:
        result = discover.scan(args.repo or os.getcwd(), args.artifacts)
        proposed = [candidate.path for candidate in result.candidates if candidate.selected]
        if not proposed:
            print("the scan proposed nothing to sign; nothing was done.")
            for note in result.notes:
                print(f"  note: {note}")
            return 1
        print(f"the scan proposed {len(proposed)} artifact(s):")
        for candidate in result.candidates:
            if candidate.selected:
                print(f"  {os.path.basename(candidate.path)}  -- {candidate.reason}")
        print()
        paths += proposed

    if not paths:
        print("nothing to sign: name some files, or a --repo to scan.", file=sys.stderr)
        return 2

    try:
        certificate = certs.resolve(args.cert)
    except LookupError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    plan = workflow.Plan(
        paths=paths,
        thumbprint=certificate.thumbprint,
        note=args.note,
        ledger_path=args.ledger,
        allow_untimestamped=args.allow_untimestamped,
        force=args.force,
        backend=args.backend,
        output_dir=args.output,
        trust=args.trust,
    )

    for line in workflow.preview(plan):
        print(line)
    print()

    if args.dry_run:
        print("dry run: nothing was signed and nothing was written. Drop --dry-run to do it.")
        return 0

    outcome = workflow.execute(plan, dry_run=False, progress=lambda message: print(f"  {message}"))
    print()
    print(outcome.summary())
    print(f"ledger: {plan.ledger_at()}")
    for line in workflow.describe_outcome(outcome):
        print(line)

    closing = phrases.table(getattr(args, "language", ""))
    # Three endings, because there are three outcomes worth naming apart: something failed,
    # nothing failed but nothing was signed either, and at least one signature landed.
    if outcome.failed:
        closing_key = "signing_failed"
    elif outcome.skipped and not outcome.signed:
        closing_key = "nothing_signed"
    else:
        closing_key = "bonfire"
    print()
    print(closing.get(closing_key, ""))
    return 1 if outcome.failed else 0


def _cmd_gate(args: argparse.Namespace) -> int:
    """Write the gate that travels with a signed package.

    This is the other half of signing: a signature is only worth something to somebody who can
    check it, and the person pulling a package is exactly that somebody. The gate pins the signer,
    says who made the tool only once the signature agrees, and asks once before installing.
    """
    artifact = os.path.abspath(args.artifact)
    if not os.path.isfile(artifact):
        print(f"no such file: {artifact}", file=sys.stderr)
        return 2

    if args.cert:
        try:
            thumbprint = certs.resolve(args.cert).thumbprint
        except LookupError as exc:
            print(str(exc), file=sys.stderr)
            return 2
    else:
        # No certificate named, so the pin comes from whoever signed the package. That is the honest
        # default: a gate should vouch for the identity that is actually on the file.
        own = signer.own_signature(artifact)
        if not own.present:
            print(f"{os.path.basename(artifact)} carries no signature, so there is nothing to pin. "
                  f"Sign it first, or name a certificate with --cert.", file=sys.stderr)
            return 1
        thumbprint = own.thumbprint

    notice = None
    if args.notice:
        if not os.path.isfile(args.notice):
            print(f"no notice file at {args.notice}", file=sys.stderr)
            return 2
        with open(args.notice, "r", encoding="utf-8") as handle:
            notice = handle.read()

    ready, checks = gate.check(artifact, thumbprint=thumbprint)
    for line in checks:
        print(f"  {line}")
    if not ready:
        print("\nThe gate was not written: a package that cannot pass its own check should not be "
              "handed one.", file=sys.stderr)
        return 1

    if notice is None:
        notice = notice_text(getattr(args, "language", ""))
    written = gate.emit(artifact, thumbprint=thumbprint, directory=args.dir, notice=notice,
                        developer=args.developer, language=getattr(args, "language", ""))
    print()
    for line in gate.describe(written):
        print(line)
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    path = args.ledger or os.path.join(os.getcwd(), ".onlysign", "signings.ndjson")
    if not os.path.isfile(path):
        print(f"no ledger at {path}")
        return 1
    report = audit.audit(path)
    if args.json:
        print(json.dumps({
            "ledger": path,
            "summary": audit.summarise(report),
            "findings": [{
                "name": finding.name, "verdict": finding.verdict, "when": finding.when,
                "path": finding.record.get("file"), "note": finding.record.get("note"),
            } for finding in report.findings],
        }, ensure_ascii=False, indent=2))
        return 0
    for finding in report.findings:
        print(f"[{finding.when}] {finding.name}  {finding.verdict.upper()}")
        print(f"     recorded : {finding.record.get('sha256_signed')}")
        if finding.current_hash:
            print(f"     on disk  : {finding.current_hash}")
        if finding.replaced_by:
            print(f"     replaced by: {str(finding.replaced_by.get('t'))[:19]}  "
                  f"{finding.replaced_by.get('note') or ''}")
        if finding.record.get("note"):
            print(f"     note     : {finding.record['note']}")
    print()
    print(audit.summarise(report))
    return 1 if report.needing_attention() else 0


def _cmd_trust(args: argparse.Namespace) -> int:
    try:
        certificate = certs.resolve(args.cert)
    except LookupError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    print(f"certificate: {certificate.subject}")
    print(f"           {certificate.thumbprint}")
    print()
    for state in trust.counts(certificate.thumbprint):
        print(f"  {state.store:<40} {state.count}")
    print()
    print(f"meaning: {trust.verdict(certificate.thumbprint)}")
    print()

    if args.install == workflow.TRUST_NONE:
        return 0
    scope = trust.SCOPE_MACHINE if args.install == workflow.TRUST_MACHINE_BOTH else trust.SCOPE_USER
    publishers = args.install in (workflow.TRUST_USER_PUBLISHERS, workflow.TRUST_USER_BOTH,
                                  workflow.TRUST_MACHINE_BOTH)
    roots = args.install in (workflow.TRUST_USER_ROOT, workflow.TRUST_USER_BOTH,
                             workflow.TRUST_MACHINE_BOTH)
    if args.dry_run:
        print(f"dry run: would install into "
              f"{'publisher and root' if publishers and roots else 'publisher' if publishers else 'root'} "
              f"stores for {scope}")
        return 0
    try:
        written = trust.install(certificate.thumbprint, scope=scope, publishers=publishers,
                                roots=roots, cer_path=args.cer)
    except (PermissionError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    for store in written:
        print(f"installed into {store}")
    print()
    print(f"meaning: {trust.verdict(certificate.thumbprint)}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="onlysign",
        description="Sign local build artifacts, and be able to say later what was signed.",
        epilog="With no command at all the window opens instead. Its own switches -- --check, "
               "--tabs, --geometry -- are listed by `onlysign-gui --help` and are deliberately not "
               "here, because they belong to the other door.")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="propose the artifacts in a project")
    scan.add_argument("repo", nargs="?", default="", help="the project directory")
    scan.add_argument("--artifacts", default="", help="a directory to take at its word")
    scan.add_argument("--json", action="store_true")
    scan.set_defaults(func=_cmd_scan)

    cer = sub.add_parser("certs", help="what could sign")
    cer.add_argument("--create", default="", metavar="SUBJECT",
                     help='make a self-signed certificate, e.g. --create "CN=Your Name"')
    cer.add_argument("--years", type=int, default=5)
    cer.add_argument("--out", default=".", help="where the .pfx and .cer are written")
    cer.set_defaults(func=_cmd_certs)

    sign = sub.add_parser("sign", help="sign artifacts, and record what was signed")
    sign.add_argument("paths", nargs="*", default=[])
    sign.add_argument("--repo", default="", help="scan this project and sign what it proposes")
    sign.add_argument("--artifacts", default="", help="sign what is in this directory")
    sign.add_argument("--cert", default="", help="thumbprint, a prefix of one, or part of a subject")
    sign.add_argument("--note", default="", help="recorded with each signing")
    sign.add_argument("--ledger", default="", help="where the record is kept")
    sign.add_argument("--output", default="", help="copy signed artifacts here as well")
    sign.add_argument("--trust", default=workflow.TRUST_NONE, choices=workflow.TRUST_CHOICES)
    sign.add_argument("--backend", default=backends.AUTO,
                      choices=(backends.AUTO,) + tuple(backends.known()),
                      help="which tool signs; auto takes the first one on this machine that can sign "
                           "and can also read a signature back")
    sign.add_argument("--force", action="store_true", help="sign a file that is already signed")
    sign.add_argument("--allow-untimestamped", action="store_true",
                      help="accept a signature that stops verifying when the certificate expires")
    sign.add_argument("--dry-run", action="store_true", help="show what would happen and stop")
    sign.set_defaults(func=_cmd_sign)

    check = sub.add_parser("check", help="compare the ledger against the files on disk")
    check.add_argument("--ledger", default="")
    check.add_argument("--json", action="store_true")
    check.set_defaults(func=_cmd_check)

    gate_parser = sub.add_parser(
        "gate", help="write the gate that travels with a signed package",
        description="Write the files a person runs when they pull this package: a notice, a check "
                    "of the signature the package carries, and one question before it installs.")
    gate_parser.add_argument("artifact", help="the signed file the gate will guard")
    gate_parser.add_argument("--cert", default="",
                             help="the identity to pin; without it, whoever signed the artifact")
    gate_parser.add_argument("--dir", default="", help="where to write the gate; beside the artifact by default")
    gate_parser.add_argument("--notice", default="", help="a notice file of your own")
    gate_parser.add_argument("--developer", default="its publisher",
                             help="the name used when no notice file is there to say it")
    gate_parser.set_defaults(func=_cmd_gate)

    tru = sub.add_parser("trust", help="show or change which trust stores hold a certificate")
    tru.add_argument("--cert", default="", help="thumbprint, a prefix of one, or part of a subject")
    tru.add_argument("--install", default=workflow.TRUST_NONE, choices=workflow.TRUST_CHOICES)
    tru.add_argument("--cer", default="", help="a public certificate file to install from")
    tru.add_argument("--dry-run", action="store_true")
    tru.set_defaults(func=_cmd_trust)

    mar = sub.add_parser(
        "mark",
        help="put an attribution mark where there is nowhere to sign",
        description="Signing is what a platform gives you; marking is text placed where it will "
                    "still be there. A format that has a signature slot is signed, not marked, "
                    "and this refuses to mark one -- see the README for why. A mark goes on "
                    "before anything signs the file, never after: a mark added later changes the "
                    "bytes and stops every signature over them from verifying.")
    mar.add_argument("paths", nargs="*", help="files to mark (a zip takes a comment)")
    mar.add_argument("--identity", default="",
                     help="a local JSON file naming who the mark belongs to; required, because a "
                          "mark that invents a name is not a mark")
    mar.add_argument("--year", default="", help="put a year in front of the primary name")
    mar.add_argument("--no-digest", action="store_true",
                     help="leave the hash out, marking the file as claimed but not as unaltered")
    mar.add_argument("--sector", default="",
                     help="write a 512-byte boot sector carrying the mark to this path, instead of "
                          "marking files")
    mar.add_argument("--floppy", default="",
                     help="the same sector as the boot record of a 1.44 MB image, for an emulator")
    mar.add_argument("--dry-run", action="store_true")
    mar.add_argument("--json", action="store_true")
    mar.set_defaults(func=_cmd_mark)
    dig = sub.add_parser(
        "digests",
        help="write the digest list a release ships, or check one",
        description="A list of '<digest>  <name>' lines, in the format sha256sum already reads. "
                    "For a format with nowhere inside itself to keep a signature, this list is "
                    "what gets signed, and whoever checks it has to trust one thing instead of "
                    "however many artifacts the release has.")
    dig.add_argument("paths", nargs="*", help="the artifacts to list")
    dig.add_argument("--root", default="",
                     help="names are written relative to this directory, with forward slashes, so "
                          "the list verifies on a machine that spells the separator differently")
    dig.add_argument("--out", default="", help="where to write it; standard output by default")
    dig.add_argument("--check", default="", metavar="LIST",
                     help="the other direction: verify the files this list names")
    dig.add_argument("--base", default="",
                     help="where to look for them; beside the list itself by default")
    dig.set_defaults(func=_cmd_digests)

    ver = sub.add_parser(
        "verify",
        help="check a signature that was kept apart from the bytes it covers",
        description="Read a detached PKCS#7 signature and compare the digest inside it with a "
                    "file. Two questions are reported apart: whether the signature holds under the "
                    "certificate it names, and whether the content it covers is this file.")
    ver.add_argument("signature", help="the detached signature (.p7, .p7b, .p7s)")
    ver.add_argument("--data", required=True, help="the file whose bytes it should cover")
    ver.set_defaults(func=_cmd_verify)
    return parser


def _cmd_mark(args: argparse.Namespace) -> int:
    """Put a mark where there is nowhere to sign -- and refuse where there is.

    The refusal is the design, not a missing feature. A PE, an MSI and a CAB all have a slot a
    signature goes in, so on those the attribution belongs in something the signature covers: a
    certificate subject, a version resource. Marking one anyway would put a claim that nothing
    vouches for beside a claim that something does, and the weaker one is the one a reader is
    likelier to believe. The mark exists for the formats that have no such slot.
    """
    try:
        primary, secondary = marks.names_from(args.identity)
    except ValueError as exc:
        print(str(exc))
        return 1
    if not primary:
        print("no identity: pass --identity <file> naming who the mark belongs to.")
        print("A mark is a claim of ownership, so it is an input and never a constant -- this "
              "tool ships neutral, and inventing a name here would be the one thing a mark "
              "must not do.")
        return 1

    if args.floppy or args.sector:
        out = args.floppy or args.sector
        body = marks.mark_line(primary=primary, secondary=secondary, year=args.year,
                               kind="boot-sector")
        try:
            size = (bootmark.write_image(out, body) if args.floppy
                    else bootmark.write(out, body))
        except (OSError, bootmark.MarkDoesNotFit) as exc:
            print(f"could not write {out}: {exc}")
            return 1
        report = {"path": out, "carrier": "boot sector" + (" in a 1.44 MB image" if args.floppy else ""),
                  "bytes": size, "line": body,
                  "strength": "visibility only -- anyone can write these bytes and nothing "
                              "vouches for them"}
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(f"{out}  ({size} bytes)")
            print(f"     carrier  : {report['carrier']}")
            print(f"     mark     : {body}")
            print(f"     strength : {report['strength']}")
        return 0

    if not args.paths:
        print("nothing to mark: name a file, or --sector <out> to build a boot sector.")
        return 1

    results, refused, failed = [], 0, 0
    for path in args.paths:
        if not os.path.isfile(path):
            print(f"{path}: no such file")
            failed += 1
            continue
        kind = pe.identify(path)
        carrier, word, work = marks.carrier_for(path, signable=pe.signable(kind))
        if carrier == marks.KIND_SIGNED:
            print(f"{os.path.basename(path)}: {pe.describe(kind)} -- {marks.REASON_SIGNED}")
            print("     put the attribution where the signature covers it (a certificate "
                  "subject, a version resource) and sign the file")
            refused += 1
            continue
        if work is None:
            print(f"{os.path.basename(path)}: {marks.REASON_NO_CARRIER}")
            failed += 1
            continue
        try:
            done = work(path, primary=primary, secondary=secondary, year=args.year,
                        digest=not args.no_digest, dry_run=args.dry_run)
        except (OSError, ValueError) as exc:
            print(f"{os.path.basename(path)}: {exc}")
            failed += 1
            continue
        results.append(done)
        if args.json:
            continue
        print(f"{os.path.basename(path)}: {'would mark' if args.dry_run else 'marked'} "
              f"as a {carrier} ({done['digest'][:16] + '...' if done['digest'] else 'no digest'})")

    if args.json:
        print(json.dumps({"marked": results, "refused": refused, "failed": failed},
                         ensure_ascii=False, indent=2))
    elif results or refused or failed:
        print(f"{len(results)} marked, {refused} refused (a format that can be signed), "
              f"{failed} not marked")
        if args.dry_run:
            print("dry run: nothing was written.")
    return 0 if not failed else 1


def _cmd_digests(args: argparse.Namespace) -> int:
    """Write the digest list a release ships beside its artifacts, or check one.

    One verb with two directions, the same way ``sign`` signs and records: a list nobody can check
    is a list somebody reads once. Both directions go through ``manifest``, because the format is
    the agreement -- a writer and a reader that each parse it their own way agree only until the
    first file with a space in its name.

    ``--out`` is opened with ``newline=""`` on purpose. The default translates a line feed into
    whatever this platform calls a line break, which on Windows would put carriage returns into a
    file whose entire value is that two machines produce the same bytes from it.
    """
    if args.check:
        try:
            with open(args.check, "r", encoding="utf-8", newline="") as handle:
                written = handle.read()
        except OSError as exc:
            print(f"{args.check}: {exc}", file=sys.stderr)
            return 2
        base = args.base or os.path.dirname(os.path.abspath(args.check))
        report = manifest.check(written, base)
        # Two different facts, printed under two different words: a file that was edited since the
        # list was written and a file that is not there call for two different repairs, and a single
        # "mismatch" line is what makes a person check the wrong one.
        for name in report.changed:
            print(f"changed: {name}")
        for name in report.missing:
            print(f"gone:    {name}")
        for problem in report.problems:
            print(problem, file=sys.stderr)
        print(report.describe())
        return 0 if report.ok else 1

    if not args.paths:
        print("nothing to list: name the artifacts, or --check <list> to verify one.", file=sys.stderr)
        return 2
    if args.root and not os.path.isdir(args.root):
        print(f"{args.root}: not a directory", file=sys.stderr)
        return 2
    for path in args.paths:
        if not os.path.isfile(path):
            print(f"{path}: no such file", file=sys.stderr)
            return 2

    body = manifest.build(args.paths, args.root or None)
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="") as handle:
            handle.write(body)
        print(f"{args.out}  ({len(body.splitlines())} file(s))")
    else:
        sys.stdout.write(body)
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    """Check a signature that was kept apart from the bytes it covers.

    Two questions live in a signature and this keeps them apart. The first is arithmetic: was this
    block produced by the key its certificate names, over the content it carries. The second is the
    reason a detached signature exists at all: is that content these bytes. A report that answered
    only the first would read as a pass on a file nothing ever compared.

    No Windows and no trust store, deliberately. "Was this signed by that certificate" and "does
    this machine trust that certificate" are different questions, and only the second one is policy
    -- which makes it the caller's.
    """
    for path in (args.signature, args.data):
        if not os.path.isfile(path):
            print(f"{path}: no such file", file=sys.stderr)
            return 2
    try:
        with open(args.signature, "rb") as handle:
            blob = handle.read()
        with open(args.data, "rb") as handle:
            data = handle.read()
    except OSError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    report = portable.verify_detached(blob, data)
    print(report.describe())
    return 0 if report.ok else 1


def command_names() -> list[str]:
    """The verbs this command line offers, read from the parser that defines them.

    For a caller that has to decide *before* parsing: the executable's entry point sends anything
    that is not a verb to the window, so it needs the set first. It used to hold its own literal set,
    and that literal fell one behind the first time a verb was added -- `mark` worked under
    `python -m onlysign` and reached the window from the built executable. A list that has to be kept
    in step by hand is a list that will not be, so this asks the parser instead of restating it.
    """
    for action in build_parser()._actions:                  # noqa: SLF001 - argparse offers no public
        if isinstance(action, argparse._SubParsersAction):  # way to ask what its subcommands are
            return sorted(action.choices)
    return []


def take_language(arguments: list[str]) -> tuple[list[str], str]:
    """Pull ``--lang`` out of the arguments wherever it appears.

    Doing it here rather than declaring the option on every subcommand is not laziness: argparse
    accepts an option before the command or on it, and never both, so a person typing
    ``onlysign gate x --lang zh`` would be told the argument is unrecognised if the option lived
    only on the top level. A flag that works in one of the two places it looks natural belongs in
    neither.
    """
    spoken, rest, index = "", [], 0
    while index < len(arguments):
        item = arguments[index]
        if item == "--lang" and index + 1 < len(arguments):
            spoken = arguments[index + 1]
            index += 2
            continue
        if item.startswith("--lang="):
            spoken = item.split("=", 1)[1]
            index += 1
            continue
        rest.append(item)
        index += 1
    return rest, spoken


def main(argv: list[str] | None = None) -> int:
    arguments, spoken = take_language(list(sys.argv[1:] if argv is None else argv))
    parser = build_parser()
    args = parser.parse_args(arguments)
    args.language = spoken

    # A person who typed a command is owed a sentence about what they just ran. A pipe is not, and
    # neither is anything asking for JSON -- a banner in a machine-readable stream is a bug, not
    # friendliness, so it appears only when somebody is watching and nothing was asked for in a
    # form that has to stay parseable.
    notice.show(quiet=("--json" in arguments or "--quiet" in arguments), spoken=spoken)

    if args.command == "sign" and not args.cert:
        print("--cert is required: signing names an identity, and none was named.", file=sys.stderr)
        print("Run 'onlysign certs' to see what is available.", file=sys.stderr)
        return 2
    if args.command == "trust" and not args.cert:
        print("--cert is required.", file=sys.stderr)
        return 2
    try:
        return int(args.func(args))
    except (LookupError, NotADirectoryError, PermissionError, ValueError) as exc:
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
