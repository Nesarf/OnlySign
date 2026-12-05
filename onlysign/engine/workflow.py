"""Turning a decision into a signing run.

Everything above this module answers one question. This one puts the answers in order, and the order
is the part with a rule in it:

* **signing comes last.** An Authenticode signature covers the file, so anything that rewrites the
  file afterwards destroys it. Nothing in this workflow touches a signed artifact except to copy it
  somewhere else, and a copy is a new file with its own record;
* **the record is written after the file is signed, from hashes taken before and after**, because
  "which bytes did we sign" and "what was the build" are different questions with different answers;
* **a copy is recorded as a relocation, not by rewriting the signing record.** The chain is only
  worth something while past lines are never rewritten, so "where it went" is a new line. It also
  keeps the honest answer to both questions: it was signed *there*, and it lives *here* now;
* **trust is installed after signing, never before.** The artifacts are the point; if the store
  refuses, the work is not lost.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from . import backend as backends
from . import certs, ledger, pe, signer, trust

TRUST_NONE = "none"
TRUST_USER_PUBLISHERS = "user-publishers"
TRUST_USER_ROOT = "user-root"
TRUST_USER_BOTH = "user-both"
TRUST_MACHINE_BOTH = "machine-both"

TRUST_CHOICES = (TRUST_NONE, TRUST_USER_PUBLISHERS, TRUST_USER_ROOT, TRUST_USER_BOTH,
                 TRUST_MACHINE_BOTH)

TRUST_DESCRIPTION = {
    TRUST_NONE: "leave the trust stores alone",
    TRUST_USER_PUBLISHERS: "this account: a statement about the publisher, which changes no verdict",
    TRUST_USER_ROOT: "this account: the trust anchor, so signatures verify here (Windows asks once)",
    TRUST_USER_BOTH: "this account: both stores, which is what the prompt is for",
    TRUST_MACHINE_BOTH: "every account on this machine: both stores, needs an elevated session",
}


@dataclass
class Plan:
    paths: list[str] = field(default_factory=list)
    thumbprint: str = ""
    note: str = ""
    ledger_path: str = ""
    timestamp_authorities: tuple[str, ...] = signer.DEFAULT_TIMESTAMP_AUTHORITIES
    allow_untimestamped: bool = False
    force: bool = False
    backend: str | backends.Backend = backends.AUTO
    output_dir: str = ""
    trust: str = TRUST_NONE

    def certificate(self) -> certs.Certificate:
        found = certs.find(self.thumbprint)
        if found is None:
            raise LookupError(f"no certificate with the thumbprint {self.thumbprint} on this machine")
        return found

    def ledger_at(self) -> str:
        return self.ledger_path or os.path.join(os.getcwd(), ".onlysign", "signings.ndjson")


@dataclass
class Outcome:
    results: list[signer.SignResult] = field(default_factory=list)
    records: list[dict] = field(default_factory=list)
    copies: list[tuple[str, str]] = field(default_factory=list)
    trust_written: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def signed(self) -> list[signer.SignResult]:
        return [r for r in self.results if r.ok]

    @property
    def skipped(self) -> list[signer.SignResult]:
        return [r for r in self.results if r.skipped]

    @property
    def failed(self) -> list[signer.SignResult]:
        return [r for r in self.results if not r.ok and not r.skipped]

    def summary(self) -> str:
        return (f"{len(self.signed)} signed, {len(self.skipped)} skipped, "
                f"{len(self.failed)} failed, {len(self.copies)} copied")


def resolve_backend(plan: Plan) -> backends.Backend:
    """The backend this plan would sign with, resolved once so preview and execute agree.

    Both callers go through here rather than each doing its own lookup, because the interesting
    failure -- "this machine cannot do the job" -- has to be visible in the preview and fatal in the
    execution. Two lookups would be two chances for those to disagree.
    """
    if isinstance(plan.backend, backends.Backend):
        return plan.backend
    return backends.select(plan.backend, needs=(backends.SIGN, backends.READ))


def _signing_state(chosen: backends.Backend, path: str, kind: str, force: bool) -> tuple[str, str]:
    """What this file looks like now, and what would happen to it: (state, mark).

    Reading goes through the backend too, so a preview never claims more than the run could deliver.
    A backend that cannot read leaves the state unknown rather than guessing "unsigned" -- guessing
    there is what would let a preview promise a signing that the run then refuses.
    """
    if not chosen.can(backends.READ):
        return "unknown: this backend cannot read a signature", "would refuse"
    try:
        own = chosen.require(backends.READ)(path)
    except Exception as exc:                                  # noqa: BLE001 - a preview, not a step
        return f"unknown: reading the signature failed ({exc})", "would refuse"
    state = f"already signed by {own.subject}" if own.present else "unsigned"
    mark = "would sign" if (pe.signable(kind) and not own.present) or force else "would skip"
    return state, mark


def preview(plan: Plan) -> list[str]:
    """What would happen, in words, without touching anything."""
    lines: list[str] = []
    certificate = plan.certificate()
    lines.append(f"certificate : {certificate.subject}")
    lines.append(f"              {certificate.thumbprint}"
                 f"  ({'expired' if certificate.expired else str(certificate.days_left()) + ' days left'})")
    if not certificate.permits_code_signing:
        lines.append("              WARNING: this certificate does not permit code signing")
    chosen = resolve_backend(plan)
    lines.append(f"backend     : {chosen.describe()}")
    if chosen.chosen_because:
        lines.append(f"              chosen because {chosen.chosen_because}")
    for verb in (backends.SIGN, backends.READ):
        if not chosen.can(verb):
            # Said here, in the plan, because this is the last moment before a file is touched. The
            # two verbs are required for different reasons and both are worth naming: signing is the
            # job, and reading is how the engine knows not to append a second signature.
            lines.append(f"              this run needs to {backends.natural(verb)}, which it cannot: "
                         f"{chosen.why(verb)}")
    lines.append(f"ledger      : {plan.ledger_at()}")
    if plan.output_dir:
        lines.append(f"copies go to: {plan.output_dir}")
    lines.append(f"trust       : {plan.trust} -- {TRUST_DESCRIPTION.get(plan.trust, '?')}")
    if plan.allow_untimestamped:
        lines.append("timestamps  : NOT REQUIRED -- a signature without one stops verifying when the "
                     "certificate expires")
    else:
        lines.append(f"timestamps  : {', '.join(plan.timestamp_authorities)} in order")
    lines.append("")
    for path in plan.paths:
        if not os.path.isfile(path):
            lines.append(f"  MISSING  {path}")
            continue
        kind = pe.identify(path)
        state, mark = _signing_state(chosen, path, kind, plan.force)
        lines.append(f"  {mark:<12} {os.path.basename(path)}  [{pe.describe(kind)}, {state}]")
    return lines


def execute(plan: Plan, *, dry_run: bool = True,
            progress: Callable[[str], None] | None = None) -> Outcome:
    """Carry out a plan. With ``dry_run`` the files are not touched and the ledger is not written."""
    say = progress or (lambda _message: None)
    outcome = Outcome()
    if dry_run:
        raise ValueError("execute() is the real thing; use preview() for a dry run")

    # Refused once, before the first file is touched. `sign_file` refuses the same way per file, but
    # a run that cannot possibly work should say so once rather than N times, and should not create
    # a copy directory first for a run that is going to sign nothing. It goes before the certificate
    # lookup on purpose: whether this machine can sign at all is a more basic fact than whether the
    # named certificate happens to be installed.
    chosen = resolve_backend(plan)
    if not chosen.can(backends.SIGN):
        outcome.notes.append(f"nothing on this machine can sign: {chosen.why(backends.SIGN)}")
        return outcome

    certificate = plan.certificate()
    destination = plan.output_dir
    if destination:
        os.makedirs(destination, exist_ok=True)

    for path in plan.paths:
        say(f"signing {os.path.basename(path)}")
        result = signer.sign_file(
            path, thumbprint=plan.thumbprint,
            timestamp_authorities=plan.timestamp_authorities,
            allow_untimestamped=plan.allow_untimestamped, force=plan.force,
            backend=chosen)
        outcome.results.append(result)

        if result.skipped:
            say(f"  skipped: {result.skipped}")
            continue
        if not result.ok:
            say(f"  failed: {result.error}")
            continue

        record = result.to_record(note=plan.note)
        stored = ledger.append(plan.ledger_at(), record)
        outcome.records.append(stored)
        say(f"  signed and recorded ({result.timestamp_authority or 'no timestamp'})")
        if result.repaired:
            # Said out loud rather than left in the record: the bytes that were signed are not the bytes
            # the caller handed over. A stale certificate-table entry had to be cleared first, because a
            # file in that state cannot be timestamped at all -- see `pe._entry_claims_no_certificate`.
            say("    note: a stale certificate-table entry was cleared first; that repair is in the record")

        if destination:
            target = os.path.join(destination, os.path.basename(path))
            if os.path.abspath(target) != os.path.abspath(path):
                shutil.copy2(path, target)
                outcome.copies.append((path, target))
                ledger.append(plan.ledger_at(), {
                    "t": record["t"],
                    "event": ledger.RELOCATED_EVENT,
                    "file": record["file"],
                    "to": os.path.abspath(target),
                    "name": record["name"],
                    "sha256_signed": record["sha256_signed"],
                    "note": "a copy of the signed artifact",
                })
                say(f"  copied to {target}")

    if plan.trust != TRUST_NONE:
        scope = trust.SCOPE_MACHINE if plan.trust == TRUST_MACHINE_BOTH else trust.SCOPE_USER
        publishers = plan.trust in (TRUST_USER_PUBLISHERS, TRUST_USER_BOTH, TRUST_MACHINE_BOTH)
        roots = plan.trust in (TRUST_USER_ROOT, TRUST_USER_BOTH, TRUST_MACHINE_BOTH)
        try:
            outcome.trust_written = trust.install(plan.thumbprint, scope=scope,
                                                 publishers=publishers, roots=roots)
            for store in outcome.trust_written:
                say(f"installed trust in {store}")
        except (PermissionError, ValueError) as exc:
            outcome.notes.append(f"trust was not installed: {exc}")
            say(f"trust was not installed: {exc}")
        outcome.notes.append(trust.verdict(plan.thumbprint))

    return outcome


def describe_outcome(outcome: Outcome) -> Iterable[str]:
    for line in outcome.notes:
        yield line
    if outcome.failed:
        yield ""
        yield "failed:"
        for result in outcome.failed:
            yield f"  {os.path.basename(result.path)}: {result.error}"
    if outcome.skipped:
        yield ""
        yield "skipped:"
        for result in outcome.skipped:
            yield f"  {os.path.basename(result.path)}: {result.skipped}"
