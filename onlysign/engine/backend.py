"""Three questions, and which of them a backend can answer.

The engine asks the operating system for three different things and used to bundle the answers with
the question: sign this file, read the signature this file carries, tell me whether this machine
trusts it. All three arrive from one library today, so they travel together by accident rather than
by nature. They are separable, and one of them is going to be absent first -- the third asks a trust
store to make a judgement, so a machine that can sign cannot necessarily answer it at all. A machine
with no Windows on it can sign and cannot answer either of the other two, and that is a fact worth
reporting, not a reason to fail.

So a backend is a name, a claim about which of the three it can do, and -- for each one it cannot do
-- the sentence that says why. The absent one is a value a caller can ask about before it commits to
a plan. That is the whole point of saying so up front: an engine that discovers its backend cannot
read a signature *after* it has begun signing has already made a decision it cannot justify.

Nothing in this module knows about Windows, PowerShell or signtool. Concrete backends register
themselves from the modules that do, which keeps the dependency pointing one way: the engine asks
`select()` for something that satisfies what this run needs, and never asks what it got.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

# The three verbs. They are named for the question rather than for the tool that answers it, so a
# backend on another platform can answer them with whatever it has -- or decline in the same words.
SIGN = "sign"                 # put a signature into the file
READ = "own-signature"        # read the signature the file carries, consulting no catalogue
VERDICT = "trust-verdict"     # ask this machine whether it trusts what it sees

ACTIONS = (SIGN, READ, VERDICT)

# The verbs above are identifiers. These are the words a sentence can use, kept beside them so that
# a message assembled from a verb reads as a sentence rather than as a field name -- "nothing here
# can read a signature" instead of "nothing here can own-signature".
SPOKEN = {SIGN: "sign", READ: "read a signature", VERDICT: "answer for trust"}


def natural(verb: str) -> str:
    """The verb as a person would say it, for a message that has to read as one."""
    return SPOKEN.get(verb, verb)


AUTO = "auto"


class BackendUnavailable(LookupError):
    """A backend was asked for something it had already said it could not do.

    Carrying the verb and the reason as fields rather than folding them into one message, because
    callers do two different things with them: print the sentence, or pick a different backend and
    say which verb drove the choice.
    """

    def __init__(self, backend_name: str, verb: str, why: str):
        self.backend_name = backend_name
        self.verb = verb
        self.why = why
        super().__init__(f"{backend_name} cannot {natural(verb)}: {why}")


@dataclass(eq=False)
class Backend:
    """One way of answering the three questions, with an honest account of the gaps.

    ``actions`` maps a verb to the callable that performs it. A verb that is missing from that map
    must appear in ``why_not`` -- ``report()`` fills the gap with a blunt sentence if it does not,
    so a backend that forgets to explain itself reads as unexplained rather than as capable.
    """

    name: str
    label: str
    actions: Mapping[str, Callable[..., Any]] = field(default_factory=dict)
    why_not: Mapping[str, str] = field(default_factory=dict)
    # Where this backend came from, when it was chosen rather than named. Empty for a named one.
    chosen_because: str = ""

    def can(self, verb: str) -> bool:
        return verb in self.actions

    def why(self, verb: str) -> str:
        """Why this backend cannot do ``verb``; the empty string when it can."""
        if verb in self.actions:
            return ""
        return self.why_not.get(verb) or f"{self.name} does not implement {natural(verb)}"

    def require(self, verb: str) -> Callable[..., Any]:
        """The callable for ``verb``, or a refusal that names the backend, the verb and the reason."""
        action = self.actions.get(verb)
        if action is None:
            raise BackendUnavailable(self.name, verb, self.why(verb))
        return action

    def missing(self) -> list[str]:
        return [verb for verb in ACTIONS if verb not in self.actions]

    def satisfies(self, needs: Iterable[str]) -> bool:
        return all(need in self.actions for need in needs)

    def report(self) -> dict[str, str]:
        """What this backend claims, verb by verb -- one line per question, for a preview or a ledger."""
        return {verb: ("yes" if verb in self.actions else self.why(verb)) for verb in ACTIONS}

    def describe(self) -> str:
        """One sentence: what it is called, and which questions it cannot answer."""
        missing = self.missing()
        if not missing:
            return f"{self.label} ({self.name}): signs, reads its own signature, and answers for trust"
        parts = "; ".join(f"cannot {natural(verb)} -- {self.why(verb)}" for verb in missing)
        return f"{self.label} ({self.name}): {parts}"


# --- the registry ------------------------------------------------------------- #

# A factory rather than a value, because probing a machine can cost a subprocess and only the
# backends this run actually considers should pay it.
_FACTORIES: dict[str, tuple[int, Callable[[], Backend]]] = {}


def register(name: str, factory: Callable[[], Backend], *, priority: int = 100) -> None:
    """Make ``name`` selectable. Lower priority is tried first by ``AUTO``."""
    _FACTORIES[name] = (priority, factory)


def known() -> list[str]:
    """Every registered name, in the order ``AUTO`` would try them."""
    return [name for name, _ in sorted(_FACTORIES.items(), key=lambda item: (item[1][0], item[0]))]


def get(name: str) -> Backend:
    """The backend called ``name``, whether or not it can do anything."""
    if name not in _FACTORIES:
        raise KeyError(f"no backend called {name!r}; this build registers: {', '.join(known()) or 'none'}")
    return _FACTORIES[name][1]()


def select(name: str = AUTO, *, needs: Iterable[str] = (SIGN, READ)) -> Backend:
    """The backend this run should use.

    A named backend is returned as it is, gaps and all: the caller asked for that one, so the honest
    answer is that object and its account of itself, not a substitution. ``AUTO`` walks the
    registered backends in priority order and takes the first that satisfies every verb in ``needs``.

    When nothing satisfies ``needs``, the one that satisfies the most is returned and its gaps say
    the rest. Returning an incapable backend rather than raising is deliberate: the caller is about
    to print a plan, and "no backend on this machine can sign" belongs in that plan, in the same
    place as the file list and the certificate.
    """
    needs = tuple(needs)
    if name != AUTO:
        return get(name)

    best: Backend | None = None
    best_score = -1
    for candidate_name in known():
        candidate = _FACTORIES[candidate_name][1]()
        if candidate.satisfies(needs):
            candidate.chosen_because = (f"the first of {', '.join(known())} that can do "
                                        f"{', '.join(needs)}")
            return candidate
        score = len([verb for verb in needs if verb in candidate.actions])
        if score > best_score:
            best, best_score = candidate, score

    if best is None:
        raise KeyError("no signing backend is registered in this build")
    best.chosen_because = (f"nothing on this machine can do {', '.join(needs)}; this one can do "
                           f"{', '.join(sorted(best.actions)) or 'none of them'}")
    return best


# --- the backend for a machine that has nothing -------------------------------- #

def absent(reason: str, *, name: str = "none", label: str = "no usable backend") -> Backend:
    """A backend that answers all three questions with the same refusal.

    It exists so that "this machine cannot sign" is a value the engine can carry through the same
    path as any other backend, instead of a branch every caller has to remember to take. Several
    places used to raise here -- one of them after the file had already been signed.
    """
    return Backend(name=name, label=label, actions={}, why_not={verb: reason for verb in ACTIONS})
