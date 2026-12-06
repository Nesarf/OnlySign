# OnlySign：本机签名器与它自己的证据链 - OPB

Overview of the Project and Blueprints. One page, read before the index.

## What this is

A local signer for build artifacts, and the record of what it signed. It is for one person on one
machine who has to hand somebody a file and be able to say later which certificate signed it, when,
and what the bytes were before. It replaces two habits: signing by hand with `signtool` and trusting
memory for what was signed, and treating a signature as proof without ever having checked what it
covers.

## Blueprints

Two sides divided by what the target machine can run, not by preference. Each answers the same 32
behaviour vectors; that file is the contract, not shared code.

- **The development-machine side** - `onlysign/`, 13,362 lines of Python: the engine (scan, sign,
  check, gate, trust, mark), the window that only draws what the engine already decided, the ledger,
  the command line, and the tools that build and publish. **Built.**
- **The restricted-machine side** - `c/`, 1,366 lines of C89: the parts that have to agree byte for
  byte and must compile where nothing else will - digest, PE and compound-file parsing, signature
  slots, the manifest line. **Built**, 32 vectors, no disagreements.
- **The entry stubs** - `c/stub/`, three files of assembly, the only assembly in the tree, one per
  target architecture. **Two of three run**; the third is assembled and disassembled only, because
  this machine has no multilib, no clang and no qemu.
- **Signing on a machine without Windows** - a contract in `backend.py` and two Windows
  implementations. **Not built.** The contract is the deliverable so far.
- **Verification without Windows** - `der.py` and `portable.py`, RSA PKCS#1 v1.5 with no dependency
  and no trust store. **Built**, checked against three real signatures.

## Where it stands

23 goals, all done, 0 open. The engine passes 66 checks; the window passes 15 (13 in CI, 2 reported
untested because they want a timestamp authority); both implementations agree on all 32 behaviour
vectors. The Linux CI job and the window job both run on every push, and both have passed there.

What does not work, stated plainly: signing needs Windows (PowerShell's `Set-AuthenticodeSignature`
or `signtool`); the third entry stub has never been executed; a MSI that is signed twice grows by
about 13 KB each time, because clearing the directory entry does not free the sectors; and
publishing a detached signature still belongs to an external tool, though verifying one does not.

The next thing to be done is the one this session argued about and did not start: moving the ledger
into the C side would show what "the core is C" costs, and the ledger is the cheapest slice of it -
no Windows API, no GUI, no network.

## How it is judged

- `python onlysign/selftest.py` - 66 checks of the engine in a scratch directory. It is also the
  guard that keeps this repository's own page honest about its numbers.
- `cd c && mingw32-make check` - builds the C kernel under `-std=c89 -pedantic -Werror` and asks it
  the same 32 vectors as the Python engine.
- `cd c && mingw32-make pier` - assembles the three entry stubs and runs the two that link.
- `python tools/gui_smoke.py --offline` - 13 of the window's 15 checks, the two that need a timestamp
  authority reported as untested rather than failed.
- `.github/workflows/selftest.yml` - the same suites on a GitHub runner, under both Windows
  PowerShell 5.1 and PowerShell 7.

## Where to start reading

1. `README.md` - what the tool promises, in the order a user meets it. Start here because the rest
   of the tree is arranged to keep this page true; there is a check whose whole job is that it stays
   true.
2. `onlysign/cli.py` - the command line, which is the engine with a keyboard instead of a window.
   Seven verbs, and the note on why each one is named after the question rather than the tool.
3. `onlysign/engine/workflow.py` - what actually happens between a plan and a signed file, including
   what is refused and why.
4. `c/kernel/kernel.h` - the whole C interface in one file: a stream, four field readers, and the
   verbs. Read this before `c/`'s sources; the comments say which mistakes each function exists to
   prevent.
5. `tests/vectors.json` - the contract between the two implementations, with `expect_from` on every
   case saying whether the expectation came from a specification, a generator, or the engine itself.
