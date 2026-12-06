# The C layer

The bottom of this toolchain, for machines that cannot compile anything else: one C compiler, no
C++ runtime, memory counted in kilobytes, no assumption that `malloc` exists, and not always a
filesystem.

## What belongs here

What has to agree byte for byte, and nothing more:

```
digest      the SHA-256 of a run of bytes
pe          what the file is, where its certificate table lives, what removing it produces
container   the stream inside a compound file
detached    the manifest-and-signature form for formats with nowhere to sign
```

Not here: the window, the ledger, certificate management, the release flow. Those stay in the
Python engine, because they need a filesystem, a network and a person, and the machines this layer
exists for have none of the three.

## Why C rather than something newer

The argument is not speed. It is that the target platforms have exactly one compiler, and it is a C
compiler. Rust's compiler does not run on them. C++ brings a runtime and a standard library that
would not fit. C89 or C99 is the widest thing that still compiles everywhere, and the older of the
two is the one to aim at when a choice has to be made.

Rust was considered for the top of this toolchain and is not used there either. It would give a
single small executable on desktop platforms, which is a real gain, but it does not reach the
1.2 MB floppy that this layer exists for -- and the Python engine already runs on the desktops.

## The rules this layer is held to

```
standard    C89 or C99, no extension a 1990s compiler would refuse
memory      64 KB of clear RAM, no assumption that malloc exists
size        one executable, 100 KB is the target
agreement   byte for byte with the Python engine, per tests/vectors.json
```

The last one is the important one, and it is why `tests/` exists. A second implementation that
merely works is a second implementation that will drift; the vectors are there so that drifting is
a failing check rather than a discovery made later, on a machine nobody can debug.

## What is here now

```
kernel/kernel.h     the whole interface: a stream, four field readers, and the verbs
kernel/sha256.c     the digest, from FIPS 180-4
kernel/stream.c     bounded reads and the two little-endian readers
kernel/pe.c         what a file is, where its signature lives, what removing it amounts to
kernel/container.c  the signature stream inside a compound file
kernel/manifest.c   one line of a digest list: its format, and one comparison of two digests
cli.c               the file-path wrapper: open, seek, print one line
```

Built with `-std=c89 -pedantic -Wall -Wextra -Werror`, which is the rules section above turned into
a command. `make size` prints the size against the 100 KB target; the figure depends on the target,
because a Windows PE carries headers and sections that a stripped Linux binary does not. 33,294 bytes
is the Linux one with symbols stripped, the Windows build measures 80,944, and this is 1,366 lines of
C in `cli.c` and `kernel/` -- `stub/pier-check.c` adds 70 more for the entry-stub driver.

All eight verbs answer, and all 32 cases in `tests/vectors.json` agree with the Python engine byte
for byte -- `cd c && make check`. Two facts about that agreement are worth stating plainly, because a
green line hides both:

**The vectors establish agreement, never correctness.** A case whose `expect_from` is `engine` was
recorded from the Python side, so a shared mistake would agree with itself. Most of these cases are
`generator` or `spec` and do not have that weakness; the ones that do say so in the file.

**The kernel decides, the wrapper acts.** Removing a signature means writing, and this layer only
reads. `os_plan_strip` returns what removing it would amount to -- truncate, clear one entry, or
refuse -- and `cli.c` carries the plan out. A device with no filesystem can implement the first half
and skip the second.

`plan_strip` is that first half with the second removed: it prints which of the four answers
`os_plan_strip` gave and writes nothing. It exists as a verb so the split can be checked rather than
asserted -- `onlysign-c plan_strip tests/fixtures/pe32-stale-entry.exe` prints `plan=refuse`, which
is the answer that tells a printer to leave the bytes alone. `strip` cannot show that, because it
acts on the plan before anything is printed.

`detached` from the list above is here in the half this layer can hold, and the other half is out
of reach for a reason rather than a schedule. The manifest -- one line of `64 lowercase hex, two
spaces, a name` -- is `kernel/manifest.c`, and it is exactly the part that has to agree byte for
byte with `onlysign/manifest.py`: which lines are the format, and whether a digest is a stream's.
The signature over that list is PKCS#7, which needs RSA, and a machine counting memory in kilobytes
cannot do that arithmetic -- a verifier that takes minutes per file is a verifier nobody runs. So
the signing and the verifying of the list stay on the Python side, which is the same boundary
`portable-verify` draws when it says the verifier can leave Windows and the signer cannot.

## Where the entry point goes

`stub/` holds one entry stub per target architecture: the only assembly in this repository, and the
place where a platform's calling convention is adapted to the one the C function expects. See
`stub/README.md` for what a stub may and may not do.

The kernel's own entry point is deliberately not a file path. A printer has no filesystem, so the
kernel takes a stream over a caller-supplied buffer; the file-path verbs that `tests/README.md`
describes are what a thin wrapper offers on the machines where tests can run.
