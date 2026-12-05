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
cli.c               the file-path wrapper: open, seek, print one line
```

Built with `-std=c89 -pedantic -Wall -Wextra -Werror`, which is the rules section above turned into
a command. 31,744 bytes stripped; 1,178 lines of C.

All six verbs answer, and all 23 cases in `tests/vectors.json` agree with the Python engine byte for
byte -- `cd c && make check`. Two facts about that agreement are worth stating plainly, because a
green line hides both:

**The vectors establish agreement, never correctness.** A case whose `expect_from` is `engine` was
recorded from the Python side, so a shared mistake would agree with itself. Most of these cases are
`generator` or `spec` and do not have that weakness; the ones that do say so in the file.

**The kernel decides, the wrapper acts.** Removing a signature means writing, and this layer only
reads. `os_plan_strip` returns what removing it would amount to -- truncate, clear one entry, or
refuse -- and `cli.c` carries the plan out. A device with no filesystem can implement the first half
and skip the second.

`detached` from the list above is the one thing described there and not built here: the manifest and
signature form for formats with nowhere to sign belongs to the `detached-signing` goal, and writing
it before that goal has decided its shape would be guessing.

## Where the entry point goes

`stub/` holds one entry stub per target architecture: the only assembly in this repository, and the
place where a platform's calling convention is adapted to the one the C function expects. See
`stub/README.md` for what a stub may and may not do.

The kernel's own entry point is deliberately not a file path. A printer has no filesystem, so the
kernel takes a stream over a caller-supplied buffer; the file-path verbs that `tests/README.md`
describes are what a thin wrapper offers on the machines where tests can run.
