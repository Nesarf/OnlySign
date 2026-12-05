# The pier

One entry stub per target architecture, and the only assembly in this repository.

C depends on a compiler and Rust depends on LLVM; assembly is the one layer that is independent of
both. So when a platform's calling convention is not the one C assumes -- 16-bit DOS, for instance,
where everything arrives in registers and segments rather than on a stack frame -- the adaptation
lives here and nowhere else. Changing platform changes the stub; everything above it stays. That is
what turns "several hosts times several devices" from a matrix into a sum.

## What a stub may do

Three things, and the list is closed:

1. move the arguments from the caller's convention into the one the C function expects
2. call it
3. move the result back

## What a stub may not do

```
business logic      none
format knowledge    none -- no offset, no signature table, no header field, no length
string constants    none
lifetime            no allocation, no files, no clock, no output other than the return
```

Sixty lines is the ceiling, not a target. A stub that needs more than that has taken on a job that
belongs to the C layer, and the answer is to move the job rather than to raise the ceiling.

## How a stub is judged

Equivalence. The same C layer linked against two different stubs must produce identical output for
identical input, byte for byte, over the whole vector set. That is what turns "the stub only moves
arguments" from a claim into something a machine can check -- and it is the only check that can
catch a stub quietly doing arithmetic of its own.

The second judgement is area: the line count is read at review, because no test can tell a stub
that does too much from one that does it well.

## How it is checked, and where that stops

Two levels, and the second one is honest about its limit:

- **linking and disassembly** -- any machine can do this, so it goes in CI.
- **execution** -- only in an emulator, and only for the architectures an emulator exists for here.
  This is the same tier as `tools/boot-check.py`, which runs a boot sector under QEMU rather than on
  real firmware.

A stub that is linked and disassembled but never executed has been checked for shape rather than for
behaviour. This file says so, so that a green run does not imply more than it did.

## What is here now

```
pier.h              the argument block and the one exported name, shared by the stubs and the driver
win64-call.asm      x86-64 Windows: three fields into rcx/rdx/r8, then a call
win64-tail.asm      the same three through r11/r10/r9, leaving through a jump
win32-cdecl.asm     i386: the same three onto the stack, and the caller pops
pier-check.c        asks the C layer directly and through the stub, and compares the two digests
```

`python tools/pier-check.py` asks the four questions this file lists: sixty lines, no string
constant, only instructions that move a value or transfer control, and one outside symbol per
target. `cd c && make pier` links two of the three and runs them over six inputs each.

**The first thing the second stub did was fail.** `win64-tail.asm` leaves through a jump rather than
a call, which is legal only because there is nothing left to do -- and it returned 32, six times,
turning six passing cases into six failures. The C entry it jumped into was declared `void`, so
there was no result for the stub to carry back and the register it carried held whatever happened to
be there. Declaring `os_sha256_of` as returning 0 is what makes a tail jump a correct way to move
the result back instead of a way to move garbage.

Two of the three are executed and one is not. This machine has nasm and objdump and no multilib
compiler, so `win32-cdecl.asm` is assembled and disassembled and judged on shape, while the two
Win64 stubs are linked and run. That is the split this file already predicted, and the sentence
below about green runs still applies to the third.

## Naming

The word is `pier` rather than `port`: a pier is where a crossing changes its means of travel and
the cargo does not change. The kernel and its callers are the cargo; the platform is the water.
