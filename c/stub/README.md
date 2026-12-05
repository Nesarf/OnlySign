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

## Naming

The word is `pier` rather than `port`: a pier is where a crossing changes its means of travel and
the cargo does not change. The kernel and its callers are the cargo; the platform is the water.
