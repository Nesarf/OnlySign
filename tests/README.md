# Behaviour vectors

The same questions asked of every implementation of the engine. A case is a fixture and an
operation, plus what the operation must answer. The Python engine answers today; the C kernel will
answer later, and the point of this directory is that neither implementation owns the answer.

```
make-fixtures.py    writes fixtures/ from the formats themselves, importing nothing from onlysign/
fixtures/           the files the cases are asked about, committed, a couple of KB each
vectors.json        the cases
run-vectors.py      asks the Python engine, and a kernel if one is named, and reports where they differ
```

## The kernel is not asked to read this file

`vectors.json` is read by the harness, not by the kernel. The kernel's whole interface is a verb, a
path and one line on stdout:

```
onlysign-c sha256            < bytes        > hex digest
onlysign-c identify   <file>                 > pe | msi | cab | der | unknown
onlysign-c signable   <file>                 > yes | no
onlysign-c certificate_table <file>          > "1024 72" | none
onlysign-c strip      <file>                 > result=removed removed=72 size_after=1024
                                             > result=refused bytes_unchanged=yes
onlysign-c container_stream <file>           > sector=512 stream=4096
                                             > result=refused
```

That is deliberate. A JSON parser in C89 is several hundred lines, which is more code than the
arithmetic this whole layer exists for, and every line of it would be a line the old platform has
to compile before it can sign anything.

The interface above is the harness's shell, not the kernel's own shape. A harness runs on a machine
with a filesystem; a printer or a 1990s compiler target may have neither one nor enough memory to
hold a large file. So the kernel's internal entry point stays free to be a stream over a
caller-supplied buffer, and the file-path verbs are what a thin wrapper offers on the machines where
tests can run. Keeping those apart is not pedantry: a case must not quietly require a filesystem
from an implementation that was chosen because it has to work without one.

## Where each expectation comes from

Every case names its source, because "the test passed" means different things depending on it:

| `expect_from` | Meaning |
| --- | --- |
| `spec` | The value comes from the format itself or a published test vector. It is right independently of this code. |
| `generator` | The fixture builder computed it while writing the bytes. It is independent of the engine, so it catches an engine that drifted. |
| `engine` | Recorded from the Python engine. This one can only establish that two implementations agree, never that either is correct, and it says so per case rather than in a paragraph nobody reads. |

## Running it

```
python tests/make-fixtures.py            regenerate the fixtures (only needed after changing them)
python tests/run-vectors.py              ask the Python engine
python tests/run-vectors.py --kernel build/onlysign-c.exe
python tests/run-vectors.py --list
```

A kernel that is not named is reported as untested, not passed. A run that silently skipped half of
its own purpose reads exactly like a run that succeeded, which is the one failure mode a comparison
harness must not have.

## Adding a case

1. If it needs a file, add the builder to `make-fixtures.py` and run it. Do not copy a binary in by
   hand: a fixture nobody can regenerate is one that stops making sense the first time it is asked
   about.
2. Add the case to `vectors.json` with its `expect_from`, and say in `note` why the case exists if
   the answer is not obvious.
3. Teach `measure_python` and, if the kernel should answer it, `KERNEL_OPS` and `measure_kernel`.

## What belongs here

Anything both implementations must answer identically: what a file is, where its signature lives,
what removing that signature produces byte for byte, what a container's stream contains, what a
digest is.

Not here: anything that cannot be the same twice. A PKCS#7 signature carries a signing time, a
certificate chain and random padding, so two signings of one input differ. Signature *production*
is checked by its structure, in the engine's own self-test, not by byte comparison here. A case that
pretended otherwise would be a case that fails for a reason having nothing to do with a defect.
