# The C kernel, built by whatever C compiler this machine has.
#
#   make            build ../build/onlysign-c
#   make check      ask the behaviour vectors about it
#   make pier       assemble the entry stubs, link two of them, and ask tools/pier-check.py
#   make size       print the size, against the 100 KB the layer is held to
#
# `-std=c89 -pedantic` is not decoration. The layer exists for compilers from the 1990s, and a file
# that only compiles under a modern default has not met the requirement it was written for.
# Warnings are errors for the same reason: on a machine with one compiler and one build, a warning
# nobody reads is a warning that never existed.
#
# `cd c && make` is the expected invocation, because the output path is relative to this directory.

CC      ?= cc

# gmake predefines CC as `cc`, so `?=` never fires and a machine with only gcc -- this one -- fails
# at the first rule with a message about a program nothing installed. An unset CC therefore becomes
# gcc, which is what a compiler named `cc` would have been on most machines anyway. Override on the
# command line for anything else: `make CC=clang`.
ifeq ($(origin CC),default)
CC = gcc
endif

CFLAGS  ?= -std=c89 -pedantic -Wall -Wextra -Werror -O2
OUT     ?= ../build/onlysign-c

SOURCES  = cli.c kernel/sha256.c kernel/stream.c kernel/pe.c kernel/container.c \
           kernel/manifest.c
HEADERS  = kernel/kernel.h

# A Windows compiler appends .exe to whatever name it was given, so the binary `check` looks for is
# whichever of the two names actually exists. Expanded in the recipe rather than here, because the
# first build is what creates it. Without this, `make check` on this machine searched for a file
# nothing produces and reported a missing kernel for the kernel it had just built.
# Which name `check` looks for depends on the platform, not on which file happens to exist: a
# Windows build and a Linux build share this directory, so both names can be present at once, and
# picking the wrong one fails with "not a valid Win32 application" on Windows and with an
# exec-format error on Linux. `OS` is set by make on Windows and undefined elsewhere.
ifeq ($(OS),Windows_NT)
KERNEL_BIN ?= $(firstword $(wildcard $(OUT).exe $(OUT)))
else
KERNEL_BIN ?= $(firstword $(wildcard $(OUT) $(OUT).exe))
endif

# The output directory holds build products and is not in the repository, so a clean checkout has no
# build/ -- and the linker does not create it. The failure reads "cannot open output file", which
# sounds like a permission problem and is a missing directory. This only ever shows up in a clean
# checkout, which is to say in CI: every machine that has built before already has the directory.
ifeq ($(OS),Windows_NT)
OUT_DIR       = $(subst /,\,$(patsubst %/,%,$(dir $(OUT))))
MAKE_OUT_DIR  = if not exist "$(OUT_DIR)" mkdir "$(OUT_DIR)"
else
MAKE_OUT_DIR  = mkdir -p $(dir $(OUT))
endif

$(OUT): $(SOURCES) $(HEADERS)
	@$(MAKE_OUT_DIR)
	$(CC) $(CFLAGS) -o $(OUT) $(SOURCES)

check: $(OUT)
	python ../tests/run-vectors.py --kernel $(KERNEL_BIN)

pier:
	nasm -f win64 stub/win64-call.asm -o ../build/win64-call.obj
	nasm -f win64 stub/win64-tail.asm -o ../build/win64-tail.obj
	nasm -f win32 stub/win32-cdecl.asm -o ../build/win32-cdecl.obj
	$(CC) $(CFLAGS) -I . -o ../build/pier-call stub/pier-check.c kernel/sha256.c kernel/stream.c ../build/win64-call.obj
	$(CC) $(CFLAGS) -I . -o ../build/pier-tail stub/pier-check.c kernel/sha256.c kernel/stream.c ../build/win64-tail.obj
	../build/pier-call
	../build/pier-tail
	python ../tools/pier-check.py

# Not `ls -l`: that is a POSIX tool, and on Windows the recipe failed before printing anything, so the
# rule in README.md ("one executable, 100 KB is the target") had no target that measured it. The tool
# it runs reports the size of the file rather than binutils' section sizes, and exits non-zero when the
# target is exceeded -- a size that only prints is a size nobody enforces.
size: $(OUT)
	python ../tools/kernel-size.py $(KERNEL_BIN)

# `rm -f` is a POSIX tool, so this failed on Windows for the same reason `size` did -- and the way it
# failed was worse: a recipe make cannot run stops the target, so `make clean` did nothing at all and
# said nothing about why. Two names rather than one, because a Windows build and a Linux build share
# this directory and differ only by the suffix. Whichever name is absent is skipped silently, which is
# what `-f` was doing on the other side.
ifeq ($(OS),Windows_NT)
clean:
	@if exist "$(OUT)" del /q "$(OUT)"
	@if exist "$(OUT).exe" del /q "$(OUT).exe"
else
clean:
	@rm -f $(OUT) $(OUT).exe
endif

.PHONY: check pier size clean
