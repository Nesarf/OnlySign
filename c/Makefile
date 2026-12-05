# The C kernel, built by whatever C compiler this machine has.
#
#   make            build ../build/onlysign-c
#   make check      ask the behaviour vectors about it
#   make size       print the size, against the 100 KB the layer is held to
#
# `-std=c89 -pedantic` is not decoration. The layer exists for compilers from the 1990s, and a file
# that only compiles under a modern default has not met the requirement it was written for.
# Warnings are errors for the same reason: on a machine with one compiler and one build, a warning
# nobody reads is a warning that never existed.
#
# `cd c && make` is the expected invocation, because the output path is relative to this directory.

CC      ?= cc
CFLAGS  ?= -std=c89 -pedantic -Wall -Wextra -Werror -O2
OUT     ?= ../build/onlysign-c

SOURCES  = cli.c kernel/sha256.c kernel/stream.c kernel/pe.c kernel/container.c
HEADERS  = kernel/kernel.h

$(OUT): $(SOURCES) $(HEADERS)
	$(CC) $(CFLAGS) -o $(OUT) $(SOURCES)

check: $(OUT)
	python ../tests/run-vectors.py --kernel $(OUT)

size: $(OUT)
	@ls -l $(OUT)

clean:
	rm -f $(OUT)

.PHONY: check size clean
