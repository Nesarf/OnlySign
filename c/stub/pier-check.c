/* Ask the C layer for a digest twice: once directly, and once through whichever entry stub this
 * build linked. If the two answers differ, the stub is doing something it was not allowed to do.
 *
 * The inputs include the empty run and one longer than a SHA-256 block, because a stub that drops a
 * length bit, or that passes 32 of the 64 bits of a length, agrees with itself on short inputs and
 * only shows up above 64 bytes.
 *
 * Nothing here knows which stub it got. That is the point: this file is linked once per target, and
 * the C underneath is the same object file every time. */

#include <stdio.h>
#include <string.h>

#include "kernel/kernel.h"
#include "stub/pier.h"

#define PIER_CASES 6

static unsigned char buffer[1000];

static void fill(unsigned long n)
{
    unsigned long i;

    for (i = 0; i < n; i++) {
        buffer[i] = (unsigned char)((i * 37ul + 11ul) & 0xFFul);
    }
}

int main(void)
{
    static const unsigned long sizes[PIER_CASES] = { 0ul, 1ul, 32ul, 64ul, 65ul, 1000ul };
    int failures = 0;
    int i;

    for (i = 0; i < PIER_CASES; i++) {
        char direct[OS_DIGEST_HEX];
        char through[OS_DIGEST_HEX];
        pier_args args;
        int status;

        fill(sizes[i]);
        os_sha256_of(buffer, sizes[i], direct);

        args.data = buffer;
        args.length = sizes[i];
        args.out = through;
        status = pier_sha256(&args);

        if (status != PIER_OK) {
            printf("refused %lu (status %d)\n", sizes[i], status);
            failures += 1;
            continue;
        }
        if (strcmp(direct, through) != 0) {
            printf("differ %lu: %s through the C layer, %s through the stub\n",
                   sizes[i], direct, through);
            failures += 1;
            continue;
        }
        printf("ok %lu %s\n", sizes[i], direct);
    }

    if (failures != 0) {
        printf("%d of %d disagreed\n", failures, PIER_CASES);
        return 1;
    }
    printf("%d of %d agreed\n", PIER_CASES, PIER_CASES);
    return 0;
}
