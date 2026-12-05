#ifndef ONLYSIGN_PIER_H
#define ONLYSIGN_PIER_H

/* The contract between an entry stub and the C layer.
 *
 * A stub exists for one reason: the machine calling it does not use the C convention. It is the only
 * assembly in this repository, and what it may do is deliberately bounded:
 *
 *   - move arguments from the caller's convention into the one the C function expects
 *   - call the C layer
 *   - move the result back
 *
 * Not allowed: business logic, any knowledge of bytes or formats, any string constant. A stub that
 * knows what a PE file is has stopped being a stub, and the N x M adaptation this layer exists for
 * collapses back into N x M handwritten ports -- which is the cost the stub is here to avoid.
 *
 * The arguments arrive as a block rather than as three separate values because that is the shape
 * the callers this layer serves have: a device hands over a pointer to a parameter block, and what
 * the block holds is that platform's business, not the stub's.
 */

#define PIER_OK 0

typedef struct pier_args {
    const unsigned char *data;     /* the bytes to digest */
    unsigned long length;          /* how many of them */
    char *out;                     /* OS_DIGEST_HEX bytes to write */
} pier_args;

/* Every stub exports this name with this signature, and that is the whole promise: one entry point
 * per target, and the C layer below does not know which target it got.
 *
 * The return value is the third thing a stub moves: the C call's result, carried back in whatever
 * register the caller expects. A stub that returned a computed answer would be doing work that
 * belongs below it. */
int pier_sha256(const pier_args *args);

#endif /* ONLYSIGN_PIER_H */
