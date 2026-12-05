/* The two little-endian readers and the bounded read.
 *
 * They live together because they share one rule: a field is read from bytes the caller already
 * fetched, and a fetch either returns the whole range or fails. Half-successful reads are what make
 * a parser walk off the end of a truncated file and report a wrong answer instead of refusing. */

#include "kernel.h"

unsigned long os_u32(const unsigned char *p)
{
    return ((unsigned long)p[0])
         | ((unsigned long)p[1] << 8)
         | ((unsigned long)p[2] << 16)
         | ((unsigned long)p[3] << 24);
}

unsigned int os_u16(const unsigned char *p)
{
    return ((unsigned int)p[0]) | ((unsigned int)p[1] << 8);
}

int os_read_exact(os_stream *s, unsigned long offset, unsigned char *buf, unsigned long want)
{
    unsigned long done;
    if (want == 0) {
        return OS_OK;
    }
    if (s == 0 || s->read == 0) {
        return OS_ERR_READ;
    }
    done = 0;
    while (done < want) {
        long got = s->read(s->ctx, offset + done, buf + done, want - done);
        if (got <= 0) {
            return OS_ERR_READ;
        }
        done += (unsigned long)got;
    }
    return OS_OK;
}
