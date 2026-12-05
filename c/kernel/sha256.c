/* SHA-256, from FIPS 180-4.
 *
 * This file exists for one reason: the whole C layer rests on a digest computed here and a digest
 * computed by Python's hashlib being the same 64 characters. Everything else in the layer can be
 * argued about; a digest either matches or the layer is wrong.
 *
 * It is written to the older of the two standards the layer allows -- declarations at the top of a
 * block, no line comments, no `long long`, no 64-bit type at all -- because the target is a 1990s
 * compiler, and a file that only compiles under a modern one has not met the requirement it was
 * written for. The 64-bit message length is carried as two 32-bit halves for the same reason.
 */

#include <string.h>

#include "kernel.h"

#define OS_SHA_BLOCK 64

/* The eighth chaining variable is spelled `cc` rather than the usual `c`, because `c` is the name of
 * the context everywhere else in this file and a parameter renamed to suit a letter would make
 * every line below read `ctx`. */

static const unsigned int os_sha_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static unsigned int os_rotr(unsigned int x, unsigned int n)
{
    return (x >> n) | (x << (32u - n));
}

void os_sha_init(os_sha *s)
{
    s->h[0] = 0x6a09e667u;
    s->h[1] = 0xbb67ae85u;
    s->h[2] = 0x3c6ef372u;
    s->h[3] = 0xa54ff53au;
    s->h[4] = 0x510e527fu;
    s->h[5] = 0x9b05688cu;
    s->h[6] = 0x1f83d9abu;
    s->h[7] = 0x5be0cd19u;
    s->total_lo = 0u;
    s->total_hi = 0u;
    s->pending_len = 0u;
}

static void os_sha_block(os_sha *s, const unsigned char *p)
{
    unsigned int w[64];
    unsigned int a, b, cc, d, e, f, g, h;
    unsigned int t1, t2;
    int i;

    for (i = 0; i < 16; i++) {
        w[i] = ((unsigned int)p[i * 4] << 24)
             | ((unsigned int)p[i * 4 + 1] << 16)
             | ((unsigned int)p[i * 4 + 2] << 8)
             | ((unsigned int)p[i * 4 + 3]);
    }
    for (i = 16; i < 64; i++) {
        w[i] = w[i - 16]
             + (os_rotr(w[i - 15], 7) ^ os_rotr(w[i - 15], 18) ^ (w[i - 15] >> 3))
             + w[i - 7]
             + (os_rotr(w[i - 2], 17) ^ os_rotr(w[i - 2], 19) ^ (w[i - 2] >> 10));
    }

    a = s->h[0]; b = s->h[1]; cc = s->h[2]; d = s->h[3];
    e = s->h[4]; f = s->h[5]; g = s->h[6]; h = s->h[7];

    for (i = 0; i < 64; i++) {
        t1 = h + (os_rotr(e, 6) ^ os_rotr(e, 11) ^ os_rotr(e, 25))
               + ((e & f) ^ ((~e) & g)) + os_sha_k[i] + w[i];
        t2 = (os_rotr(a, 2) ^ os_rotr(a, 13) ^ os_rotr(a, 22))
               + ((a & b) ^ (a & cc) ^ (b & cc));
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = cc;
        cc = b;
        b = a;
        a = t1 + t2;
    }

    s->h[0] += a; s->h[1] += b; s->h[2] += cc; s->h[3] += d;
    s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}

void os_sha_update(os_sha *s, const unsigned char *data, unsigned int length)
{
    unsigned int room;
    unsigned int take;

    /* The byte count is carried as two halves and advanced before the block loop, so a caller that
     * feeds more than 4 GB does not silently restart the length field at zero. */
    s->total_lo += length;
    if (s->total_lo < length) {
        s->total_hi += 1u;
    }

    while (length > 0u) {
        room = (unsigned int)OS_SHA_BLOCK - s->pending_len;
        take = (room < length) ? room : length;
        {
            unsigned int i;
            for (i = 0; i < take; i++) {
                s->pending[s->pending_len + i] = data[i];
            }
        }
        s->pending_len += take;
        data += take;
        length -= take;
        if (s->pending_len == (unsigned int)OS_SHA_BLOCK) {
            os_sha_block(s, s->pending);
            s->pending_len = 0u;
        }
    }
}

void os_sha_final(os_sha *s, unsigned char out[32])
{
    unsigned int bit_lo = s->total_lo << 3;
    unsigned int bit_hi = (s->total_hi << 3) | (s->total_lo >> 29);
    unsigned int i;

    s->pending[s->pending_len] = 0x80u;
    s->pending_len += 1u;
    if (s->pending_len > 56u) {
        while (s->pending_len < (unsigned int)OS_SHA_BLOCK) {
            s->pending[s->pending_len] = 0u;
            s->pending_len += 1u;
        }
        os_sha_block(s, s->pending);
        s->pending_len = 0u;
    }
    while (s->pending_len < 56u) {
        s->pending[s->pending_len] = 0u;
        s->pending_len += 1u;
    }
    /* The length field is a 64-bit big-endian count of bits; written as two halves, high first. */
    s->pending[56] = (unsigned char)(bit_hi >> 24);
    s->pending[57] = (unsigned char)(bit_hi >> 16);
    s->pending[58] = (unsigned char)(bit_hi >> 8);
    s->pending[59] = (unsigned char)(bit_hi);
    s->pending[60] = (unsigned char)(bit_lo >> 24);
    s->pending[61] = (unsigned char)(bit_lo >> 16);
    s->pending[62] = (unsigned char)(bit_lo >> 8);
    s->pending[63] = (unsigned char)(bit_lo);
    os_sha_block(s, s->pending);

    for (i = 0; i < 8u; i++) {
        out[i * 4]     = (unsigned char)(s->h[i] >> 24);
        out[i * 4 + 1] = (unsigned char)(s->h[i] >> 16);
        out[i * 4 + 2] = (unsigned char)(s->h[i] >> 8);
        out[i * 4 + 3] = (unsigned char)(s->h[i]);
    }
}

void os_sha_hex(const unsigned char digest[32], char out[OS_DIGEST_HEX])
{
    static const char hex[] = "0123456789abcdef";
    unsigned int i;

    for (i = 0; i < 32u; i++) {
        out[i * 2] = hex[digest[i] >> 4];
        out[i * 2 + 1] = hex[digest[i] & 0x0fu];
    }
    out[64] = '\0';
}

void os_sha256_hex(os_stream *s, unsigned long offset, unsigned long length, char out[OS_DIGEST_HEX])
{
    os_sha ctx;
    unsigned char buf[512];
    unsigned char digest[32];
    unsigned long at = offset;
    unsigned long left = length;

    os_sha_init(&ctx);
    while (left > 0) {
        unsigned long want = (left < (unsigned long)sizeof buf) ? left : (unsigned long)sizeof buf;
        long got = s->read(s->ctx, at, buf, want);
        unsigned long took;
        if (got <= 0) {
            /* A short stream is hashed as far as it went. The verbs that care whether the whole
             * range existed ask `os_read_exact` instead; this one is asked about what is there. */
            break;
        }
        took = (unsigned long)got;
        os_sha_update(&ctx, buf, (unsigned int)took);
        at += took;
        left -= took;
        if (took < want) {
            break;
        }
    }
    os_sha_final(&ctx, digest);
    os_sha_hex(digest, out);
}

/* A stream over bytes already in memory. It is not part of the interface: it exists so that the
 * in-memory entry can reuse the same loop the stream entry uses, rather than growing a second one
 * that would have to be kept in step with it. Two digest loops that agree today are two digest
 * loops that someone will fix on one side later. */

typedef struct {
    const unsigned char *data;
    unsigned long length;
} memory_ctx;

static long memory_read(void *ctx, unsigned long offset, unsigned char *buf, unsigned long want)
{
    memory_ctx *m = (memory_ctx *)ctx;
    unsigned long left;
    unsigned long take;

    if (offset >= m->length) {
        return 0;
    }
    left = m->length - offset;
    take = (want < left) ? want : left;
    memcpy(buf, m->data + offset, (size_t)take);
    return (long)take;
}

int os_sha256_of(const unsigned char *data, unsigned long length, char out[OS_DIGEST_HEX])
{
    memory_ctx ctx;
    os_stream stream;

    ctx.data = data;
    ctx.length = length;
    stream.read = memory_read;
    stream.ctx = &ctx;
    stream.length = length;
    os_sha256_hex(&stream, 0, length, out);
    return 0;
}
