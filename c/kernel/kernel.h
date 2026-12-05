#ifndef ONLYSIGN_KERNEL_H
#define ONLYSIGN_KERNEL_H

/* The C kernel: what has to agree byte for byte with the Python engine, and nothing else.
 *
 * Nothing here includes stdio.h. A path is not part of this interface on purpose. The machines this
 * layer exists for may have no filesystem, and they count memory in kilobytes, so the kernel never
 * holds its whole input: it asks an `os_stream` for the ranges the format says are there. The
 * wrapper in cli.c is what turns a file into one of those. Keeping the two apart is what lets a
 * case in tests/vectors.json be answered by a build that has never seen a directory.
 *
 * The rules the whole layer is held to are in ../README.md. The one that shapes this file is
 * "64 KB of clear RAM, no assumption that malloc exists": no allocation appears below, every buffer
 * is a local array whose size is a compile-time constant.
 */

#define OS_DIGEST_HEX 65    /* 64 hex characters, then the terminator */

/* The kinds a file can be, spelled the way the Python engine spells them: the harness compares the
 * two answers as text, so these strings are part of the contract rather than labels. */
#define OS_KIND_PE      "pe"
#define OS_KIND_MSI     "msi"
#define OS_KIND_CAB     "cab"
#define OS_KIND_DER     "der"
#define OS_KIND_UNKNOWN "unknown"

enum {
    OS_OK = 0,
    OS_ERR_READ = 1,        /* the stream could not return a range the format said was there */
    OS_ERR_FORMAT = 2,      /* the bytes do not say what this verb needs them to say */
    OS_ERR_SIZE = 3         /* the input is too small to be what it claims to be */
};

/* A sequence of bytes the kernel can read, without knowing where they come from.
 *
 * `read` fills buf with up to `want` bytes starting at offset and returns how many it filled, 0 at
 * the end of the input, or -1 if it cannot answer. `length` is the total, because the formats here
 * carry offsets counted from the end. */
typedef struct os_stream {
    long (*read)(void *ctx, unsigned long offset, unsigned char *buf, unsigned long want);
    void *ctx;
    unsigned long length;
} os_stream;

/* Fill exactly `want` bytes at `offset`, or return OS_ERR_READ having filled nothing more. */
int os_read_exact(os_stream *s, unsigned long offset, unsigned char *buf, unsigned long want);

/* Little-endian field readers. Named rather than inlined at every call site because getting one of
 * them backwards is the mistake this layer is most likely to make and least likely to notice. */
unsigned long os_u32(const unsigned char *p);
unsigned int os_u16(const unsigned char *p);

/* --- sha256 ---------------------------------------------------------------------------------- */

/* The running state is exposed rather than hidden behind a pointer, because there is no allocator
 * here for a constructor to return. A caller that hashes a stream reads it in pieces. */
typedef struct os_sha {
    unsigned int h[8];
    unsigned int total_lo;          /* bytes consumed, as a 32-bit high and low half: a single 32-bit */
    unsigned int total_hi;          /* counter would be the easy way to get this wrong on exactly the */
    unsigned char pending[64];      /* machines this layer is for. */
    unsigned int pending_len;
} os_sha;

void os_sha_init(os_sha *s);
void os_sha_update(os_sha *s, const unsigned char *data, unsigned int length);
void os_sha_final(os_sha *s, unsigned char out[32]);

/* A finished digest as lowercase hex, with its terminator. */
void os_sha_hex(const unsigned char digest[32], char out[OS_DIGEST_HEX]);

/* The digest of a range of a stream, written as lowercase hex with a terminator. */
void os_sha256_hex(os_stream *s, unsigned long offset, unsigned long length, char out[OS_DIGEST_HEX]);

/* The digest of one run of bytes already in memory.
 *
 * This is the entry an assembly stub calls, and it exists for that reason: a stub's whole job is to
 * put three values where the C calling convention expects them, and a signature that also needed a
 * callback table would be a signature the stub has to understand. Three pointers and a length is
 * the smallest thing that can cross that boundary.
 *
 * It returns 0, always, and the return value is not decoration. A stub's third job is to carry the
 * result back, and a function declared void gives it nothing to carry: a stub that tail-jumps into
 * one returns whatever happened to be in the result register. Measured, on the first attempt at
 * c/stub/win64-tail.asm, which came back with 32 and turned six passing cases into six failures. */
int os_sha256_of(const unsigned char *data, unsigned long length, char out[OS_DIGEST_HEX]);

/* --- pe -------------------------------------------------------------------------------------- */

/* Where an embedded Authenticode signature lives: an offset into the file and a length, both as the
 * image's own directory entry states them. `present` is 0 when there is no entry at all. */
typedef struct os_span {
    int present;
    unsigned long offset;
    unsigned long length;
} os_span;

/* The kind of file these leading bytes describe. */
const char *os_identify(os_stream *s);

/* Whether Authenticode signs this kind at all. */
int os_signable(const char *kind);

/* The certificate table as the directory entry states it, or `present` clear when there is none.
 * A malformed image is also reported as absent: this verb answers "where does the signature live",
 * and an image it cannot parse has no answer rather than a wrong one. */
os_span os_certificate_table(os_stream *s);

/* Whether the bytes at `offset` are a WIN_CERTIFICATE whose own header makes sense, and whether the
 * header says the table holds no certificate at all. The two questions are separate because the
 * engine acts differently on each: the first authorises dropping everything from the offset to the
 * end, and the second authorises clearing one eight-byte entry and dropping nothing. */
int os_looks_like_certificate_table(os_stream *s, unsigned long offset);
int os_entry_claims_no_certificate(os_stream *s, unsigned long offset);

/* Where the numbers a PE image keeps about itself actually live, once its header has been parsed.
 * Four offsets rather than one, because three different questions ask about different parts of it
 * and recomputing the parse at each call site is how the three answers drift apart. */
typedef struct os_pe_places {
    unsigned long header;       /* the PE signature */
    unsigned long optional;     /* the optional header */
    unsigned long directory;    /* the data directory */
    unsigned long checksum;     /* the checksum field, at the same offset in both widths */
} os_pe_places;

/* OS_OK only when the image parses far enough to answer; anything else means it cannot be asked. */
int os_pe_places_of(os_stream *s, os_pe_places *out);

/* The checksum a linker would write for `length` bytes of this stream, counting the field at
 * `checksum_at` as zero and adding the length at the end. Written rather than borrowed because
 * putting a stripped file back means matching what was there, and this is the value that does it. */
unsigned long os_pe_checksum(os_stream *s, unsigned long length, unsigned long checksum_at);

/* What removing an embedded signature amounts to. The kernel decides; the wrapper acts, because
 * acting means writing and this layer only reads. */
#define OS_STRIP_NONE        0  /* no table: the file is left alone */
#define OS_STRIP_TRUNCATE    1  /* drop everything from the table's offset to the end */
#define OS_STRIP_CLEAR_ENTRY 2  /* an empty table: clear the entry, drop no bytes */
#define OS_STRIP_REFUSE      3  /* the entry points at something that is not a table */

typedef struct os_strip_plan {
    int action;
    unsigned long offset;       /* where the entry says the table is */
    unsigned long removed;      /* bytes to drop */
    unsigned long keep;         /* the length the file ends up with */
    unsigned long entry_at;     /* the eight bytes of the directory entry */
    unsigned long checksum_at;  /* the field to rewrite */
} os_strip_plan;

int os_plan_strip(os_stream *s, os_strip_plan *plan);

/* The signature stream inside a compound file: its sector size, and how many bytes the chain
 * actually yields for it.
 *
 * `found` is 0 when the file has no such stream -- an answer, not a failure. The stream's own
 * declared length is not the answer: a packer that appended to a package without fixing the
 * directory leaves a claim the chain does not reach, and what a caller reading by offset needs is
 * the number of bytes that are really there. */
int os_cfb_signature_stream(os_stream *s, unsigned long *sector_size,
                            unsigned long *stream_size, int *found);

/* --- manifest -------------------------------------------------------------------------------- */

/* One line of a digest list, the format a release signs when its artifacts have nowhere inside
 * themselves to keep a signature. This is the half of that form which belongs in this layer; the
 * other half is a PKCS#7 signature over the list, which needs RSA, and that arithmetic is out of
 * reach for the machines this layer is for. See kernel/manifest.c for why the split falls there.
 *
 * The name points into the caller's buffer rather than being copied, because a name is as long as
 * it is and there is no allocator here. The buffer therefore has to outlive the struct. */
typedef struct os_manifest_line {
    char hex[OS_DIGEST_HEX];        /* the digest as the line spelled it, lowercase, terminated */
    unsigned char digest[32];       /* the same value decoded, which is what a comparison uses */
    const char *name;               /* inside the caller's buffer; not terminated here */
    unsigned long name_length;      /* the name may not be, so its length carries the boundary */
} os_manifest_line;

/* OS_OK when `length` bytes are exactly one line of the format: 64 lowercase hex characters, two
 * spaces, then a name. A trailing line feed or carriage return is accepted, because it is what a
 * line taken from a file has and the Python reader removes it before looking. Anything else --
 * an uppercase digest, a single space, a second separator, an empty line -- is OS_ERR_FORMAT. */
int os_manifest_parse(const char *line, unsigned long length, os_manifest_line *out);

/* Whether the digest this line names is the digest of the whole stream. OS_OK when it is,
 * OS_ERR_FORMAT when it is not, OS_ERR_READ when the stream cannot answer. */
int os_manifest_matches(os_stream *s, const os_manifest_line *line);

#endif /* ONLYSIGN_KERNEL_H */
