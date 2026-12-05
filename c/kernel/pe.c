/* What a file is, where its signature lives, and what removing it would do.
 *
 * The three answers here are the C layer's half of the Python engine's `pe.py`, and every one of
 * them has a counterpart there with a comment explaining what went wrong before it was written this
 * way. None of that is repeated here: the reasons live beside the Python, and this file cites them
 * by keeping the same decisions rather than by paraphrasing them.
 */

#include <string.h>

#include "kernel.h"

#define OS_PE_MAGIC_OFFSET 0x3Cu        /* where a PE image keeps the offset of its own header */
#define OS_PE_HEADER_FROM_COFF 24u      /* PE\0\0 (4) + the COFF header (20) */
#define OS_PE32_DIRECTORY 96u           /* data directory, PE32 */
#define OS_PE64_DIRECTORY 112u          /* data directory, PE32+ */
#define OS_SECURITY_ENTRY (4u * 8u)     /* IMAGE_DIRECTORY_ENTRY_SECURITY */
#define OS_PE_CHECKSUM 64u              /* the same offset in both optional-header widths */

const char *os_identify(os_stream *s)
{
    static const unsigned char compound[8] = {
        0xd0u, 0xcfu, 0x11u, 0xe0u, 0xa1u, 0xb1u, 0x1au, 0xe1u
    };
    unsigned char head[8];
    unsigned long want;

    if (s == 0) {
        return OS_KIND_UNKNOWN;
    }
    want = (s->length < (unsigned long)sizeof head) ? s->length : (unsigned long)sizeof head;
    if (want < 2u) {
        return OS_KIND_UNKNOWN;
    }
    if (os_read_exact(s, 0, head, want) != OS_OK) {
        return OS_KIND_UNKNOWN;
    }
    if (head[0] == 'M' && head[1] == 'Z') {
        return OS_KIND_PE;
    }
    if (want >= (unsigned long)sizeof compound && memcmp(head, compound, sizeof compound) == 0) {
        return OS_KIND_MSI;
    }
    if (want >= 4u && memcmp(head, "MSCF", 4) == 0) {
        return OS_KIND_CAB;
    }
    /* A DER SEQUENCE, which is what a catalogue is made of. Reported and left unselected: this tool
     * has never exercised the catalogue path, and naming a kind is not the same as promising to
     * sign it. */
    if (head[0] == 0x30u && (head[1] == 0x80u || head[1] == 0x81u || head[1] == 0x82u)) {
        return OS_KIND_DER;
    }
    return OS_KIND_UNKNOWN;
}

int os_signable(const char *kind)
{
    if (kind == 0) {
        return 0;
    }
    return strcmp(kind, OS_KIND_PE) == 0
        || strcmp(kind, OS_KIND_MSI) == 0
        || strcmp(kind, OS_KIND_CAB) == 0;
}

int os_pe_places_of(os_stream *s, os_pe_places *out)
{
    unsigned char buf[4];
    unsigned long pe_offset;
    unsigned long optional;
    unsigned int magic;

    if (s == 0 || out == 0) {
        return OS_ERR_FORMAT;
    }
    if (s->length < 0x40u) {
        return OS_ERR_SIZE;
    }
    if (os_read_exact(s, OS_PE_MAGIC_OFFSET, buf, 4) != OS_OK) {
        return OS_ERR_READ;
    }
    pe_offset = os_u32(buf);
    if (pe_offset == 0u || pe_offset + OS_PE_HEADER_FROM_COFF >= s->length) {
        return OS_ERR_FORMAT;
    }
    if (os_read_exact(s, pe_offset, buf, 4) != OS_OK) {
        return OS_ERR_READ;
    }
    if (!(buf[0] == 'P' && buf[1] == 'E' && buf[2] == 0 && buf[3] == 0)) {
        return OS_ERR_FORMAT;
    }
    optional = pe_offset + OS_PE_HEADER_FROM_COFF;
    if (os_read_exact(s, optional, buf, 2) != OS_OK) {
        return OS_ERR_READ;
    }
    magic = os_u16(buf);
    out->header = pe_offset;
    out->optional = optional;
    /* The checksum sits at the same offset in both widths, which is worth knowing rather than
     * guessing: a PE32 optional header carries BaseOfData and a four-byte ImageBase where a PE32+
     * one carries an eight-byte ImageBase, so the two differ by four bytes and then re-align. */
    out->checksum = optional + OS_PE_CHECKSUM;
    if (magic == 0x010Bu) {
        out->directory = optional + OS_PE32_DIRECTORY;
    } else if (magic == 0x020Bu) {
        out->directory = optional + OS_PE64_DIRECTORY;
    } else {
        out->directory = 0;
        return OS_ERR_FORMAT;
    }
    return OS_OK;
}

os_span os_certificate_table(os_stream *s)
{
    os_span span;
    unsigned char buf[8];
    os_pe_places places;
    unsigned long entry;

    span.present = 0;
    span.offset = 0;
    span.length = 0;

    if (s == 0 || strcmp(os_identify(s), OS_KIND_PE) != 0) {
        return span;
    }
    if (os_pe_places_of(s, &places) != OS_OK) {
        return span;
    }
    entry = places.directory + OS_SECURITY_ENTRY;
    if (entry + 8u > s->length) {
        return span;
    }
    if (os_read_exact(s, entry, buf, 8) != OS_OK) {
        return span;
    }
    span.offset = os_u32(buf);
    span.length = os_u32(buf + 4);
    if (span.length == 0u || span.offset == 0u) {
        span.offset = 0;
        span.length = 0;
        return span;
    }
    span.present = 1;
    return span;
}

/* The eight bytes at `offset` as a WIN_CERTIFICATE header would have them, or a refusal. */
static int win_certificate_header(os_stream *s, unsigned long offset,
                                  unsigned long *length, unsigned int *revision, unsigned int *type)
{
    unsigned char buf[8];

    if (s == 0) {
        return OS_ERR_FORMAT;
    }
    if (offset >= s->length || offset + 8u > s->length) {
        return OS_ERR_FORMAT;
    }
    if (os_read_exact(s, offset, buf, 8) != OS_OK) {
        return OS_ERR_READ;
    }
    *length = os_u32(buf);
    *revision = os_u16(buf + 4);
    *type = os_u16(buf + 6);
    return OS_OK;
}

int os_looks_like_certificate_table(os_stream *s, unsigned long offset)
{
    unsigned long length = 0;
    unsigned int revision = 0;
    unsigned int type = 0;

    /* Asking the bytes at the offset to prove they are a table rather than believing the directory
     * entry, because a packer that appends to an already-signed image does not always fix the entry.
     * Measured on postject: the entry kept pointing at the offset the base image had, which after
     * the append lands inside section data. */
    if (win_certificate_header(s, offset, &length, &revision, &type) != OS_OK) {
        return 0;
    }
    if (revision != 0x0100u && revision != 0x0200u) {
        return 0;
    }
    if (type != 0x0001u && type != 0x0002u) {
        return 0;
    }
    if (length < 8u || length > s->length - offset) {
        return 0;
    }
    return 1;
}

int os_entry_claims_no_certificate(os_stream *s, unsigned long offset)
{
    unsigned long length = 0;
    unsigned int revision = 0;
    unsigned int type = 0;

    /* Different in kind from an entry pointing at section data: a header whose own fields are all
     * zero declares that no certificate is there, so the entry describes an empty table and clearing
     * it drops nothing. It still has to be cleared -- a file in this state cannot be signed at all,
     * measured -- and that is why the caller acts on this answer instead of refusing. */
    if (win_certificate_header(s, offset, &length, &revision, &type) != OS_OK) {
        return 0;
    }
    return length == 0u && revision == 0u && type == 0u;
}

unsigned long os_pe_checksum(os_stream *s, unsigned long length, unsigned long checksum_at)
{
    unsigned char buf[512];
    unsigned long total = 0;
    unsigned long even = length - (length % 2);
    unsigned long at = 0;

    /* The four bytes of the field itself count as zero, and the length is added at the end. Both are
     * what the linker does; this reproduces the value already stored in every System32 binary, which
     * is the only reason it is safe to use for putting a stripped file back the way it was. */
    if (s == 0) {
        return 0;
    }
    while (at < even) {
        unsigned long want = even - at;
        unsigned long i;
        if (want > (unsigned long)sizeof buf) {
            want = (unsigned long)sizeof buf;
        }
        if (os_read_exact(s, at, buf, want) != OS_OK) {
            return 0;
        }
        for (i = 0; i < want; i += 2) {
            unsigned long word_at = at + i;
            unsigned long word;
            if (word_at >= checksum_at && word_at < checksum_at + 4u) {
                continue;
            }
            word = ((unsigned long)buf[i]) | ((unsigned long)buf[i + 1] << 8);
            total += word;
            total = (total & 0xFFFFul) + (total >> 16);
        }
        at += want;
    }
    if (length % 2u) {
        unsigned char last;
        if (os_read_exact(s, length - 1u, &last, 1) != OS_OK) {
            return 0;
        }
        total += (unsigned long)last;
        total = (total & 0xFFFFul) + (total >> 16);
    }
    total = (total & 0xFFFFul) + (total >> 16);
    return (total + length) & 0xFFFFFFFFul;
}

int os_plan_strip(os_stream *s, os_strip_plan *plan)
{
    os_pe_places places;
    os_span span;

    if (s == 0 || plan == 0) {
        return OS_ERR_FORMAT;
    }
    plan->action = OS_STRIP_NONE;
    plan->offset = 0;
    plan->removed = 0;
    plan->keep = s->length;
    plan->entry_at = 0;
    plan->checksum_at = 0;

    /* No table, no work: a file with no entry is left exactly as it is, and so is one whose header
     * cannot be parsed -- "where does the signature live" has no answer there, and acting on a
     * guess is the failure this refuses. The Python engine returns without writing in both cases. */
    span = os_certificate_table(s);
    if (!span.present) {
        return OS_OK;
    }
    if (os_pe_places_of(s, &places) != OS_OK) {
        return OS_OK;
    }
    plan->offset = span.offset;
    plan->entry_at = places.directory + OS_SECURITY_ENTRY;
    plan->checksum_at = places.checksum;

    if (span.offset >= s->length) {
        return OS_ERR_FORMAT;
    }
    if (!os_looks_like_certificate_table(s, span.offset)) {
        if (os_entry_claims_no_certificate(s, span.offset)) {
            /* An empty table: nothing to drop, and the entry is the whole repair. It still has to
             * be cleared, because a file in this state cannot be signed at all. */
            plan->action = OS_STRIP_CLEAR_ENTRY;
            return OS_OK;
        }
        /* An entry that names something which is not a table was not written by whatever appended
         * the signature -- a packer that appended without fixing the directory looks like this.
         * Everything from the offset to the end would be dropped, so acting on the number deletes
         * bytes the entry never claimed. Refusing is the whole point. */
        plan->action = OS_STRIP_REFUSE;
        return OS_OK;
    }
    plan->action = OS_STRIP_TRUNCATE;
    plan->removed = s->length - span.offset;
    plan->keep = span.offset;
    return OS_OK;
}
