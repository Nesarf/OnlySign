/* The stream inside a compound file, and nothing else about compound files.
 *
 * A package keeps its signature in a stream named \x05DigitalSignature, and that stream is a chain
 * of sectors rather than a run of bytes. Finding it means reading the header, walking the directory,
 * and following the allocation table -- three tables that describe each other, which is why this is
 * the part of the layer most likely to produce a confident wrong answer instead of a refusal.
 *
 * Nothing here allocates. The directory is scanned one sector at a time out of a fixed buffer, and
 * the FAT is asked for one entry at a time, because the machines this layer is for cannot hold a
 * 1.2 MB package's tables in the memory they have.
 */

#include <string.h>

#include "kernel.h"

#define OS_CFB_MAGIC_0 0xd0u
#define OS_CFB_MAGIC_1 0xcfu
#define OS_CFB_MAGIC_2 0x11u
#define OS_CFB_MAGIC_3 0xe0u
#define OS_CFB_MAGIC_4 0xa1u
#define OS_CFB_MAGIC_5 0xb1u
#define OS_CFB_MAGIC_6 0x1au
#define OS_CFB_MAGIC_7 0xe1u

#define OS_CFB_HEADER 512u
#define OS_CFB_DIR_ENTRY 128u
#define OS_CFB_NAME_BYTES 64u

#define OS_CFB_SECTOR_FREE     0xFFFFFFFFul
#define OS_CFB_SECTOR_END      0xFFFFFFFEul
#define OS_CFB_SECTOR_FAT      0xFFFFFFFDul
#define OS_CFB_SECTOR_DIFAT    0xFFFFFFFCul
#define OS_CFB_SECTOR_SPECIAL  0xFFFFFFFAul

/* The header names 109 FAT sectors directly. A file with more chains through DIFAT sectors, which
 * this build does not walk; the count check in `cfb_open` refuses that case rather than answering
 * from a table it only partly read. */
#define OS_CFB_HEADER_FAT 109u
#define OS_CFB_MAX_FAT 109u

/* The stream this whole file exists to find. Spelled as UTF-16LE, which is how a directory entry
 * stores a name, and compared byte for byte: a name is data in this format, not text to decode. */
static const unsigned char os_cfb_signature_name[] = {
    0x05, 0x00,
    'D', 0x00, 'i', 0x00, 'g', 0x00, 'i', 0x00, 't', 0x00, 'a', 0x00, 'l', 0x00,
    'S', 0x00, 'i', 0x00, 'g', 0x00, 'n', 0x00, 'a', 0x00, 't', 0x00, 'u', 0x00,
    'r', 0x00, 'e', 0x00
};

typedef struct os_cfb {
    unsigned long sector_size;
    unsigned long mini_sector_size;
    unsigned long mini_cutoff;
    unsigned long directory_start;
    unsigned long directory_sectors;   /* as the header states it; zero in version 3 files */
    unsigned long total_sectors;
    unsigned long fat_sectors[OS_CFB_MAX_FAT];
    unsigned long fat_count;
} os_cfb;

/* Sector n begins after the header and n sectors in. Written this way rather than as a constant 512
 * plus n times the sector size: those are the same arithmetic whenever sectors are 512 bytes, which
 * is why that mistake survived every 512-byte file it was tested on, and is 3584 bytes wrong on a
 * 4096-byte one. */
static int os_cfb_sector_at(os_stream *s, const os_cfb *c, unsigned long index,
                            unsigned long *offset)
{
    unsigned long start;

    if (index >= OS_CFB_SECTOR_SPECIAL) {
        return OS_ERR_FORMAT;
    }
    start = (index + 1u) * c->sector_size;
    if (start + c->sector_size > s->length) {
        return OS_ERR_FORMAT;
    }
    *offset = start;
    return OS_OK;
}

static int os_cfb_open(os_stream *s, os_cfb *c)
{
    unsigned char head[OS_CFB_HEADER];
    unsigned int shift;
    unsigned long declared_fat;
    unsigned long i;

    if (s == 0 || s->length < OS_CFB_HEADER) {
        return OS_ERR_FORMAT;
    }
    if (os_read_exact(s, 0, head, OS_CFB_HEADER) != OS_OK) {
        return OS_ERR_READ;
    }
    if (!(head[0] == OS_CFB_MAGIC_0 && head[1] == OS_CFB_MAGIC_1
          && head[2] == OS_CFB_MAGIC_2 && head[3] == OS_CFB_MAGIC_3
          && head[4] == OS_CFB_MAGIC_4 && head[5] == OS_CFB_MAGIC_5
          && head[6] == OS_CFB_MAGIC_6 && head[7] == OS_CFB_MAGIC_7)) {
        return OS_ERR_FORMAT;
    }
    /* Two-byte fields, not four: reading a dword here swallows the neighbouring field and produces
     * a sector size of a few billion, which is how this was found in the Python engine. */
    shift = os_u16(head + 30);
    if (shift != 9u && shift != 12u) {
        return OS_ERR_FORMAT;
    }
    c->sector_size = 1ul << shift;
    shift = os_u16(head + 32);
    if (shift == 0u || shift > 15u) {
        return OS_ERR_FORMAT;
    }
    c->mini_sector_size = 1ul << shift;
    if (c->mini_sector_size > c->sector_size) {
        return OS_ERR_FORMAT;
    }
    c->directory_sectors = os_u32(head + 40);
    c->directory_start = os_u32(head + 48);
    c->mini_cutoff = os_u32(head + 56);
    c->total_sectors = s->length / c->sector_size - 1u;

    declared_fat = os_u32(head + 44);
    c->fat_count = 0;
    for (i = 0; i < OS_CFB_HEADER_FAT; i++) {
        unsigned long entry = os_u32(head + 76u + 4u * i);
        if (entry >= OS_CFB_SECTOR_SPECIAL) {
            continue;
        }
        c->fat_sectors[c->fat_count] = entry;
        c->fat_count += 1u;
    }
    if (c->fat_count == 0u) {
        return OS_ERR_FORMAT;
    }
    /* A file whose FAT does not fit in the 109 entries the header names needs the DIFAT chain, and
     * answering from a table this build only read part of would be a wrong answer rather than a
     * refusal. Saying so is the point. */
    if (declared_fat > c->fat_count) {
        return OS_ERR_FORMAT;
    }
    return OS_OK;
}

/* The next sector in an allocation chain. Read one entry at a time: a caller walking a 1.2 MB
 * package's directory should not need that package's whole FAT in memory to do it. */
static int os_cfb_next(os_stream *s, const os_cfb *c, unsigned long index, unsigned long *next)
{
    unsigned long per_sector = c->sector_size / 4u;
    unsigned long which;
    unsigned long slot;
    unsigned long offset;
    unsigned char buf[4];

    if (per_sector == 0u) {
        return OS_ERR_FORMAT;
    }
    which = index / per_sector;
    slot = index % per_sector;
    if (which >= c->fat_count) {
        return OS_ERR_FORMAT;
    }
    if (os_cfb_sector_at(s, c, c->fat_sectors[which], &offset) != OS_OK) {
        return OS_ERR_FORMAT;
    }
    if (os_read_exact(s, offset + slot * 4u, buf, 4) != OS_OK) {
        return OS_ERR_READ;
    }
    *next = os_u32(buf);
    return OS_OK;
}

/* Whether a directory entry's name is the signature stream's. A name is bytes in this format: the
 * entry stores UTF-16 with its length in bytes, so comparing lengths and then bytes is the whole
 * test. */
static int os_cfb_names_signature(const unsigned char *entry)
{
    unsigned int length = os_u16(entry + 64);
    unsigned int want = (unsigned int)sizeof os_cfb_signature_name;

    if (os_u16(entry + 64) < 2u) {
        return 0;
    }
    /* The length includes the terminating null, which is not part of the name. */
    if (length - 2u != want) {
        return 0;
    }
    return memcmp(entry, os_cfb_signature_name, (size_t)want) == 0;
}

int os_cfb_signature_stream(os_stream *s, unsigned long *sector_size,
                            unsigned long *stream_size, int *found)
{
    os_cfb c;
    unsigned char buf[512];
    unsigned long current;
    unsigned long steps;
    unsigned long scanned;
    unsigned long start = 0;
    unsigned long claimed = 0;
    unsigned long size;
    unsigned long total;

    *sector_size = 0;
    *stream_size = 0;
    *found = 0;

    if (os_cfb_open(s, &c) != OS_OK) {
        return OS_ERR_FORMAT;
    }
    *sector_size = c.sector_size;

    /* --- the directory --- */
    current = c.directory_start;
    steps = 0;
    scanned = 0;
    while (current < OS_CFB_SECTOR_SPECIAL) {
        unsigned long offset;
        unsigned long limit;
        unsigned long chunk;

        /* A correct chain cannot be longer than the file has sectors. The step bound is therefore
         * not a guess at "long enough": a walk that passes it has visited a sector twice, and
         * continuing would parse sectors the directory never owned as entries. */
        if (steps > c.total_sectors) {
            return OS_ERR_FORMAT;
        }
        if (c.directory_sectors != 0u && scanned >= c.directory_sectors) {
            break;
        }
        if (os_cfb_sector_at(s, &c, current, &offset) != OS_OK) {
            return OS_ERR_FORMAT;
        }
        chunk = c.sector_size;
        if (chunk > (unsigned long)sizeof buf) {
            chunk = (unsigned long)sizeof buf;
        }
        if (os_read_exact(s, offset, buf, chunk) != OS_OK) {
            return OS_ERR_READ;
        }
        limit = chunk - (chunk % OS_CFB_DIR_ENTRY);
        {
            unsigned long at;
            for (at = 0; at < limit; at += OS_CFB_DIR_ENTRY) {
                unsigned char object_type = buf[at + 66];
                if (object_type != 1u && object_type != 2u && object_type != 5u) {
                    continue;
                }
                if (!os_cfb_names_signature(buf + at)) {
                    continue;
                }
                if (!*found) {
                    unsigned long high = os_u32(buf + at + 124);
                    unsigned long low = os_u32(buf + at + 120);
                    if (high == 0ul && low == 0ul) {
                        continue;
                    }
                    /* The declared length is a claim, not a fact, and this layer clamps it to what a
                     * stream in this file could actually be. The fixture that exists for this says
                     * 2^62: a number no file holds, and one this layer cannot even represent in a
                     * 32-bit length. Clamping is the same answer the Python engine gives, and
                     * refusing would turn "the claim is absurd" into "the file is broken". */
                    start = os_u32(buf + at + 116);
                    if (high != 0ul || low > s->length) {
                        claimed = s->length;
                    } else {
                        claimed = low;
                    }
                    *found = 1;
                }
            }
        }
        scanned += 1u;
        steps += 1u;
        if (os_cfb_next(s, &c, current, &current) != OS_OK) {
            break;
        }
    }

    /* The walk does not stop at the first match, and that is deliberate: a directory chain that
     * loops has to be discovered even when the entry being looked for sits before the loop. The
     * Python engine parses the whole table before it answers, so a loop is an exception there
     * whether or not the wanted name came first; stopping early here would answer a question the
     * engine refuses, which is exactly the kind of agreement a vector cannot show -- the fixture
     * would pass on the Python side and the C side would report a stream it should not trust. */

    if (!*found) {
        return OS_OK;
    }

    /* --- the stream --- */
    size = claimed;
    if (size > s->length) {
        size = s->length;
    }
    if (size < c.mini_cutoff) {
        /* Its bytes live inside the root stream, so its sectors are ranges inside another stream's
         * data rather than inside the file. A plausible list of the wrong ranges is worse than a
         * refusal, which is the rule the Python engine learned first. */
        return OS_ERR_FORMAT;
    }

    total = 0;
    current = start;
    steps = 0;
    while (current < OS_CFB_SECTOR_SPECIAL && total < size) {
        if (steps > c.total_sectors) {
            return OS_ERR_FORMAT;
        }
        total += c.sector_size;
        steps += 1u;
        if (os_cfb_next(s, &c, current, &current) != OS_OK) {
            break;
        }
    }
    *stream_size = (total < size) ? total : size;
    return OS_OK;
}
