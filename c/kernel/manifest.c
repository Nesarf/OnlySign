/* One line of a digest list: what the format says, and whether a stream is the file it names.
 *
 * The digest list is what a release signs when its artifacts have nowhere inside themselves to keep
 * a signature -- the `detached` item in ../README.md. Half of that form belongs in this layer and
 * half does not, and the split is the same one portable-verify draws from the other side. This is
 * the half that does: the line's own format, and one comparison of two digests. The signature over
 * the list is PKCS#7, which needs RSA, and a machine that counts its memory in kilobytes cannot do
 * that arithmetic -- a verifier that takes minutes to answer one file is a verifier nobody runs.
 *
 * Nothing here allocates. The name is not copied out of the caller's buffer; the struct points into
 * it, which is why the name is a pointer and a length rather than an array. That also means the
 * buffer has to outlive the struct, and the interface says so instead of hoping.
 *
 * The rules are not this file's invention. They are `onlysign/manifest.py`, which is the one place
 * the format is defined; the behaviour vectors are what keep the two agreeing, and every rule below
 * that looks arbitrary is there because the Python reader has it.
 */

#include <stddef.h>

#include "kernel.h"

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1;
}

int os_manifest_parse(const char *line, unsigned long length, os_manifest_line *out)
{
    unsigned long end = length;
    unsigned long split = 0;
    unsigned long i;
    int separators = 0;

    if (line == NULL || out == NULL) {
        return OS_ERR_FORMAT;
    }

    /* A line taken from a file carries its own terminator. Both of the ones that turn up are the
     * ones `splitlines` in the Python reader removes before it looks at anything: a list written on
     * Windows has the carriage return, and leaving that on the name would make the two
     * implementations disagree about a file that is perfectly valid. */
    if (end > 0 && line[end - 1] == '\n') {
        end--;
    }
    if (end > 0 && line[end - 1] == '\r') {
        end--;
    }

    /* No break may remain after that, because there is no such thing as one line that contains a
     * line break. The Python reader splits the whole file first, so a break here means it would be
     * answering about a different line than this one. */
    for (i = 0; i < end; i++) {
        if (line[i] == '\n' || line[i] == '\r') {
            return OS_ERR_FORMAT;
        }
    }

    /* The separators are counted rather than the scan stopping at the first one, because the format
     * is a split into exactly two fields. A name holding two spaces in a row splits into three, and
     * that is a line the Python reader refuses -- a scan that stopped at the first pair would call
     * it valid. Skipping the pair on a match is what makes three spaces one separator followed by a
     * leading space in the name, which is exactly what `str.split("  ")` produces. */
    for (i = 0; i + 1 < end; i++) {
        if (line[i] == ' ' && line[i + 1] == ' ') {
            separators++;
            if (separators == 1) {
                split = i;
            }
            i++;
        }
    }
    if (separators != 1 || split != 64) {
        return OS_ERR_FORMAT;
    }

    for (i = 0; i < 64; i++) {
        if (hex_value(line[i]) < 0) {
            return OS_ERR_FORMAT;
        }
    }

    for (i = 0; i < 64; i++) {
        out->hex[i] = line[i];
    }
    out->hex[64] = '\0';
    for (i = 0; i < 32; i++) {
        out->digest[i] = (unsigned char)((hex_value(line[i * 2]) << 4)
                                         | hex_value(line[i * 2 + 1]));
    }
    out->name = line + split + 2;
    out->name_length = end - split - 2;
    return OS_OK;
}

int os_manifest_matches(os_stream *s, const os_manifest_line *line)
{
    char actual[OS_DIGEST_HEX];
    unsigned long i;

    if (s == NULL || line == NULL) {
        return OS_ERR_FORMAT;
    }
    os_sha256_hex(s, 0, s->length, actual);
    for (i = 0; i < OS_DIGEST_HEX; i++) {
        if (actual[i] != line->hex[i]) {
            return OS_ERR_FORMAT;
        }
    }
    return OS_OK;
}
