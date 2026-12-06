/* The file-path wrapper: the only part of the C layer that assumes a filesystem exists.
 *
 * The kernel itself takes an `os_stream` and never sees a path (see kernel/kernel.h). Everything a
 * printer or a programmable device would have to replace is in this file, and it is deliberately
 * thin: open, seek, hand the kernel a range, print one line.
 *
 * The one line matters as much as the framing. The verbs and their answers are fixed by
 * tests/README.md, because the harness that compares this build against the Python engine reads
 * exactly that line and nothing else. */

/* ftruncate and fileno are POSIX, not C89, and with -std=c89 glibc hides them behind this macro.
 * Without it the failure lands on a line whose syntax is perfectly fine -- "expected ')' before
 * 'size'" -- because off_t never got declared. It has to be defined before any header, since the
 * macro changes what those headers expose. Windows does not need it and would not know it. */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdio.h>
#include <string.h>

#if defined(_WIN32)
#include <io.h>
#else
#include <unistd.h>
#endif

#include "kernel/kernel.h"

#define OS_EXIT_OK 0
#define OS_EXIT_FAILED 1
#define OS_EXIT_USAGE 2
#define OS_EXIT_UNIMPLEMENTED 3

/* --- a file as a stream ---------------------------------------------------------------------- */

typedef struct {
    FILE *fp;
} file_ctx;

static long file_read(void *ctx, unsigned long offset, unsigned char *buf, unsigned long want)
{
    file_ctx *f = (file_ctx *)ctx;
    size_t got;

    if (fseek(f->fp, (long)offset, SEEK_SET) != 0) {
        return -1;
    }
    got = fread(buf, 1, (size_t)want, f->fp);
    if (got == 0 && ferror(f->fp)) {
        return -1;
    }
    return (long)got;
}

static int open_stream(const char *path, int writable, FILE **fp, file_ctx *ctx, os_stream *stream)
{
    long size;

    /* Only `strip` asks for a writable handle. Reading verbs opening a file for writing would be a
     * permission the tool never uses, and on a read-only medium that alone would turn a question
     * into a failure. */
    *fp = fopen(path, writable ? "r+b" : "rb");
    if (*fp == NULL) {
        fprintf(stderr, "cannot open %s\n", path);
        return OS_EXIT_FAILED;
    }
    if (fseek(*fp, 0, SEEK_END) != 0) {
        fclose(*fp);
        fprintf(stderr, "cannot measure %s\n", path);
        return OS_EXIT_FAILED;
    }
    size = ftell(*fp);
    if (size < 0) {
        fclose(*fp);
        fprintf(stderr, "cannot measure %s\n", path);
        return OS_EXIT_FAILED;
    }
    ctx->fp = *fp;
    stream->read = file_read;
    stream->ctx = ctx;
    stream->length = (unsigned long)size;
    return OS_EXIT_OK;
}

/* --- the verbs ------------------------------------------------------------------------------- */

static int verb_sha256(void)
{
    os_sha ctx;
    unsigned char buf[4096];
    unsigned char digest[32];
    char hex[OS_DIGEST_HEX];
    size_t got;

    /* Read from the standard input rather than from a path: the harness pipes bytes in, and a
     * machine with no filesystem can still be handed a buffer. */
    os_sha_init(&ctx);
    while ((got = fread(buf, 1, sizeof buf, stdin)) > 0) {
        os_sha_update(&ctx, buf, (unsigned int)got);
    }
    if (ferror(stdin)) {
        fprintf(stderr, "cannot read the standard input\n");
        return OS_EXIT_FAILED;
    }
    os_sha_final(&ctx, digest);
    os_sha_hex(digest, hex);
    printf("%s\n", hex);
    return OS_EXIT_OK;
}

static int verb_identify(os_stream *s)
{
    printf("%s\n", os_identify(s));
    return OS_EXIT_OK;
}

static int verb_signable(os_stream *s)
{
    printf("%s\n", os_signable(os_identify(s)) ? "yes" : "no");
    return OS_EXIT_OK;
}

static int verb_certificate_table(os_stream *s)
{
    os_span span = os_certificate_table(s);

    /* The numbers exactly as the directory entry states them, with no opinion attached: a fixture
     * whose entry points at section data still has an entry, and the verb that reports where the
     * table is must not decide on its own that the table is not there. Whether the bytes at that
     * offset are a table is a different question, asked by `strip`. */
    if (!span.present) {
        printf("none\n");
        return OS_EXIT_OK;
    }
    printf("%lu %lu\n", span.offset, span.length);
    return OS_EXIT_OK;
}

/* --- writing, which is why this file exists ----------------------------------------------- */

static int write_at(FILE *fp, unsigned long offset, const unsigned char *data, unsigned long length)
{
    if (fseek(fp, (long)offset, SEEK_SET) != 0) {
        return -1;
    }
    if (fwrite(data, 1, (size_t)length, fp) != (size_t)length) {
        return -1;
    }
    return fflush(fp);
}

static int truncate_to(FILE *fp, unsigned long size)
{
    if (fflush(fp) != 0) {
        return -1;
    }
#if defined(_WIN32)
    return _chsize(_fileno(fp), (long)size) == 0 ? 0 : -1;
#else
    return ftruncate(fileno(fp), (off_t)size) == 0 ? 0 : -1;
#endif
}

/* The four answers `os_plan_strip` can give, as the words a device reports them with. The names are
 * the ones kernel.h uses, lowercased: a device with no filesystem still has to say which one it got,
 * and `refuse` is the one that stops it writing anything at all. */
static const char *plan_name(int action)
{
    switch (action) {
    case OS_STRIP_NONE:        return "none";
    case OS_STRIP_TRUNCATE:    return "truncate";
    case OS_STRIP_CLEAR_ENTRY: return "clear-entry";
    case OS_STRIP_REFUSE:      return "refuse";
    default:                   return "unknown";
    }
}

static int verb_strip(const char *path, FILE *fp, os_stream *s)
{
    os_strip_plan plan;
    unsigned char zero[8];
    unsigned char field[4];
    unsigned long checksum;
    int rc;

    rc = os_plan_strip(s, &plan);
    if (rc != OS_OK) {
        /* The entry points past the end of the file, which is a file to report rather than to act
         * on. Nothing has been written at this point, and nothing will be. */
        printf("result=refused bytes_unchanged=yes\n");
        return OS_EXIT_OK;
    }
    if (plan.action == OS_STRIP_REFUSE) {
        printf("result=refused bytes_unchanged=yes\n");
        return OS_EXIT_OK;
    }
    if (plan.action == OS_STRIP_NONE) {
        printf("result=removed removed=0 size_after=%lu\n", s->length);
        return OS_EXIT_OK;
    }

    /* The checksum is computed over the bytes the file will end up with, which is why it is taken
     * before the truncation but over the shorter range. Signing recomputed it over the file *with*
     * the signature in place, so leaving the old value would make the stripped file match neither
     * hash on record. */
    checksum = os_pe_checksum(s, plan.keep, plan.checksum_at);
    memset(zero, 0, sizeof zero);
    field[0] = (unsigned char)(checksum);
    field[1] = (unsigned char)(checksum >> 8);
    field[2] = (unsigned char)(checksum >> 16);
    field[3] = (unsigned char)(checksum >> 24);

    if (plan.action == OS_STRIP_TRUNCATE && truncate_to(fp, plan.keep) != 0) {
        fprintf(stderr, "cannot truncate %s\n", path);
        return OS_EXIT_FAILED;
    }
    if (write_at(fp, plan.entry_at, zero, 8) != 0) {
        fprintf(stderr, "cannot clear the certificate-table entry in %s\n", path);
        return OS_EXIT_FAILED;
    }
    if (write_at(fp, plan.checksum_at, field, 4) != 0) {
        fprintf(stderr, "cannot rewrite the checksum in %s\n", path);
        return OS_EXIT_FAILED;
    }

    printf("result=removed removed=%lu size_after=%lu table_after=none\n", plan.removed, plan.keep);
    return OS_EXIT_OK;
}

/* The half a device with no filesystem builds: ask what removing the signature would amount to, and
 * stop there. Everything `verb_strip` does after the plan is writing, and writing is the half this
 * layer leaves to the wrapper. Printing the plan instead of acting on it is what makes the split
 * checkable on a machine that has no disk to act on -- and `refuse` is the answer that says the
 * device should leave the bytes alone, which is the only action a printer ever needs to take. */
static int verb_plan_strip(os_stream *s)
{
    os_strip_plan plan;
    int rc;

    rc = os_plan_strip(s, &plan);
    if (rc != OS_OK) {
        /* The entry points past the end of the file: there is no plan to print, and the reason is
         * the file rather than the request. Reported rather than guessed at, for the same reason
         * `verb_strip` reports it rather than acting. */
        printf("plan=refused reason=unreadable\n");
        return OS_EXIT_OK;
    }
    printf("plan=%s offset=%lu removed=%lu keep=%lu entry_at=%lu checksum_at=%lu\n",
           plan_name(plan.action), plan.offset, plan.removed, plan.keep,
           plan.entry_at, plan.checksum_at);
    return OS_EXIT_OK;
}

static int verb_container_stream(os_stream *s)
{
    unsigned long sector_size = 0;
    unsigned long stream_size = 0;
    int found = 0;

    if (os_cfb_signature_stream(s, &sector_size, &stream_size, &found) != OS_OK) {
        printf("result=refused\n");
        return OS_EXIT_OK;
    }
    /* The stream's declared length is not what is reported. A packer that appended to a package
     * without fixing the directory leaves a claim the chain does not reach, and the number a caller
     * reading by offset needs is the one the chain actually yields. */
    printf("sector=%lu stream=%lu\n", sector_size, found ? stream_size : 0ul);
    return OS_EXIT_OK;
}

static int verb_manifest_line(void)
{
    char line[1024];
    os_manifest_line parsed;
    size_t got;

    /* One line from the standard input, for the same reason `sha256` reads there: the harness pipes
     * bytes in, and a device with no filesystem is handed a buffer rather than a path. 1024 is a
     * declared limit on the line, not on what the format can express -- the format says nothing
     * about how long a name may be, and this layer states its bounds instead of allocating its way
     * around them. */
    got = fread(line, 1, sizeof line, stdin);
    if (ferror(stdin)) {
        fprintf(stderr, "cannot read the standard input\n");
        return OS_EXIT_FAILED;
    }
    /* Anything left over means the line was longer than the buffer. Parsing the prefix would be
     * answering about a line that was handed in and then shortened, which is the one thing a check
     * of a format must never do. */
    if (fgetc(stdin) != EOF) {
        printf("valid=no\n");
        return OS_EXIT_OK;
    }
    if (os_manifest_parse(line, (unsigned long)got, &parsed) != OS_OK) {
        printf("valid=no\n");
        return OS_EXIT_OK;
    }
    /* The name is printed by length, not as a string: it points into the buffer and is not
     * terminated there, because terminating it would mean writing into what the caller handed in. */
    printf("valid=yes digest=%s name=%.*s\n", parsed.hex,
           (int)parsed.name_length, parsed.name);
    return OS_EXIT_OK;
}

/* --- the entry point ------------------------------------------------------------------------- */

static void usage(void)
{
    /* Split rather than written as one literal: ISO C90 only requires a compiler to accept strings
     * up to 509 characters, and this message is longer than that. A 1990s compiler that refuses it
     * would be refusing a file that claims to be C89. */
    fprintf(stderr,
            "onlysign-c -- the kernel's file-path wrapper\n"
            "\n"
            "  onlysign-c sha256                        < bytes   > hex digest\n"
            "  onlysign-c identify          <file>               > pe | msi | cab | der | unknown\n"
            "  onlysign-c signable          <file>               > yes | no\n"
            "  onlysign-c certificate_table <file>               > \"1024 72\" | none\n"
            "  onlysign-c strip             <file>    > result=removed|refused ...\n"
            "  onlysign-c container_stream  <file>    > sector=512 stream=4096\n");    /* A second call rather than one longer literal: ISO C90 requires a compiler to accept
     * strings up to 509 characters, and this whole message no longer fits in one. The rule is
     * the one the comment above records; the compiler is what noticed it being broken. */
    fprintf(stderr,
            "  onlysign-c plan_strip        <file>    > plan=truncate|clear-entry|refuse|none\n"
            "  onlysign-c manifest_line                 < bytes   > valid=yes digest=... name=...\n"
            "\n");
    fprintf(stderr,
            "The kernel behind this wrapper takes no path (see c/kernel/kernel.h);\n"
            "this file is the part that assumes a filesystem, and it is the part a\n"
            "device without one does not build.\n");
}

int main(int argc, char **argv)
{
    const char *verb;
    FILE *fp = NULL;
    file_ctx ctx;
    os_stream stream;
    int status;

    if (argc < 2) {
        usage();
        return OS_EXIT_USAGE;
    }
    verb = argv[1];

    if (strcmp(verb, "sha256") == 0) {
        return verb_sha256();
    }
    /* Reads its bytes from the standard input like `sha256`, so it is answered before the block
     * below starts insisting on a path. */
    if (strcmp(verb, "manifest_line") == 0) {
        return verb_manifest_line();
    }
    if (strcmp(verb, "identify") != 0 && strcmp(verb, "signable") != 0
        && strcmp(verb, "certificate_table") != 0 && strcmp(verb, "strip") != 0
        && strcmp(verb, "plan_strip") != 0 && strcmp(verb, "container_stream") != 0) {
        fprintf(stderr, "no such verb: %s\n", verb);
        usage();
        return OS_EXIT_USAGE;
    }
    if (argc < 3) {
        fprintf(stderr, "%s needs a file\n", verb);
        return OS_EXIT_USAGE;
    }

    status = open_stream(argv[2], strcmp(verb, "strip") == 0, &fp, &ctx, &stream);
    if (status != OS_EXIT_OK) {
        return status;
    }

    if (strcmp(verb, "identify") == 0) {
        status = verb_identify(&stream);
    } else if (strcmp(verb, "signable") == 0) {
        status = verb_signable(&stream);
    } else if (strcmp(verb, "certificate_table") == 0) {
        status = verb_certificate_table(&stream);
    } else if (strcmp(verb, "strip") == 0) {
        status = verb_strip(argv[2], fp, &stream);
    } else if (strcmp(verb, "plan_strip") == 0) {
        status = verb_plan_strip(&stream);
    } else {
        status = verb_container_stream(&stream);
    }

    fclose(fp);
    return status;
}
