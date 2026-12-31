/*
 * heapbox: the reverse engineering lab's one target program (milestone M7).
 *
 * It reads a record from stdin: a 4-byte little-endian length, then up to 4096 bytes of body. It puts the body in
 * the first of two 64-byte heap buffers through copy_record, prints how many bytes it copied, frees both buffers and
 * exits 0.
 *
 * copy_record trusts the length it is given and never checks it against the 64 bytes of its destination: that is
 * the planted heap overflow, and the only bug here. Built with the fix macro defined, copy_record refuses a length
 * over 64 and the program is the patched twin. Only standard C and libc are used, so the same source builds for Windows.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BOX_SIZE 64
#define BODY_MAX 4096

static size_t copied;

static __attribute__((noinline)) void copy_record(unsigned char *dst, const unsigned char *src, size_t len)
{
#ifdef KNIGHT_FIXED
    if (len > BOX_SIZE)
        return;
#endif
    memcpy(dst, src, len);
    copied = len;
}

static int read_length(size_t *len)
{
    unsigned char raw[4];

    if (fread(raw, 1, sizeof raw, stdin) != sizeof raw)
        return -1;
    *len = (size_t)raw[0] | (size_t)raw[1] << 8 | (size_t)raw[2] << 16 | (size_t)raw[3] << 24;
    return 0;
}

int main(void)
{
    unsigned char body[BODY_MAX];
    unsigned char *box;
    unsigned char *next;
    size_t want = 0;
    size_t got;

    box = malloc(BOX_SIZE);
    next = malloc(BOX_SIZE);
    if (box == NULL || next == NULL) {
        free(box);
        free(next);
        return 0;
    }
    memset(box, 0, BOX_SIZE);
    memset(next, 0, BOX_SIZE);

    if (read_length(&want) == 0) {
        if (want > BODY_MAX)
            want = BODY_MAX;
        got = fread(body, 1, want, stdin);
        copy_record(box, body, got);
    }
    printf("%lu\n", (unsigned long)copied);

    free(box);
    free(next);
    return 0;
}
