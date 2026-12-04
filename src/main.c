#include "lab.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#ifdef TEST
#define main main_exclude
#endif

static void usage(FILE *f)
{
    fprintf(f, "Usage: myapp [-s] <capture>\n\n"
               "  -s         print only the flow summary\n"
               "  <capture>  a pcap file of Ethernet frames\n");
}

static uint8_t *read_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        return NULL;
    }
    size_t cap = 65536, n = 0;
    uint8_t *buf = malloc(cap);
    while (buf) {
        size_t got = fread(buf + n, 1, cap - n, f);
        n += got;
        if (n < cap) {
            break;
        }
        uint8_t *nb = realloc(buf, cap * 2);
        if (!nb) {
            free(buf);
            buf = NULL;
            break;
        }
        buf = nb;
        cap *= 2;
    }
    int bad = ferror(f);
    fclose(f);
    if (bad) {
        free(buf);
        return NULL;
    }
    *len = n;
    return buf;
}

int main(int argc, char **argv)
{
    int summary = 0, opt;
    if (argc == 1) {
        usage(stdout);
        return 0;
    }
    while ((opt = getopt(argc, argv, "s")) != -1) {
        if (opt == 's') {
            summary = 1;
        } else {
            usage(stderr);
            return 1;
        }
    }
    if (optind != argc - 1) {
        usage(stderr);
        return 1;
    }
    size_t len = 0;
    uint8_t *data = read_file(argv[optind], &len);
    if (!data) {
        fprintf(stderr, "myapp: cannot read %s\n", argv[optind]);
        return 2;
    }
    int rc = run_capture(data, len, summary, stdout, stderr);
    free(data);
    return rc;
}
