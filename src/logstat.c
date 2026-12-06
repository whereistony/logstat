/*
 * logstat - summarize web server access logs (Common/Combined Log Format).
 *
 * Reads one or more log files (or standard input) in a single pass and
 * prints: total and malformed lines, status code classes, top client IPs,
 * top requested paths and an hourly histogram.
 *
 * Build: cc -std=c99 -Wall -Wextra -pedantic -O2 src/logstat.c -o logstat
 */
#define _POSIX_C_SOURCE 200809L   /* getline, strdup, getopt */

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ---------- small helpers ---------- */

static void *xcalloc(size_t n, size_t size)
{
    void *p = calloc(n, size);
    if (p == NULL) {
        perror("logstat");
        exit(2);
    }
    return p;
}

/* ---------- counting table: string -> count (open addressing) ---------- */

struct entry {
    char *key;
    long count;
};

struct table {
    struct entry *slots;
    size_t cap;    /* always a power of two */
    size_t used;
};

static unsigned long hash_str(const char *s)   /* FNV-1a */
{
    unsigned long h = 2166136261UL;
    while (*s != '\0') {
        h ^= (unsigned char)*s++;
        h *= 16777619UL;
    }
    return h;
}

static void table_init(struct table *t)
{
    t->cap = 64;
    t->used = 0;
    t->slots = xcalloc(t->cap, sizeof *t->slots);
}

/* Returns the slot that holds key, or the empty slot where it belongs. */
static struct entry *find_slot(struct entry *slots, size_t cap, const char *key)
{
    size_t i = hash_str(key) & (cap - 1);
    while (slots[i].key != NULL && strcmp(slots[i].key, key) != 0)
        i = (i + 1) & (cap - 1);   /* linear probing */
    return &slots[i];
}

static void table_grow(struct table *t)
{
    size_t new_cap = t->cap * 2;
    struct entry *new_slots = xcalloc(new_cap, sizeof *new_slots);

    for (size_t i = 0; i < t->cap; i++) {
        if (t->slots[i].key != NULL)
            *find_slot(new_slots, new_cap, t->slots[i].key) = t->slots[i];
    }
    free(t->slots);
    t->slots = new_slots;
    t->cap = new_cap;
}

static void table_add(struct table *t, const char *key)
{
    if ((t->used + 1) * 10 > t->cap * 7)   /* keep the load factor below 0.7 */
        table_grow(t);

    struct entry *e = find_slot(t->slots, t->cap, key);
    if (e->key == NULL) {
        e->key = strdup(key);
        if (e->key == NULL) {
            perror("logstat");
            exit(2);
        }
        t->used++;
    }
    e->count++;
}

static void table_free(struct table *t)
{
    for (size_t i = 0; i < t->cap; i++)
        free(t->slots[i].key);
    free(t->slots);
}

static int by_count_desc(const void *a, const void *b)
{
    const struct entry *x = a;
    const struct entry *y = b;
    if (x->count != y->count)
        return x->count < y->count ? 1 : -1;
    return strcmp(x->key, y->key);   /* stable, predictable order for ties */
}

static void print_top(const char *title, const struct table *t, int n)
{
    printf("\nTop %d %s:\n", n, title);
    if (t->used == 0) {
        printf("  (none)\n");
        return;
    }

    struct entry *list = xcalloc(t->used, sizeof *list);
    size_t k = 0;
    for (size_t i = 0; i < t->cap; i++) {
        if (t->slots[i].key != NULL)
            list[k++] = t->slots[i];
    }
    qsort(list, k, sizeof *list, by_count_desc);

    for (size_t i = 0; i < k && i < (size_t)n; i++)
        printf("  %6ld  %s\n", list[i].count, list[i].key);
    free(list);
}

/* ---------- parsing ---------- */

struct record {
    char *ip;
    char *path;
    int hour;
    int status;
};

/*
 * Parses one line in place, for example:
 *   192.168.1.10 - - [10/Oct/2026:13:55:36 +0200] "GET /index.html HTTP/1.1" 200 2326
 * Returns 0 on success and -1 if the line is malformed.
 */
static int parse_record(char *line, struct record *r)
{
    /* 1. client address: the first field */
    char *p = strchr(line, ' ');
    if (p == NULL || p == line)
        return -1;
    *p++ = '\0';
    r->ip = line;

    /* 2. time: the hour follows the first ':' after '[' */
    p = strchr(p, '[');
    if (p == NULL)
        return -1;
    char *colon = strchr(p, ':');
    if (colon == NULL || !isdigit((unsigned char)colon[1]) || !isdigit((unsigned char)colon[2]))
        return -1;
    r->hour = (colon[1] - '0') * 10 + (colon[2] - '0');
    if (r->hour > 23)
        return -1;

    /* 3. request line in quotes: keep the path */
    char *req = strchr(colon, '"');
    if (req == NULL)
        return -1;
    char *req_end = strchr(req + 1, '"');
    if (req_end == NULL)
        return -1;
    *req_end = '\0';

    char *method_end = strchr(req + 1, ' ');
    if (method_end == NULL)
        return -1;
    r->path = method_end + 1;
    char *path_end = strchr(r->path, ' ');
    if (path_end != NULL)
        *path_end = '\0';
    if (*r->path == '\0')
        return -1;

    /* 4. status code right after the request */
    char *end;
    long status = strtol(req_end + 1, &end, 10);
    if (end == req_end + 1 || status < 100 || status > 599)
        return -1;
    r->status = (int)status;
    return 0;
}

/* ---------- statistics ---------- */

struct stats {
    long requests;
    long malformed;
    long by_class[6];   /* index 1..5 = 1xx..5xx */
    long by_hour[24];
    struct table ips;
    struct table paths;
};

static void process_stream(FILE *in, struct stats *st, int only_class)
{
    char *line = NULL;
    size_t cap = 0;

    while (getline(&line, &cap, in) != -1) {
        if (line[strspn(line, " \t\r\n")] == '\0')
            continue;   /* blank line */

        struct record r;
        if (parse_record(line, &r) != 0) {
            st->malformed++;
            continue;
        }

        int cls = r.status / 100;
        if (only_class != 0 && cls != only_class)
            continue;

        st->requests++;
        st->by_class[cls]++;
        st->by_hour[r.hour]++;
        table_add(&st->ips, r.ip);
        table_add(&st->paths, r.path);
    }
    free(line);
}

static void print_report(const struct stats *st, int top_n)
{
    static const char bars[] = "########################################";   /* 40 */

    printf("Requests:         %ld\n", st->requests);
    printf("Malformed lines:  %ld\n", st->malformed);

    printf("\nStatus codes:\n");
    for (int c = 1; c <= 5; c++) {
        if (st->by_class[c] == 0)
            continue;
        printf("  %dxx  %6ld  %5.1f%%\n", c, st->by_class[c],
               100.0 * (double)st->by_class[c] / (double)st->requests);
    }

    print_top("IPs", &st->ips, top_n);
    print_top("paths", &st->paths, top_n);

    long max = 0;
    for (int h = 0; h < 24; h++) {
        if (st->by_hour[h] > max)
            max = st->by_hour[h];
    }

    printf("\nRequests per hour:\n");
    for (int h = 0; h < 24; h++) {
        if (st->by_hour[h] == 0)
            continue;
        int len = (int)((st->by_hour[h] * 40 + max - 1) / max);   /* round up, 1..40 */
        printf("  %02d  %-40.*s  %ld\n", h, len, bars, st->by_hour[h]);
    }
}

static void usage(FILE *out)
{
    fprintf(out,
            "Usage: logstat [-n N] [-s CLASS] [FILE...]\n"
            "Summarize web server access logs (Common/Combined Log Format).\n"
            "\n"
            "  -n N      show the top N IPs and paths (default 5)\n"
            "  -s CLASS  count only responses of one status class (1-5, e.g. 4 = 4xx)\n"
            "  -h        show this help\n"
            "\n"
            "With no FILE, or when FILE is -, read standard input.\n");
}

int main(int argc, char **argv)
{
    int top_n = 5;
    int only_class = 0;
    int opt;

    while ((opt = getopt(argc, argv, "n:s:h")) != -1) {
        switch (opt) {
        case 'n':
            top_n = atoi(optarg);
            if (top_n <= 0) {
                fprintf(stderr, "logstat: -n needs a positive number\n");
                return 2;
            }
            break;
        case 's':
            only_class = atoi(optarg);
            if (only_class < 1 || only_class > 5) {
                fprintf(stderr, "logstat: -s needs a status class from 1 to 5\n");
                return 2;
            }
            break;
        case 'h':
            usage(stdout);
            return 0;
        default:
            usage(stderr);
            return 2;
        }
    }

    struct stats st;
    memset(&st, 0, sizeof st);
    table_init(&st.ips);
    table_init(&st.paths);

    int exit_code = 0;
    if (optind == argc) {
        process_stream(stdin, &st, only_class);
    } else {
        for (int i = optind; i < argc; i++) {
            if (strcmp(argv[i], "-") == 0) {
                process_stream(stdin, &st, only_class);
                continue;
            }
            FILE *f = fopen(argv[i], "r");
            if (f == NULL) {
                perror(argv[i]);
                exit_code = 1;
                continue;
            }
            process_stream(f, &st, only_class);
            fclose(f);
        }
    }

    print_report(&st, top_n);
    table_free(&st.ips);
    table_free(&st.paths);
    return exit_code;
}
