/* dbxx_state.h - write dbxxtender state dumps ("dbxx-state 1") from a native program.
 *
 * Single header, C89 plus `long long`, stdio only, so it builds in a modern rebuild and in an old
 * DOS compiler alike. A rebuild or a decompiled port writes its state at a chosen moment, the
 * emulator side writes the original's with `dbxxtender dump`, and `dbxxtender compare` diffs them.
 *
 *     dbxx_state s;
 *     if (dbxx_state_open(&s, "state.txt")) {
 *         dbxx_state_meta(&s, "moment", "frame 120");
 *         dbxx_state_int(&s, "player.health", player.health);
 *         dbxx_state_begin(&s, "player.pos");
 *         dbxx_state_add_int(&s, player.x); dbxx_state_add_int(&s, player.y);
 *         dbxx_state_end(&s);
 *         dbxx_state_bytes(&s, "player.name", player.name, sizeof player.name);
 *         dbxx_state_close(&s);
 *     }
 *
 * Names must not contain spaces. Licence: MIT, like the rest of dbxxtender.
 */
#ifndef DBXX_STATE_H
#define DBXX_STATE_H

#include <stdio.h>

typedef struct dbxx_state {
    FILE *file;
} dbxx_state;

/* Returns 1 on success, 0 if the file can't be created. */
static int dbxx_state_open(dbxx_state *s, const char *path)
{
    s->file = fopen(path, "w");
    if (s->file == NULL)
        return 0;
    fputs("dbxx-state 1\n", s->file);
    return 1;
}

static void dbxx_state_meta(dbxx_state *s, const char *key, const char *value)
{
    fprintf(s->file, "@%s %s\n", key, value);
}

/* A line with several values: begin, any number of add_*, end. */
static void dbxx_state_begin(dbxx_state *s, const char *name)
{
    fputs(name, s->file);
}

static void dbxx_state_add_int(dbxx_state *s, long long value)
{
    fprintf(s->file, " %lld", value);
}

static void dbxx_state_add_float(dbxx_state *s, double value)
{
    char text[40];
    const char *c;
    sprintf(text, "%.17g", value);
    for (c = text; *c; c++) {
        if (*c == '.' || *c == 'e' || *c == 'n' || *c == 'i')
            break;
    }
    fprintf(s->file, *c ? " %s" : " %s.0", text);
}

static void dbxx_state_add_bytes(dbxx_state *s, const void *data, unsigned long length)
{
    const unsigned char *p = (const unsigned char *)data;
    unsigned long i;
    fputs(" #", s->file);
    for (i = 0; i < length; i++)
        fprintf(s->file, "%02x", p[i]);
}

static void dbxx_state_end(dbxx_state *s)
{
    fputc('\n', s->file);
}

/* One-value shorthands. */
static void dbxx_state_int(dbxx_state *s, const char *name, long long value)
{
    dbxx_state_begin(s, name);
    dbxx_state_add_int(s, value);
    dbxx_state_end(s);
}

static void dbxx_state_float(dbxx_state *s, const char *name, double value)
{
    dbxx_state_begin(s, name);
    dbxx_state_add_float(s, value);
    dbxx_state_end(s);
}

static void dbxx_state_bytes(dbxx_state *s, const char *name, const void *data, unsigned long length)
{
    dbxx_state_begin(s, name);
    dbxx_state_add_bytes(s, data, length);
    dbxx_state_end(s);
}

/* Returns 1 if everything was written, 0 on a write error. */
static int dbxx_state_close(dbxx_state *s)
{
    int ok = !ferror(s->file);
    if (fclose(s->file) != 0)
        ok = 0;
    s->file = NULL;
    return ok;
}

#endif
