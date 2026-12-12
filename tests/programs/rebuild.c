/* A "rebuild" of le32.c for the state-dump test: it reaches the same state as the original after
 * a given number of tick() calls, without running the original's loop, and writes it with
 * include/dbxx_state.h. Usage: REBUILD <ticks> <output file>. Built by build_le.compile_dos4g. */
#include <stdlib.h>
#include "dbxx_state.h"

int main(int argc, char **argv)
{
    unsigned long marker = 0xC0DE0032UL;
    unsigned long counter;
    static const unsigned char name[3] = { 'L', 'E', 0 };
    dbxx_state s;

    if (argc < 3)
        return 2;
    counter = strtoul(argv[1], NULL, 10);
    if (!dbxx_state_open(&s, argv[2]))
        return 1;
    dbxx_state_meta(&s, "program", "rebuild");
    dbxx_state_meta(&s, "moment", "tick entry");
    dbxx_state_int(&s, "counter", (long long)counter);
    dbxx_state_begin(&s, "marker");
    dbxx_state_add_int(&s, (long long)(marker & 0xFFFF));
    dbxx_state_add_int(&s, (long long)(marker >> 16));
    dbxx_state_end(&s);
    dbxx_state_int(&s, "globals.lo", (long long)(marker & 0xFFFF));
    dbxx_state_int(&s, "globals.hi", (long long)(marker >> 16));
    /* format checks, ignored by the comparison */
    dbxx_state_float(&s, "rebuild.half", 1.5);
    dbxx_state_float(&s, "rebuild.whole", 3.0);
    dbxx_state_bytes(&s, "rebuild.name", name, sizeof name);
    dbxx_state_int(&s, "rebuild.negative", -12345678901LL);
    return dbxx_state_close(&s) ? 0 : 1;
}
