/* LE test program: a flat 32-bit DOS/4GW-style executable with a code object and a data object.
 * The extender loads the two objects at different offsets from their static (link-time)
 * addresses, which is what the object map has to cope with. Built by tests/programs/build_le.py
 * with Open Watcom; DOSBox-X supplies the extender at run time. */
volatile unsigned long marker = 0xC0DE0032UL;
volatile unsigned long counter;

void tick(void)
{
    counter++;
}

/* Never called: coverage tests check that it stays uncovered. */
void never(void)
{
    counter = 0;
}

int main(void)
{
    for (;;)
        tick();
    return 0;
}
