/* Real-mode test program: a 16-bit large-model MZ executable (far code and data, so the image
 * carries segment relocations that DOS fixes up at load time). Built by tests/programs/build_le.py
 * (compile_dos4g with system "dos"). Same shape as le32.c. */
volatile unsigned long marker = 0xC0DE0016UL;
volatile unsigned long counter;

void tick(void)
{
    counter++;
}

int main(void)
{
    for (;;)
        tick();
    return 0;
}
