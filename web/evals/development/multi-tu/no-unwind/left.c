static __attribute__((noinline)) unsigned triple(unsigned x) { return x * 3 + 4; }
unsigned advance(unsigned x) { return triple(x) + 1; }
