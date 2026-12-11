#include <stdint.h>

int quartz_fold(unsigned int a0, unsigned int a1) {
    return (a0 ^ a1) + 0x60;
}

int quartz_slot(unsigned int a0) {
    return (a0 & 0x6e) * 5;
}

int quartz_advance(int a0) {
    return a0 * 3 + 0x60;
}
