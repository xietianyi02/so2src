#include <stdint.h>

unsigned int bucket(unsigned int a0) {
    return a0 >> 10 & 0x7fff;
}
