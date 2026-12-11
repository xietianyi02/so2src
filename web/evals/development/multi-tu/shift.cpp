#include "pair.h"

unsigned shifted_sum(const Pair *pair, unsigned delta) {
    return sum_pair(pair) + delta;
}
