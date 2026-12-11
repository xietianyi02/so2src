#include <stdint.h>

struct Counter {
    uint32_t value;
    uint32_t limit;
};

uint32_t clamp_counter(struct Counter *counter);

uint32_t add_counter(struct Counter *counter, uint32_t value)
{
    counter->value += value;
    return clamp_counter(counter);
}

uint32_t clamp_counter(struct Counter *counter)
{
    if (counter->value > counter->limit)
        counter->value = counter->limit;
    return counter->value;
}
