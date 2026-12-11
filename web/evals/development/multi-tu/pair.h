struct Pair {
    unsigned left;
    unsigned right;
};
#ifdef __cplusplus
extern "C" {
#endif
unsigned sum_pair(const struct Pair *pair);
unsigned shifted_sum(const struct Pair *pair, unsigned delta);
#ifdef __cplusplus
}
#endif
