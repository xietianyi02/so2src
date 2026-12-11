int quartz_fold(unsigned int a0, unsigned int a1)
{
    return (int)((a0 ^ a1) + 0x60u);
}

int quartz_slot(unsigned int a0)
{
    return (int)((a0 & 0x6eu) * 5u);
}

int quartz_advance(int a0)
{
    return (int)((unsigned int)a0 * 3u + 0x60u);
}
