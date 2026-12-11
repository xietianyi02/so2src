int Meter::measure(void)
{
  return quartz_slot() + 1;
}
