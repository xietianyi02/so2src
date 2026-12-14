"""Admission control for independent work within one evidence job."""

import os
from time import monotonic

import psutil


MIB = 1024 ** 2


def ceiling():
    # Leave capacity for the parser, UI and OS even on high-core-count hosts.
    cpus = psutil.cpu_count() or 1
    try:
        configured = int(os.environ.get("SO2SRC_EVIDENCE_WORKERS", "4"))
    except ValueError:
        configured = 4
    return max(1, min(configured, cpus - 1))


class Capacity:
    def __init__(self):
        self.maximum = ceiling()
        self.cpus = psutil.cpu_count() or 1
        self.busy = 0
        self.sampled = monotonic()
        psutil.cpu_percent()

    def slots(self, active=0, cost=768 * MIB):
        # Count only additional allocations against currently available memory.
        # Under pressure drain work first, always permitting one unit to advance.
        memory = psutil.virtual_memory()
        reserve = max(1024 * MIB, memory.total // 10)
        free = memory.available - reserve
        if free <= 0:
            return 1
        now = monotonic()
        if now - self.sampled >= 1:
            self.busy = psutil.cpu_percent() * self.cpus / 100
            self.sampled = now
        cpu = active + max(0, round(self.cpus - self.busy - 1))
        return max(1, min(self.maximum, cpu, active + free // cost))
