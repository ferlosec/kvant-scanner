"""Per-host and global rate limits with concurrency caps (asyncio)."""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict

from kvant import clock


class _Bucket:
    def __init__(self, rate: float, burst: float | None = None):
        self.rate = max(rate, 0.001)
        self.capacity = burst if burst is not None else max(1.0, rate)
        self.tokens = self.capacity
        self.updated = time.monotonic()
        self.lock = asyncio.Lock()

    async def take(self) -> None:
        async with self.lock:
            while True:
                now = time.monotonic()
                self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.rate)
                self.updated = now
                if self.tokens >= 1:
                    self.tokens -= 1
                    return
                await asyncio.sleep((1 - self.tokens) / self.rate)


class Limiter:
    """The rate is kept per address, so a server sees the same rate however many of its ports are
    scanned. The count of connections open at once is kept per address and port."""

    def __init__(self, per_host_rate: float, global_rate: float, concurrency: int, per_target_concurrency: int):
        self.per_host_rate = per_host_rate
        self.global_bucket = _Bucket(global_rate)
        self.global_sem = asyncio.Semaphore(max(1, concurrency))
        self.host_buckets: dict[str, _Bucket] = {}
        self.target_sems: dict[str, asyncio.Semaphore] = defaultdict(
            lambda: asyncio.Semaphore(max(1, per_target_concurrency)))
        self.count = 0

    def slot(self, host: str, port: int | None = None) -> _Slot:
        if host not in self.host_buckets:
            self.host_buckets[host] = _Bucket(self.per_host_rate)
        return _Slot(self, host, f"{host}|{port}" if port is not None else host)


class _Slot:
    def __init__(self, lim: Limiter, host: str, target: str):
        self.lim = lim
        self.host = host
        self.target = target

    async def __aenter__(self):
        await self.lim.target_sems[self.target].acquire()
        await self.lim.global_sem.acquire()
        await self.lim.host_buckets[self.host].take()
        await self.lim.global_bucket.take()
        self.lim.count += 1
        clock.mark("first connection")
        return self

    async def __aexit__(self, *exc):
        self.lim.global_sem.release()
        self.lim.target_sems[self.target].release()
        return False
