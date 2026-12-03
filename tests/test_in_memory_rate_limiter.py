import pytest
from fastmcp_token_guard.adapters.output.in_memory_rate_limiter import InMemoryRateLimiter


class TestInMemoryRateLimiter:

    async def test_allows_requests_under_limit(self):
        limiter = InMemoryRateLimiter(max_requests=3, window_seconds=60.0)
        assert await limiter.is_allowed("192.168.1.1") is True
        assert await limiter.is_allowed("192.168.1.1") is True
        assert await limiter.is_allowed("192.168.1.1") is True

    async def test_blocks_requests_over_limit(self):
        limiter = InMemoryRateLimiter(max_requests=3, window_seconds=60.0)
        await limiter.is_allowed("192.168.1.1")
        await limiter.is_allowed("192.168.1.1")
        await limiter.is_allowed("192.168.1.1")
        assert await limiter.is_allowed("192.168.1.1") is False

    async def test_whitelist_always_allowed(self):
        limiter = InMemoryRateLimiter(max_requests=1, whitelist={"192.168.1.1"})
        assert await limiter.is_allowed("192.168.1.1") is True
        assert await limiter.is_allowed("192.168.1.1") is True
        assert await limiter.is_allowed("192.168.1.1") is True

    async def test_different_keys_are_independent(self):
        limiter = InMemoryRateLimiter(max_requests=1, window_seconds=60.0)
        assert await limiter.is_allowed("192.168.1.1") is True
        assert await limiter.is_allowed("192.168.1.2") is True
        assert await limiter.is_allowed("192.168.1.1") is False
        assert await limiter.is_allowed("192.168.1.2") is False