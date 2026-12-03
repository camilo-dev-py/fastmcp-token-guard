import logging
import time
from collections import defaultdict

from fastmcp_token_guard.core.ports.rate_limiter_port import RateLimiterPort

logger = logging.getLogger(__name__)


class InMemoryRateLimiter(RateLimiterPort):

    def __init__(self, max_requests: int = 10, window_seconds: float = 60.0, whitelist: set[str] | None = None):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.whitelist = whitelist or set()
        self._requests: dict[str, list[float]] = defaultdict(list)

    async def is_allowed(self, key: str) -> bool:
        if key in self.whitelist:
            return True

        now = time.time()
        window_start = now - self.window_seconds

        self._requests[key] = [
            timestamp for timestamp in self._requests[key]
            if timestamp > window_start
        ]

        if not self._requests[key]:
            del self._requests[key]
            self._requests[key].append(now)
            return True

        if len(self._requests[key]) >= self.max_requests:
            logger.warning(f"[ Rate limit exceeded ]: key={key}")
            return False

        self._requests[key].append(now)
        return True
