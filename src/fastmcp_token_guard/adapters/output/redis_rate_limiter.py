import logging
import time

from fastmcp_token_guard.core.ports.rate_limiter_port import RateLimiterPort

logger = logging.getLogger(__name__)


class RedisRateLimiter(RateLimiterPort):

    def __init__(self, redis_client, max_requests: int = 10, window_seconds: float = 60.0,
                 whitelist: set[str] | None = None, key_prefix: str = "mcp_guard:rate_limit:", fail_open: bool = True):
        self.redis_client = redis_client
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.whitelist = whitelist or set()
        self.key_prefix = key_prefix
        self.fail_open = fail_open

    async def is_allowed(self, key: str) -> bool:
        if key in self.whitelist:
            return True

        redis_key = f"{self.key_prefix}{key}"
        now = time.time()
        window_start = now - self.window_seconds

        try:
            async with self.redis_client.pipeline() as pipe:
                await pipe.zremrangebyscore(redis_key, 0, window_start)
                await pipe.zcard(redis_key)
                await pipe.zadd(redis_key, {str(now): now})
                await pipe.expire(redis_key, int(self.window_seconds))
                results = await pipe.execute()

            count = results[1]
            if count >= self.max_requests:
                logger.warning(f"[ Rate limit exceeded ]: key={key}")
                return False

            return True
        except Exception as e:
            logger.error(f"[ Redis rate limiter error ]: {e}")
            return self.fail_open
