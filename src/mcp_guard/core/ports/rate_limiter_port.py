from abc import ABC, abstractmethod


class RateLimiterPort(ABC):

    @abstractmethod
    async def is_allowed(self, key: str) -> bool: ...
       