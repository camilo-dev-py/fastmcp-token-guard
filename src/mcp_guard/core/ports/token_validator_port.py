from abc import ABC, abstractmethod


class TokenValidatorPort(ABC):

    @abstractmethod
    async def validate(self, token: str) -> bool: ...
