from fastmcp_token_guard.core.ports.rate_limiter_port import RateLimiterPort
from fastmcp_token_guard.core.ports.token_validator_port import TokenValidatorPort


class AuthService:

    def __init__(self, token_validator: TokenValidatorPort, rate_limiter: RateLimiterPort | None):
        self.token_validator = token_validator
        self.rate_limiter = rate_limiter

    async def authenticate(self, token: str, key: str) -> bool:
        if self.rate_limiter and not await self.rate_limiter.is_allowed(key=key):
            return False
        return await self.token_validator.validate(token=token)
