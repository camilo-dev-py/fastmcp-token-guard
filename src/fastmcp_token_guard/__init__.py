from importlib.metadata import version, PackageNotFoundError

from fastmcp_token_guard.adapters.input.middleware import McpGuardMiddleware
from fastmcp_token_guard.adapters.output.jwt_validator import JWTValidator
from fastmcp_token_guard.adapters.output.jwe_validator import JWEValidator
from fastmcp_token_guard.adapters.output.jwks_validator import JWKSValidator
from fastmcp_token_guard.adapters.output.proxy_validator import ProxyValidator
from fastmcp_token_guard.adapters.output.in_memory_rate_limiter import InMemoryRateLimiter
from fastmcp_token_guard.adapters.output.redis_rate_limiter import RedisRateLimiter
from fastmcp_token_guard.core.ports.token_validator_port import TokenValidatorPort
from fastmcp_token_guard.core.ports.rate_limiter_port import RateLimiterPort

try:
    __version__ = version("fastmcp-token-guard")
except PackageNotFoundError:
    __version__ = "unknown"

__all__ = [
    "McpGuardMiddleware",
    "JWTValidator",
    "JWEValidator",
    "JWKSValidator",
    "ProxyValidator",
    "InMemoryRateLimiter",
    "RedisRateLimiter",
    "TokenValidatorPort",
    "RateLimiterPort",
]
