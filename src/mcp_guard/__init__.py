from importlib.metadata import version, PackageNotFoundError

from mcp_guard.adapters.input.middleware import McpGuardMiddleware
from mcp_guard.adapters.output.jwt_validator import JWTValidator
from mcp_guard.adapters.output.jwe_validator import JWEValidator
from mcp_guard.adapters.output.jwks_validator import JWKSValidator
from mcp_guard.adapters.output.proxy_validator import ProxyValidator
from mcp_guard.adapters.output.in_memory_rate_limiter import InMemoryRateLimiter
from mcp_guard.adapters.output.redis_rate_limiter import RedisRateLimiter
from mcp_guard.core.ports.token_validator_port import TokenValidatorPort
from mcp_guard.core.ports.rate_limiter_port import RateLimiterPort

try:
    __version__ = version("mcp-guard")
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
