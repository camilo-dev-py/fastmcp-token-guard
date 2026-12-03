import logging
import json

from fastmcp_token_guard.config.settings import get_settings
from fastmcp_token_guard.core.domain.auth_service import AuthService
from fastmcp_token_guard.core.ports.rate_limiter_port import RateLimiterPort
from fastmcp_token_guard.core.ports.token_validator_port import TokenValidatorPort

logger = logging.getLogger(__name__)

settings = get_settings()


class McpGuardMiddleware:

    def __init__(self, app, token_validator: TokenValidatorPort, rate_limiter: RateLimiterPort | None = None,
                 exclude_paths: set[str] | None = None):
        self.app = app
        self.auth_service = AuthService(token_validator, rate_limiter)
        self.exclude_paths = exclude_paths or set(settings.MCP_GUARD_EXCLUDE_PATHS)

    async def __call__(self, scope, receive, send) -> None:
        is_passthrough = scope.get("type") not in {"http", "websocket"} or scope.get("path") in self.exclude_paths
        if is_passthrough:
            return await self.app(scope, receive, send)
        headers = self._get_headers(scope)

        token = self._extract_token(headers=headers)
        if not token:
            return await self._send_error(send, 401, "Unauthorized", "Missing token")

        key = self._extract_key(headers=headers, scope=scope)
        if not await self.auth_service.authenticate(token, key):
            await self._send_error(send, 401, "Unauthorized", "Invalid token or rate limit exceeded")
            return

        await self.app(scope, receive, send)

    @staticmethod
    def _get_headers(scope: dict[str, str]) -> dict:
        return {k.lower(): v for k, v in scope.get("headers", [])}

    @staticmethod
    def _extract_token(headers: dict) -> str | None:
        auth_bytes = headers.get(b"authorization")
        if not auth_bytes:
            return None
        return auth_bytes.decode()

    @staticmethod
    def _extract_key(headers: dict, scope: dict) -> str:
        client = scope.get("client")
        ip = client[0] if client else "unknown"
        forwarded = headers.get(b"x-forwarded-for")
        if forwarded:
            ip = forwarded.decode().split(",")[0].strip()
        return ip

    @staticmethod
    async def _send_error(send, status_code: int, error: str, detail: str):
        body = json.dumps({"error": error, "detail": detail}).encode()
        await send({
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
            ],
        })
        await send({
            "type": "http.response.body",
            "body": body,
            "more_body": False,
        })
