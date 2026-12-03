import pytest
from unittest.mock import AsyncMock
from fastmcp_token_guard.adapters.input.middleware import McpGuardMiddleware
from fastmcp_token_guard.core.ports.token_validator_port import TokenValidatorPort


class AlwaysValidValidator(TokenValidatorPort):
    async def validate(self, token: str) -> bool:
        return True


class AlwaysInvalidValidator(TokenValidatorPort):
    async def validate(self, token: str) -> bool:
        return False


def make_scope(path: str = "/mcp", client_ip: str = "127.0.0.1", token: str | None = "Bearer test-token"):
    headers = []
    if token:
        headers.append((b"authorization", token.encode()))
    return {
        "type": "http",
        "path": path,
        "client": (client_ip, 8000),
        "headers": headers,
    }


class TestMcpGuardMiddleware:

    async def test_valid_token_passes(self):
        app = AsyncMock()
        middleware = McpGuardMiddleware(app, token_validator=AlwaysValidValidator())
        scope = make_scope()
        receive, send = AsyncMock(), AsyncMock()
        await middleware(scope, receive, send)
        app.assert_called_once_with(scope, receive, send)

    async def test_invalid_token_blocked(self):
        app = AsyncMock()
        middleware = McpGuardMiddleware(app, token_validator=AlwaysInvalidValidator())
        scope = make_scope()
        receive, send = AsyncMock(), AsyncMock()
        await middleware(scope, receive, send)
        app.assert_not_called()

    async def test_missing_token_blocked(self):
        app = AsyncMock()
        middleware = McpGuardMiddleware(app, token_validator=AlwaysValidValidator())
        scope = make_scope(token=None)
        receive, send = AsyncMock(), AsyncMock()
        await middleware(scope, receive, send)
        app.assert_not_called()

    async def test_excluded_path_passes(self):
        app = AsyncMock()
        middleware = McpGuardMiddleware(app, token_validator=AlwaysInvalidValidator(), exclude_paths={"/healthcheck"})
        scope = make_scope(path="/healthcheck", token=None)
        receive, send = AsyncMock(), AsyncMock()
        await middleware(scope, receive, send)
        app.assert_called_once_with(scope, receive, send)

    async def test_lifespan_passes(self):
        app = AsyncMock()
        middleware = McpGuardMiddleware(app, token_validator=AlwaysInvalidValidator())
        scope = {"type": "lifespan"}
        receive, send = AsyncMock(), AsyncMock()
        await middleware(scope, receive, send)
        app.assert_called_once_with(scope, receive, send)