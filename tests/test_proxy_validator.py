import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from fastmcp_token_guard.adapters.output.proxy_validator import ProxyValidator


VALIDATION_URL = "https://auth.example.com/validate"


class TestProxyValidator:

    async def test_valid_token(self):
        validator = ProxyValidator(validation_url=VALIDATION_URL)
        mock_response = MagicMock()
        mock_response.status_code = 200

        with patch("httpx.AsyncClient") as mock_client:
            mock_client.return_value.__aenter__ = AsyncMock(return_value=MagicMock(
                post=AsyncMock(return_value=mock_response)
            ))
            mock_client.return_value.__aexit__ = AsyncMock(return_value=False)
            assert await validator.validate("Bearer valid-token") is True

    async def test_invalid_token(self):
        validator = ProxyValidator(validation_url=VALIDATION_URL)
        mock_response = MagicMock()
        mock_response.status_code = 401

        with patch("httpx.AsyncClient") as mock_client:
            mock_client.return_value.__aenter__ = AsyncMock(return_value=MagicMock(
                post=AsyncMock(return_value=mock_response)
            ))
            mock_client.return_value.__aexit__ = AsyncMock(return_value=False)
            assert await validator.validate("Bearer invalid-token") is False

    async def test_timeout_returns_false(self):
        import httpx
        validator = ProxyValidator(validation_url=VALIDATION_URL)

        with patch("httpx.AsyncClient") as mock_client:
            mock_client.return_value.__aenter__ = AsyncMock(return_value=MagicMock(
                post=AsyncMock(side_effect=httpx.TimeoutException("timeout"))
            ))
            mock_client.return_value.__aexit__ = AsyncMock(return_value=False)
            assert await validator.validate("Bearer any-token") is False

    async def test_custom_success_status_codes(self):
        validator = ProxyValidator(validation_url=VALIDATION_URL, success_status_codes=[200, 204])
        mock_response = MagicMock()
        mock_response.status_code = 204

        with patch("httpx.AsyncClient") as mock_client:
            mock_client.return_value.__aenter__ = AsyncMock(return_value=MagicMock(
                post=AsyncMock(return_value=mock_response)
            ))
            mock_client.return_value.__aexit__ = AsyncMock(return_value=False)
            assert await validator.validate("Bearer token") is True