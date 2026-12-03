import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from jose import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

from fastmcp_token_guard.adapters.output.jwks_validator import JWKSValidator

JWKS_URL = "https://auth.example.com/.well-known/jwks.json"


def generate_rsa_key_pair():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    public_key = private_key.public_key()
    return private_key, public_key


def make_jwt_token(private_key) -> str:
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    )
    return jwt.encode({"sub": "test-user"}, pem, algorithm="RS256")


def make_jwks(public_key) -> dict:
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
    import base64

    pub_numbers = public_key.public_key().public_numbers() if hasattr(public_key, 'private_bytes') else public_key.public_numbers()

    def to_base64url(n):
        length = (n.bit_length() + 7) // 8
        return base64.urlsafe_b64encode(n.to_bytes(length, 'big')).rstrip(b'=').decode()

    return {
        "keys": [{
            "kty": "RSA",
            "use": "sig",
            "kid": "test-key-id",
            "n": to_base64url(pub_numbers.n),
            "e": to_base64url(pub_numbers.e),
        }]
    }


class TestJWKSValidator:

    async def test_valid_token(self):
        private_key, public_key = generate_rsa_key_pair()
        token = make_jwt_token(private_key)
        jwks = make_jwks(public_key)

        validator = JWKSValidator(jwks_url=JWKS_URL)
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = jwks

        with patch("httpx.AsyncClient") as mock_client:
            mock_client.return_value.__aenter__ = AsyncMock(return_value=MagicMock(
                get=AsyncMock(return_value=mock_response)
            ))
            mock_client.return_value.__aexit__ = AsyncMock(return_value=False)
            assert await validator.validate(f"Bearer {token}") is True

    async def test_invalid_token(self):
        validator = JWKSValidator(jwks_url=JWKS_URL)
        _, public_key = generate_rsa_key_pair()
        jwks = make_jwks(public_key)

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = jwks

        with patch("httpx.AsyncClient") as mock_client:
            mock_client.return_value.__aenter__ = AsyncMock(return_value=MagicMock(
                get=AsyncMock(return_value=mock_response)
            ))
            mock_client.return_value.__aexit__ = AsyncMock(return_value=False)
            assert await validator.validate("Bearer token.invalido.aqui") is False

    async def test_jwks_fetch_fails_returns_false(self):
        import httpx
        validator = JWKSValidator(jwks_url=JWKS_URL)

        with patch("httpx.AsyncClient") as mock_client:
            mock_client.return_value.__aenter__ = AsyncMock(return_value=MagicMock(
                get=AsyncMock(side_effect=httpx.TimeoutException("timeout"))
            ))
            mock_client.return_value.__aexit__ = AsyncMock(return_value=False)
            assert await validator.validate("Bearer any-token") is False

    async def test_jwks_cached_after_first_call(self):
        private_key, public_key = generate_rsa_key_pair()
        token = make_jwt_token(private_key)
        jwks = make_jwks(public_key)

        validator = JWKSValidator(jwks_url=JWKS_URL)
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = jwks

        with patch("httpx.AsyncClient") as mock_client:
            mock_get = AsyncMock(return_value=mock_response)
            mock_client.return_value.__aenter__ = AsyncMock(return_value=MagicMock(get=mock_get))
            mock_client.return_value.__aexit__ = AsyncMock(return_value=False)

            await validator.validate(f"Bearer {token}")
            await validator.validate(f"Bearer {token}")

            # Solo debe haber descargado el JWKS una vez
            assert mock_get.call_count == 1

    async def test_max_refresh_attempts_blocks_further_refreshes(self):
        validator = JWKSValidator(jwks_url=JWKS_URL, max_refresh_attempts=2)
        _, public_key = generate_rsa_key_pair()
        jwks = make_jwks(public_key)

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = jwks

        with patch("httpx.AsyncClient") as mock_client:
            mock_client.return_value.__aenter__ = AsyncMock(return_value=MagicMock(
                get=AsyncMock(return_value=mock_response)
            ))
            mock_client.return_value.__aexit__ = AsyncMock(return_value=False)

            # Token inválido repetido — agota los intentos
            await validator.validate("Bearer token.invalido.1")
            await validator.validate("Bearer token.invalido.2")
            await validator.validate("Bearer token.invalido.3")

            # A partir de aquí ya no refresca
            assert validator._failed_refresh_count >= validator.max_refresh_attempts

    async def test_failed_count_resets_on_valid_token(self):
        private_key, public_key = generate_rsa_key_pair()
        token = make_jwt_token(private_key)
        jwks = make_jwks(public_key)

        validator = JWKSValidator(jwks_url=JWKS_URL)
        validator._failed_refresh_count = 2

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = jwks

        with patch("httpx.AsyncClient") as mock_client:
            mock_client.return_value.__aenter__ = AsyncMock(return_value=MagicMock(
                get=AsyncMock(return_value=mock_response)
            ))
            mock_client.return_value.__aexit__ = AsyncMock(return_value=False)

            await validator.validate(f"Bearer {token}")
            assert validator._failed_refresh_count == 0