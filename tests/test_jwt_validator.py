import pytest
from fastmcp_token_guard.adapters.output.jwt_validator import JWTValidator
from jose import jwt

SECRET_KEY = "test-secret-key"
ALGORITHM = "HS256"


def make_token(secret: str = SECRET_KEY, algorithm: str = ALGORITHM) -> str:
    return jwt.encode({"sub": "test-user"}, secret, algorithm=algorithm)


class TestJWTValidator:

    def test_invalid_algorithm_raises(self):
        with pytest.raises(ValueError):
            JWTValidator(secret_key=SECRET_KEY, algorithm="INVALID")

    async def test_valid_token(self):
        validator = JWTValidator(secret_key=SECRET_KEY, algorithm=ALGORITHM)
        token = make_token()
        assert await validator.validate(token) is True

    async def test_invalid_token(self):
        validator = JWTValidator(secret_key=SECRET_KEY, algorithm=ALGORITHM)
        assert await validator.validate("token.invalido.aqui") is False

    async def test_wrong_secret(self):
        validator = JWTValidator(secret_key="otra-clave", algorithm=ALGORITHM)
        token = make_token()
        assert await validator.validate(token) is False
