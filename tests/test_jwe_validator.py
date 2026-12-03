import pytest
from jose import jwe

from fastmcp_token_guard.adapters.output.jwe_validator import JWEValidator

KEY = b"supersecretkey1234567890123456ab"


def make_jwe_token(key: bytes = KEY) -> str:
    return jwe.encrypt("test-payload", key, algorithm="A256KW", encryption="A256GCM").decode()


class TestJWEValidator:

    def test_invalid_algorithm_raises(self):
        with pytest.raises(ValueError):
            JWEValidator(key=KEY, algorithm="INVALID")

    def test_invalid_encryption_raises(self):
        with pytest.raises(ValueError):
            JWEValidator(key=KEY, encryption="INVALID")

    async def test_valid_token(self):
        validator = JWEValidator(key=KEY, algorithm="A256KW", encryption="A256GCM")
        token = make_jwe_token()
        assert await validator.validate(token) is True

    async def test_decrypt_returns_payload(self):
        validator = JWEValidator(key=KEY, algorithm="A256KW", encryption="A256GCM")
        token = make_jwe_token()
        payload = await validator.decrypt(token)
        assert payload == "test-payload"

    async def test_decrypt_invalid_token_returns_none(self):
        validator = JWEValidator(key=KEY, algorithm="A256KW", encryption="A256GCM")
        result = await validator.decrypt("token.invalido.aqui.extra.campo")
        assert result is None

    async def test_invalid_token(self):
        validator = JWEValidator(key=KEY, algorithm="A256KW", encryption="A256GCM")
        assert await validator.validate("token.invalido.aqui.extra.campo") is False

    async def test_wrong_key(self):
        validator = JWEValidator(key=b"otraclavemuydistinta123456789012", algorithm="A256KW", encryption="A256GCM")
        token = make_jwe_token()
        assert await validator.validate(token) is False
