import logging

from jose import jwe
from jose.exceptions import JWEError

from fastmcp_token_guard.core.ports.token_validator_port import TokenValidatorPort

logger = logging.getLogger(__name__)


class JWEValidator(TokenValidatorPort):
    SUPPORTED_ALGORITHMS = {"A128KW", "A256KW", "RSA-OAEP", "RSA-OAEP-256"}
    SUPPORTED_ENCRYPTIONS = {"A128GCM", "A256GCM", "A128CBC-HS256", "A256CBC-HS512"}

    def __init__(self, key: bytes, algorithm: str = "A256KW", encryption: str = "A256GCM"):
        if algorithm not in self.SUPPORTED_ALGORITHMS:
            logger.error(f"Algorithm {algorithm} is not supported")
            raise ValueError(f"Algorithm '{algorithm}' not supported. Use one of {self.SUPPORTED_ALGORITHMS}")

        if encryption not in self.SUPPORTED_ENCRYPTIONS:
            logger.error(f"Encryption {encryption} is not supported")
            raise ValueError(f"Encryption '{encryption}' not supported. Use one of {self.SUPPORTED_ENCRYPTIONS}")

        self.key = key
        self.algorithm = algorithm
        self.encryption = encryption

    async def validate(self, token: str) -> bool:
        return await self.decrypt(token) is not None

    async def decrypt(self, token: str) -> str | None:
        try:
            payload = jwe.decrypt(token, self.key)
            return payload.decode()
        except JWEError as e:
            logger.warning(f"[ Invalid JWE token received ]: {e}")
            return None
        except Exception as e:
            logger.error(f"[ Unexpected error validating JWE token ]: {e}")
            return None
