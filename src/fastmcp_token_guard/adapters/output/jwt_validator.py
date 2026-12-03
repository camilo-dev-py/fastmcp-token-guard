import logging

from jose import jwt, JWTError

logger = logging.getLogger(__name__)

from fastmcp_token_guard.core.ports.token_validator_port import TokenValidatorPort


class JWTValidator(TokenValidatorPort):
    SUPPORTED_ALGORITHMS = {"HS256", "RS256", "ES256", "HS384", "ES384", "ES512"}

    def __init__(self, secret_key: str, algorithm: str = "HS256"):
        self.secret_key = secret_key
        self.algorithm = algorithm

        if self.algorithm not in self.SUPPORTED_ALGORITHMS:
            logger.error(f"Algorithm {self.algorithm} is not supported")
            raise ValueError(f"Algorithm {self.algorithm} is not supported. Use one of {self.SUPPORTED_ALGORITHMS}")

    async def validate(self, token: str) -> bool:
        try:
            jwt.decode(token, key=self.secret_key, algorithms=list(self.SUPPORTED_ALGORITHMS))
            return True
        except JWTError:
            logger.warning("[ Invalid JWT token received ]")
            return False
        except Exception as e:
            logger.error(f"[ Unexpected error validating JWT token ]: {e}")
            return False
