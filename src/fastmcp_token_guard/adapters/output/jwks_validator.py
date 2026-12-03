import logging
import time

import httpx
from jose import jwt, JWTError

from fastmcp_token_guard.core.ports.token_validator_port import TokenValidatorPort

logger = logging.getLogger(__name__)


class JWKSValidator(TokenValidatorPort):

    def __init__(
        self,
        jwks_url: str,
        timeout: float = 5.0,
        cache_ttl_seconds: float = 3600.0,
        refresh_cooldown_seconds: float = 30.0,
        max_refresh_attempts: int = 3,
    ):
        self.jwks_url = jwks_url
        self.timeout = timeout
        self.cache_ttl_seconds = cache_ttl_seconds
        self.refresh_cooldown_seconds = refresh_cooldown_seconds
        self.max_refresh_attempts = max_refresh_attempts
        self._jwks_cache: dict | None = None
        self._cache_expiry: float = 0.0
        self._last_refresh_attempt: float = 0.0
        self._failed_refresh_count: int = 0

    async def _get_jwks(self, force_refresh: bool = False) -> dict | None:
        now = time.time()

        if not force_refresh and self._jwks_cache and now < self._cache_expiry:
            return self._jwks_cache

        if force_refresh and (now - self._last_refresh_attempt) < self.refresh_cooldown_seconds:
            logger.warning("[ JWKS refresh cooldown active ]: using cached keys")
            return self._jwks_cache

        self._last_refresh_attempt = now

        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.get(self.jwks_url)
                if response.status_code != 200:
                    logger.error(f"[ Failed to fetch JWKS ]: status={response.status_code}")
                    return self._jwks_cache
                self._jwks_cache = response.json()
                self._cache_expiry = now + self.cache_ttl_seconds
                return self._jwks_cache
        except httpx.TimeoutException:
            logger.warning(f"[ JWKS fetch timeout ]: {self.jwks_url}")
            return self._jwks_cache
        except Exception as e:
            logger.error(f"[ Unexpected error fetching JWKS ]: {e}")
            return self._jwks_cache

    async def validate(self, token: str) -> bool:
        parts = token.split(" ", 1)
        raw_token = parts[1] if len(parts) == 2 else token

        jwks = await self._get_jwks()
        if not jwks:
            return False

        try:
            jwt.decode(raw_token, jwks, options={"verify_aud": False})
            self._failed_refresh_count = 0
            return True
        except JWTError:
            if self._failed_refresh_count >= self.max_refresh_attempts:
                logger.warning("[ Max JWKS refresh attempts reached ]: blocking further refreshes")
                return False

            jwks = await self._get_jwks(force_refresh=True)
            self._failed_refresh_count += 1

            if not jwks:
                return False

            try:
                jwt.decode(raw_token, jwks, options={"verify_aud": False})
                self._failed_refresh_count = 0
                return True
            except JWTError as e:
                logger.warning(f"[ Invalid JWKS token ]: {e}")
                return False
        except Exception as e:
            logger.error(f"[ Unexpected error validating JWKS token ]: {e}")
            return False