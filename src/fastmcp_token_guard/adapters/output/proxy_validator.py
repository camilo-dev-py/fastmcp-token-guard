import logging

import httpx

from fastmcp_token_guard.core.ports.token_validator_port import TokenValidatorPort

logger = logging.getLogger(__name__)


class ProxyValidator(TokenValidatorPort):

    def __init__(self, validation_url: str, timeout: float = 5.0, extra_headers: dict | None = None,
                 verify_ssl: bool = True, success_status_codes: list[int] | None = None):
        self.validation_url = validation_url
        self.timeout = timeout
        self.extra_headers = extra_headers or {}
        self.verify_ssl = verify_ssl
        self.success_status_codes = success_status_codes or [200]

    async def validate(self, token: str) -> bool:
        try:
            headers = {"Authorization": token, **self.extra_headers}
            async with httpx.AsyncClient(
                    timeout=self.timeout,
                    verify=self.verify_ssl,
            ) as client:
                response = await client.post(
                    self.validation_url,
                    headers=headers,
                )
                is_valid = response.status_code in self.success_status_codes
                if not is_valid:
                    logger.warning(
                        f"[ Proxy rejected token ]: status={response.status_code}"
                    )
                return is_valid
        except httpx.TimeoutException:
            logger.warning(f"[ Proxy validation timeout ]: {self.validation_url}")
            return False
        except httpx.RequestError as e:
            logger.error(f"[ Proxy validation request error ]: {e}")
            return False
        except Exception as e:
            logger.error(f"[ Unexpected error validating token via proxy ]: {e}")
            return False
