from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
import json
from typing import Any
from urllib.parse import urlparse

import httpx
import jwt
from jwt.algorithms import RSAAlgorithm

from oa_integration_service.config import Settings
from oa_integration_service.domain.files import Principal


class TokenError(ValueError):
    pass


class OIDCTokenVerifier:
    def __init__(self, settings: Settings, client: httpx.AsyncClient) -> None:
        self.settings = settings
        self.client = client
        self._keys: dict[str, Any] = {}
        self._expires_at = datetime.min.replace(tzinfo=UTC)
        self._lock = asyncio.Lock()

    async def _refresh(self) -> None:
        async with self._lock:
            if self._keys and datetime.now(UTC) < self._expires_at:
                return
            issuer = str(self.settings.KEYCLOAK_ISSUER).rstrip("/")
            discovery = await self.client.get(
                f"{issuer}/.well-known/openid-configuration",
                timeout=self.settings.HTTP_TIMEOUT_SECONDS,
            )
            discovery.raise_for_status()
            metadata = discovery.json()
            if metadata.get("issuer", "").rstrip("/") != issuer:
                raise TokenError("OA_TOKEN_INVALID: discovery issuer mismatch")
            jwks_uri = str(metadata.get("jwks_uri", ""))
            if urlparse(jwks_uri).netloc != urlparse(issuer).netloc:
                raise TokenError("OA_TOKEN_INVALID: JWKS origin mismatch")
            response = await self.client.get(jwks_uri, timeout=self.settings.HTTP_TIMEOUT_SECONDS)
            response.raise_for_status()
            keys = response.json().get("keys", [])
            self._keys = {
                item["kid"]: RSAAlgorithm.from_jwk(json.dumps(item))
                for item in keys
                if item.get("kid") and item.get("kty") == "RSA" and item.get("alg") == "RS256"
            }
            if not self._keys:
                raise TokenError("OA_TOKEN_INVALID: no permitted signing keys")
            self._expires_at = datetime.now(UTC) + timedelta(
                seconds=self.settings.JWKS_CACHE_SECONDS
            )

    async def verify(self, token: str) -> Principal:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise TokenError("OA_TOKEN_INVALID: malformed JWT") from exc
        if header.get("alg") != "RS256" or not header.get("kid"):
            raise TokenError("OA_TOKEN_INVALID: signing algorithm is not permitted")
        if header["kid"] not in self._keys or datetime.now(UTC) >= self._expires_at:
            await self._refresh()
        key = self._keys.get(header["kid"])
        if key is None:
            raise TokenError("OA_TOKEN_INVALID: signing key is unknown")
        try:
            claims = jwt.decode(
                token,
                key=key,
                algorithms=["RS256"],
                audience=self.settings.JWT_AUDIENCE,
                issuer=str(self.settings.KEYCLOAK_ISSUER).rstrip("/"),
                options={"require": ["exp", "iat", "sub"]},
            )
            return Principal.from_claims(claims)
        except (jwt.PyJWTError, ValueError) as exc:
            raise TokenError("OA_TOKEN_INVALID: token verification failed") from exc
