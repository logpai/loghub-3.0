from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
import json
from typing import Any
from urllib.parse import urlparse

import httpx
import jwt
from jwt.algorithms import RSAAlgorithm


class OIDCVerifier:
    def __init__(self, issuer: str, audience: str, client: httpx.AsyncClient, cache_seconds: int):
        self.issuer = issuer.rstrip("/")
        self.audience = audience
        self.client = client
        self.cache_seconds = cache_seconds
        self.keys: dict[str, Any] = {}
        self.expires_at = datetime.min.replace(tzinfo=UTC)
        self.lock = asyncio.Lock()

    async def refresh(self) -> None:
        async with self.lock:
            metadata_response = await self.client.get(
                f"{self.issuer}/.well-known/openid-configuration", timeout=10
            )
            metadata_response.raise_for_status()
            metadata = metadata_response.json()
            jwks_uri = str(metadata.get("jwks_uri", ""))
            if metadata.get("issuer", "").rstrip("/") != self.issuer:
                raise ValueError("OIDC discovery issuer mismatch")
            if urlparse(jwks_uri).netloc != urlparse(self.issuer).netloc:
                raise ValueError("OIDC JWKS origin mismatch")
            response = await self.client.get(jwks_uri, timeout=10)
            response.raise_for_status()
            self.keys = {
                item["kid"]: RSAAlgorithm.from_jwk(json.dumps(item))
                for item in response.json().get("keys", [])
                if item.get("kid") and item.get("kty") == "RSA" and item.get("alg") == "RS256"
            }
            if not self.keys:
                raise ValueError("OIDC signing keys are unavailable")
            self.expires_at = datetime.now(UTC) + timedelta(seconds=self.cache_seconds)

    async def verify(self, token: str) -> dict[str, Any]:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256" or not header.get("kid"):
            raise ValueError("invalid JWT signing header")
        if header["kid"] not in self.keys or datetime.now(UTC) >= self.expires_at:
            await self.refresh()
        key = self.keys.get(header["kid"])
        if key is None:
            raise ValueError("unknown JWT signing key")
        return dict(
            jwt.decode(
                token,
                key,
                algorithms=["RS256"],
                audience=self.audience,
                issuer=self.issuer,
                options={"require": ["exp", "iat", "sub"]},
            )
        )
