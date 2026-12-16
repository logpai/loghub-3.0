from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
import json
from types import SimpleNamespace
from typing import Any, cast

from cryptography.hazmat.primitives.asymmetric import rsa
import httpx
import jwt
from jwt.algorithms import RSAAlgorithm
import pytest

from oa_integration_service.auth.verifier import OIDCTokenVerifier, TokenError
from oa_integration_service.config import Settings


ISSUER = "https://auth.example.test/realms/oa"
AUDIENCE = "oa-integration"


def settings() -> Settings:
    return cast(
        Settings,
        SimpleNamespace(
            KEYCLOAK_ISSUER=ISSUER,
            JWT_AUDIENCE=AUDIENCE,
            HTTP_TIMEOUT_SECONDS=1.0,
            JWKS_CACHE_SECONDS=300,
        ),
    )


def claims(**overrides: Any) -> dict[str, Any]:
    now = datetime.now(UTC)
    value: dict[str, Any] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "alice-sub",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=5)).timestamp()),
        "preferred_username": "alice",
        "email": "alice@example.test",
        "groups": ["/org/acme/legal"],
        "department_ids": ["LEGAL"],
        "realm_access": {"roles": ["oa_employee"]},
    }
    value.update(overrides)
    return value


def verifier_and_key(
    *, jwks_origin: str = "https://auth.example.test"
) -> tuple[OIDCTokenVerifier, Any, httpx.AsyncClient]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk.update({"kid": "test-key", "alg": "RS256", "use": "sig"})

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/.well-known/openid-configuration"):
            return httpx.Response(
                200,
                json={"issuer": ISSUER, "jwks_uri": f"{jwks_origin}/realms/oa/jwks"},
            )
        return httpx.Response(200, json={"keys": [public_jwk]})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return OIDCTokenVerifier(settings(), client), private_key, client


def verify(verifier: OIDCTokenVerifier, token: str) -> object:
    return asyncio.run(verifier.verify(token))


def test_valid_rs256_token_uses_stable_subject() -> None:
    verifier, private_key, client = verifier_and_key()
    try:
        token = jwt.encode(claims(), private_key, algorithm="RS256", headers={"kid": "test-key"})
        principal = verify(verifier, token)
        assert principal.sub == "alice-sub"
    finally:
        asyncio.run(client.aclose())


@pytest.mark.parametrize(
    "claim_overrides",
    [
        {"aud": "wrong-audience"},
        {"exp": int((datetime.now(UTC) - timedelta(minutes=1)).timestamp())},
    ],
    ids=["wrong-audience", "expired"],
)
def test_wrong_audience_and_expired_tokens_are_rejected(claim_overrides: dict[str, Any]) -> None:
    verifier, private_key, client = verifier_and_key()
    try:
        token = jwt.encode(
            claims(**claim_overrides),
            private_key,
            algorithm="RS256",
            headers={"kid": "test-key"},
        )
        with pytest.raises(TokenError, match="token verification failed"):
            verify(verifier, token)
    finally:
        asyncio.run(client.aclose())


def test_algorithm_confusion_is_rejected_before_key_fetch() -> None:
    verifier, _, client = verifier_and_key()
    try:
        token = jwt.encode(
            claims(), "attacker-controlled-secret", algorithm="HS256", headers={"kid": "test-key"}
        )
        with pytest.raises(TokenError, match="signing algorithm is not permitted"):
            verify(verifier, token)
    finally:
        asyncio.run(client.aclose())


def test_cross_origin_jwks_uri_is_rejected_as_ssrf_boundary() -> None:
    verifier, private_key, client = verifier_and_key(jwks_origin="https://attacker.example")
    try:
        token = jwt.encode(claims(), private_key, algorithm="RS256", headers={"kid": "test-key"})
        with pytest.raises(TokenError, match="JWKS origin mismatch"):
            verify(verifier, token)
    finally:
        asyncio.run(client.aclose())
