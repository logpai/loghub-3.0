from __future__ import annotations

from typing import Annotated, cast

from fastapi import Header, HTTPException, Request

from oa_integration_service.auth.verifier import OIDCTokenVerifier, TokenError
from oa_integration_service.domain.files import Principal


async def current_principal(
    request: Request, authorization: Annotated[str | None, Header()] = None
) -> Principal:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="OA_AUTH_REQUIRED")
    try:
        verifier = cast(OIDCTokenVerifier, request.app.state.verifier)
        return await verifier.verify(authorization[7:])
    except TokenError as exc:
        raise HTTPException(status_code=401, detail="OA_TOKEN_INVALID") from exc


def idempotency_header(value: Annotated[str | None, Header(alias="Idempotency-Key")] = None) -> str:
    if not value:
        raise HTTPException(status_code=422, detail="OA_VALIDATION_FAILED")
    return value
