from __future__ import annotations

from typing import Annotated, cast

from fastapi import APIRouter, Depends, Query, Request

from oa_integration_service.api.dependencies import current_principal
from oa_integration_service.domain.files import Principal
from oa_integration_service.search.client import SearchClient


router = APIRouter(prefix="/v1")


@router.get("/search")
async def search_requests(
    request: Request,
    principal: Annotated[Principal, Depends(current_principal)],
    q: Annotated[str, Query(min_length=1, max_length=200)],
    request_type: Annotated[
        str | None, Query(alias="type", pattern="^(contract|expense|leave)$")
    ] = None,
    department: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 20,
) -> dict[str, object]:
    client = cast(SearchClient, request.app.state.search)
    return await client.search(
        principal=principal,
        query=q,
        request_type=request_type,
        department=department,
        page=page,
        page_size=page_size,
    )
