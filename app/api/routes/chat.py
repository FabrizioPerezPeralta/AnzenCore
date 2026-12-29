from functools import lru_cache

from fastapi import APIRouter, Depends, HTTPException, Request, Response

from app.api.limiter import limiter
from app.api.schemas.chat import ChatQueryRequest, ChatQueryResponse
from app.dashboard.services.rag_assistant_service import RagAssistantService


router = APIRouter(prefix="/chat", tags=["rag-chat"])


@lru_cache(maxsize=1)
def get_rag_service() -> RagAssistantService:
    return RagAssistantService()


@router.post("", response_model=ChatQueryResponse)
@limiter.limit("20/minute")
def query_rag_chat(
    request: Request,
    payload: ChatQueryRequest,
    service: RagAssistantService = Depends(get_rag_service),
):
    service.refresh_if_stale(ttl_seconds=60.0)
    history = [turn.model_dump() for turn in payload.historial] if payload.historial else None
    return service.answer(payload.pregunta, top_k=payload.top_k, history=history)


@router.post("/pdf")
@limiter.limit("15/minute")
def query_rag_chat_pdf(
    request: Request,
    payload: ChatQueryRequest,
    service: RagAssistantService = Depends(get_rag_service),
):
    service.refresh_if_stale(ttl_seconds=60.0)
    history = [turn.model_dump() for turn in payload.historial] if payload.historial else None
    result = service.answer_with_pdf(payload.pregunta, top_k=payload.top_k, history=history)
    pdf_bytes = result.get("pdf_bytes")
    if not pdf_bytes:
        raise HTTPException(status_code=400, detail="No se pudo generar el reporte PDF para esa consulta.")
    filename = result.get("pdf_filename") or "anzencore_reporte.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/refresh")
@limiter.limit("10/minute")
def refresh_rag_databases(
    request: Request,
    service: RagAssistantService = Depends(get_rag_service),
):
    return service.refresh_from_databases(sync_qdrant=True)


@router.get("/stats")
@limiter.limit("30/minute")
def get_rag_stats(
    request: Request,
    service: RagAssistantService = Depends(get_rag_service),
):
    categories: dict[str, int] = {}
    for doc in service.documents:
        categories[doc.category] = categories.get(doc.category, 0) + 1
    vector_status = service.get_vector_store_status()
    hybrid_status = service.get_hybrid_sources_status()
    return {
        "total_documentos_indexados": len(service.documents),
        "categorias": categories,
        "motor_recuperacion": vector_status["motor_recuperacion"],
        "vector_store": vector_status,
        "hybrid_sources": hybrid_status,
    }


@router.get("/qdrant/status")
@limiter.limit("30/minute")
def get_qdrant_status(
    request: Request,
    service: RagAssistantService = Depends(get_rag_service),
):
    status = service.get_vector_store_status()
    status["hybrid_sources"] = service.get_hybrid_sources_status()
    return status


@router.post("/qdrant/sync")
@limiter.limit("10/minute")
def sync_qdrant_vectors(
    request: Request,
    service: RagAssistantService = Depends(get_rag_service),
):
    res = service.refresh_from_databases(sync_qdrant=True)
    sync_info = res.get("qdrant_sync") or {}
    if not sync_info.get("ok"):
        raise HTTPException(status_code=502, detail=f"Error sincronizando con Qdrant Local: {sync_info.get('reason')}")
    return {
        "sync": sync_info,
        "vector_store": service.get_vector_store_status(),
        "hybrid_sources": service.get_hybrid_sources_status(),
    }
