from typing import Any, Optional

from pydantic import BaseModel, Field


class ChatHistoryTurn(BaseModel):
    role: str = Field(..., pattern="^(user|assistant)$")
    content: str = Field(..., min_length=1)


class ChatQueryRequest(BaseModel):
    pregunta: str = Field(..., min_length=2, description="Consulta en lenguaje natural sobre los datos de AnzenCore.")
    top_k: int = Field(default=5, ge=1, le=10, description="Cantidad máxima de documentos RAG recuperados.")
    historial: list[ChatHistoryTurn] = Field(
        default_factory=list,
        description="Turnos previos de conversación para contexto multi-turno.",
    )


class RagSourceItem(BaseModel):
    doc_id: str
    source: str
    category: str
    title: str
    score: float
    extracto: str
    db_origin: str = "hibrido"
    retrieval_channel: str = "qdrant+bm25"


class ChatQueryResponse(BaseModel):
    respuesta: str
    intencion: str
    intenciones: list[str] = Field(default_factory=list)
    modo_generacion: str
    filtros_detectados: dict[str, Any]
    consulta_reescrita: Optional[str] = None
    fuentes: list[RagSourceItem]
    metricas_clave: dict[str, Any]
    pdf_disponible: bool = False
    pdf_filename: Optional[str] = None
    periodo_etiqueta: str = ""
    hibrido_meta: dict[str, Any] = Field(default_factory=dict)
    dashboard: Optional[dict[str, Any]] = None
