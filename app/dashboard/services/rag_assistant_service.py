"""
Motor RAG Híbrido, Flexible y Agéntico (Retrieval-Augmented Generation) para AnzenCore
con soporte nativo para Base de Datos Vectorial en Qdrant Cloud.

Capacidades principales:
1. Indexación completa y chunking jerárquico con solapamiento (overlap) sobre:
   - Cubo OLAP Temporal (`ReportesTiempoService`): auditorías, hallazgos, FAIR/Monte Carlo, ROSI, SBS 504-2021, ODS
   - Métricas Avanzadas (`SecurityMetricsService`): Security Score, calificación, CVSS v3.1, WRI
   - Costos Cloud IaC (`IaCCostService`): dev, staging y prod (Terraform / OpenTofu / Infracost)
   - Normativa Fintech (`REGLAS_FINTECH_DEF`), ODS (`CONFIG_ODS_SECTOR`), KB de remediaciones (`APK_FINDING_KB`)
     y reportes individuales del agente móvil
   - Snapshots ETL / Capa Gold DWH (`data/etl_snapshots/ultimo_lote_etl_dwh.json`, `DWHClient`)
   - Documentación técnica completa (`README.md`, `docs/tecnico/*`, `docs/arquitectura/*`, `docs/manuales/*`, informes BI/ODS)
2. Búsqueda Híbrida + Base de Datos Vectorial Qdrant Cloud + Reranking:
   - Rama léxica: BM25 con normalización, expansión de sinónimos y boost por entidades
   - Rama vectorial remota: búsqueda ANN Cosine en **Qdrant Cloud** (`QdrantVectorStore`) con filtros de payload
     y sincronización idempotente (fallback automático a vectores subword TF-IDF L2 offline si Qdrant no está configurado)
   - Fusión Reciprocal Rank Fusion (RRF) + Reranking por Maximal Marginal Relevance (MMR) para diversidad
3. Comprensión Flexible de Consultas:
   - Memoria conversacional multi-turno y Query Rewriting (resolución de elipsis y herencia de filtros)
   - Extracción avanzada de filtros: Cantidad/Top-N (`5 apk`, `top 3`, `últimas 5`), Criterio de orden
     (recientes, mayor riesgo ALE, más seguras, mayor ROSI, más hallazgos), Múltiples aplicaciones APK,
     Estado SBS (bloqueadas/aprobadas), Estado MASVS L1, Tipo de vulnerabilidad, Año, Mes, Día,
     Períodos relativos, Sector, Ambiente Cloud, Severidad, CWE y Reporte BI (RPT-01..07)
   - Reportes flexibles e individuales por APK (en lugar de un solo bloque consolidado), comparativas
     (APK vs APK, versiones, sectores, años, ambientes), planes de remediación DevSecOps y PDF filtrado exacto
4. Generación Agéntica & Streaming:
   - Síntesis opcional con Gemini / OpenAI incluyendo Tool Calling conectado a datos estructurados de AnzenCore
   - Respuesta por streaming (`stream_answer`) y evaluación de benchmark (`evaluate_benchmark`)
"""

from __future__ import annotations

from dataclasses import dataclass, field
import datetime
import hashlib
import json
import math
import os
import re
import time
import unicodedata
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

import requests

from app.dashboard.config.kb import APK_FINDING_KB, VULN_KB
from app.dashboard.config.reglas_fintech import REGLAS_FINTECH_DEF
from app.dashboard.services.apk_version_comparator import ApkVersionComparator
from app.dashboard.services.dwh_client import DWHClient
from app.dashboard.services.hybrid_db_engine import HybridDatabaseEngine
from app.dashboard.services.iac_cost_service import IaCCostService
from app.dashboard.services.mapeador_ods import (
    CONFIG_ODS_SECTOR,
    calcular_indicador_ods_sector,
    obtener_tabla_map_categoria_ods,
)
from app.dashboard.services.qdrant_vector_store import QdrantVectorStore
from app.dashboard.services.rag_dashboard_builder import build_prompt_dashboard
from app.dashboard.services.report_export_service import ReportExportService
from app.dashboard.services.reportes_tiempo_service import NOMBRES_MESES_ES, ReportesTiempoService
from app.dashboard.services.security_metrics_service import SecurityMetricsService, _grade_from_score


_STOPWORDS_ES = {
    "el", "la", "los", "las", "un", "una", "unos", "unas", "de", "del", "al", "a",
    "en", "con", "por", "para", "sobre", "entre", "que", "cual", "cuales", "como",
    "cuando", "donde", "cuanto", "cuantos", "cuanta", "cuantas", "es", "son", "fue",
    "fueron", "hay", "tiene", "tienen", "se", "su", "sus", "mi", "mis", "tu", "tus",
    "y", "o", "u", "pero", "si", "no", "mas", "muy", "este", "esta", "estos", "estas",
    "ese", "esa", "me", "dime", "muestrame", "mostrar", "ver", "quiero", "saber",
    "podrias", "puedes", "favor", "hola", "buenas", "dias", "tardes", "hazme", "dame",
    "genera", "generame", "hacer", "necesito", "lista", "listar",
}

_SYNONYMS: Dict[str, List[str]] = {
    "costo": ["precio", "gasto", "finops", "infracost", "terraform", "opentofu", "azure", "cloud", "tco", "presupuesto"],
    "riesgo": ["ale", "sle", "fair", "perdida", "financiero", "dinero", "soles", "montecarlo", "impacto"],
    "rosi": ["roi", "retorno", "inversion", "ahorro", "eficiencia", "prioridad", "rentabilidad"],
    "sbs": ["fintech", "regulacion", "normativa", "pci", "produccion", "bloqueante", "cumplimiento", "dictamen"],
    "ods": ["sostenibilidad", "onu", "agenda", "masvs", "salud", "educacion", "sostenible"],
    "metrica": ["score", "puntaje", "calificacion", "cvss", "kpi", "postura", "wri", "densidad"],
    "reporte": ["dashboard", "tiempo", "anio", "mes", "dia", "historico", "tendencia", "evolucion", "olap"],
    "mcp": ["chatbot", "rag", "cliente", "asistente", "lenguaje", "natural", "claude", "cursor", "json-rpc"],
    "secreto": ["hardcoded", "credencial", "llave", "token", "clave", "password", "api_key", "aws", "strings"],
    "cifrado": ["criptografico", "tls", "ssl", "pinning", "certificado", "https", "http", "trustmanager"],
    "almacenamiento": ["storage", "sqlite", "sd", "cache", "texto", "plano", "sharedpreferences"],
    "etl": ["lakehouse", "medallion", "bronze", "silver", "gold", "dwh", "estrella", "snapshot", "adf"],
    "apk": ["app", "apps", "apks", "aplicacion", "aplicaciones", "android", "movil", "auditoria"],
    "remediacion": ["mitigacion", "parche", "corregir", "arreglar", "solucion", "recomendacion", "devsecops", "backlog"],
    "qdrant": ["vectorial", "vectores", "embedding", "embeddings", "coleccion", "semantica", "ann"],
    "artefacto": ["url", "urls", "ip", "ips", "certificado", "permiso", "permisos", "dominio", "endpoint", "artifact"],
    "supabase": ["relacional", "postgres", "postgresql", "tabla", "tablas", "sql", "oltp", "olap", "base"],
    "dashboard": ["grafico", "graficos", "chart", "visual", "visualizacion", "kpi", "kpis", "panel"],
}

_MESES_MAP = {
    "enero": 1, "febrero": 2, "marzo": 3, "abril": 4, "mayo": 5, "junio": 6,
    "julio": 7, "agosto": 8, "septiembre": 9, "setiembre": 9, "octubre": 10,
    "noviembre": 11, "diciembre": 12,
}

_SPANISH_NUMBER_WORDS: Dict[str, int] = {
    "un": 1, "uno": 1, "una": 1, "dos": 2, "tres": 3, "cuatro": 4, "cinco": 5,
    "seis": 6, "siete": 7, "ocho": 8, "nueve": 9, "diez": 10,
    "once": 11, "doce": 12, "quince": 15, "veinte": 20,
}

_SEVERIDAD_ALIASES = {
    "critico": "Critico",
    "critica": "Critico",
    "criticos": "Critico",
    "criticas": "Critico",
    "critical": "Critico",
    "alto": "Alto",
    "alta": "Alto",
    "altos": "Alto",
    "altas": "Alto",
    "high": "Alto",
    "medio": "Medio",
    "media": "Medio",
    "medios": "Medio",
    "medias": "Medio",
    "medium": "Medio",
    "bajo": "Bajo",
    "baja": "Bajo",
    "bajos": "Bajo",
    "bajas": "Bajo",
    "low": "Bajo",
}

_FINDING_TYPE_ALIASES: Dict[str, Tuple[str, ...]] = {
    "hardcoded_secret": ("hardcoded", "secreto", "secretos", "api key", "llave maestra", "credencial", "token privado", "hmac"),
    "missing_certificate_pinning": ("pinning", "certificate pinning", "ssl pinning", "certificado"),
    "insecure_storage": ("almacenamiento", "storage", "sharedpreferences", "sqlite", "texto plano", "cache externa", "sqlcipher"),
    "insecure_communication": ("cleartext", "http sin tls", "canal http", "comunicacion insegura", "trafico http"),
    "webview_xss": ("webview", "xss", "inyeccion js", "javascript"),
    "webview_interface": ("addjavascriptinterface", "rce remoto"),
    "tls_bypass": ("trustmanager", "autofirmado", "hostnameverifier", "tls bypass", "bypass tls"),
    "lack_of_root_detection": ("root", "magisk", "frida", "tampering", "play integrity"),
    "lack_of_obfuscation": ("ofuscacion", "proguard", "r8", "bytecode", "simbolos"),
    "manifest_debug": ("debuggable", "manifest_debug", "modo debug"),
}

_FOLLOWUP_MARKERS = (
    "y en ", "y para ", "y del ", "y de ", "esa app", "ese ambiente", "esa aplicacion",
    "esas app", "esas apk", "esos apk", "mismo", "anterior", "detalla", "explica",
    "profundiza", "cuales son", "cuanto cuesta ahi", "y respecto", "tambien",
    "entonces", "comparalo", "en cambio", "y si solo", "ahora de ", "hazlo en pdf",
    "dame el pdf", "en pdf",
)

_ORDEN_LABELS: Dict[str, str] = {
    "recientes": "más recientes",
    "antiguas": "más antiguas",
    "mayor_riesgo": "mayor riesgo financiero (ALE P50)",
    "mas_seguras": "mayor Security Score (más seguras)",
    "mayor_rosi": "mayor rentabilidad (ROSI %)",
    "mas_hallazgos": "mayor cantidad de hallazgos",
    "mayor_cvss": "mayor severidad CVSS",
    "eficiencia_devsecops": "mayor impacto por hora DevSecOps",
}


def _normalize_text(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", str(text or "").lower())
    without_accents = "".join(ch for ch in nfkd if not unicodedata.combining(ch))
    return re.sub(r"[^a-z0-9_.\-/\s]", " ", without_accents)


def _tokenize(text: str, expand_synonyms: bool = False) -> List[str]:
    norm = _normalize_text(text)
    tokens = [t for t in re.split(r"\s+", norm) if len(t) >= 2 and t not in _STOPWORDS_ES]
    if not expand_synonyms:
        return tokens
    expanded = list(tokens)
    for tok in tokens:
        for base, syns in _SYNONYMS.items():
            if tok == base or tok in syns:
                expanded.append(base)
                expanded.extend(syns[:4])
    return expanded


def _extract_char_ngrams(text: str, n_min: int = 3, n_max: int = 4) -> Dict[str, int]:
    """Extrae frecuencias de n-gramas de caracteres para similitud semántica/morfológica offline."""
    clean = re.sub(r"\s+", " ", _normalize_text(text)).strip()
    if not clean:
        return {}
    padded = f" {clean} "
    counts: Dict[str, int] = {}
    length = len(padded)
    for n in range(n_min, n_max + 1):
        if length < n:
            continue
        for i in range(length - n + 1):
            gram = padded[i : i + n]
            if gram.strip():
                counts[gram] = counts.get(gram, 0) + 1
    return counts


def _cosine_similarity(vec_a: Dict[str, float], vec_b: Dict[str, float]) -> float:
    """Similitud coseno sobre vectores dispersos ya normalizados L2."""
    if not vec_a or not vec_b:
        return 0.0
    if len(vec_a) > len(vec_b):
        vec_a, vec_b = vec_b, vec_a
    return sum(val * vec_b[k] for k, val in vec_a.items() if k in vec_b)


def _dense_cosine_similarity(vec_a: List[float], vec_b: List[float]) -> float:
    if not vec_a or not vec_b or len(vec_a) != len(vec_b):
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b))
    na = math.sqrt(sum(a * a for a in vec_a))
    nb = math.sqrt(sum(b * b for b in vec_b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


def _chunk_markdown_hierarchical(
    raw_markdown: str,
    max_chars: int = 750,
    overlap_chars: int = 120,
) -> List[Tuple[str, str]]:
    """
    Divide Markdown respetando encabezados H1/H2/H3 y aplicando ventana deslizante con solapamiento.
    Retorna lista de tuplas (section_path, chunk_text).
    """
    lines = (raw_markdown or "").splitlines()
    h1 = h2 = h3 = ""
    sections: List[Tuple[str, str]] = []
    buf: List[str] = []

    def _current_path() -> str:
        parts = [p for p in (h1, h2, h3) if p]
        return " > ".join(parts) if parts else "General"

    def _flush() -> None:
        text = "\n".join(buf).strip()
        if len(text) >= 40:
            sections.append((_current_path(), text))
        buf.clear()

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("# ") and not stripped.startswith("##"):
            _flush()
            h1 = stripped.lstrip("# ").strip()[:80]
            h2 = h3 = ""
        elif stripped.startswith("## ") and not stripped.startswith("###"):
            _flush()
            h2 = stripped.lstrip("# ").strip()[:80]
            h3 = ""
        elif stripped.startswith("### "):
            _flush()
            h3 = stripped.lstrip("# ").strip()[:80]
        else:
            buf.append(line)
    _flush()

    chunks: List[Tuple[str, str]] = []
    for sec_path, sec_text in sections:
        clean = re.sub(r"\n{3,}", "\n\n", sec_text).strip()
        if len(clean) <= max_chars:
            chunks.append((sec_path, clean))
            continue
        start = 0
        while start < len(clean):
            end = min(len(clean), start + max_chars)
            if end < len(clean):
                boundary = max(clean.rfind("\n", start + 100, end), clean.rfind(" ", start + 100, end))
                if boundary > start + 100:
                    end = boundary
            piece = clean[start:end].strip()
            if len(piece) >= 40:
                chunks.append((sec_path, piece))
            if end >= len(clean):
                break
            start = max(start + 1, end - overlap_chars)
    return chunks


@dataclass
class RagDocument:
    doc_id: str
    source: str
    category: str
    title: str
    content: str
    metadata: Dict[str, Any] = field(default_factory=dict)


class RagAssistantService:
    """Servicio RAG híbrido (BM25 + Qdrant Cloud / Vectorial + RRF + MMR) y agéntico sobre AnzenCore."""

    def __init__(
        self,
        apk_scans: Optional[List[Dict[str, Any]]] = None,
        reports: Optional[List[Dict[str, Any]]] = None,
        controller: Any = None,
        project_root: Optional[str] = None,
        vector_store: Optional[QdrantVectorStore] = None,
        supabase_model: Optional[Any] = None,
        auto_connect_supabase: Optional[bool] = None,
    ):
        self._base_apk_scans = list(apk_scans or [])
        self._base_reports = list(reports or [])
        self.apk_scans = list(self._base_apk_scans)
        self.reports = list(self._base_reports)
        self.controller = controller
        self.project_root = project_root or os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "..", "..")
        )
        self.documents: List[RagDocument] = []
        self._doc_by_id: Dict[str, int] = {}
        self._doc_tokens: List[List[str]] = []
        self._doc_tf: List[Dict[str, int]] = []
        self._idf: Dict[str, float] = {}
        self._avg_doc_len: float = 1.0
        self._ngram_idf: Dict[str, float] = {}
        self._doc_ngram_vecs: List[Dict[str, float]] = []
        self._dense_embeddings: Dict[str, List[float]] = {}
        self._olap_cache: Optional[Dict[str, Any]] = None
        self._known_apps: List[Dict[str, str]] = []
        self._last_retrieval_stats: Dict[str, float] = {}
        self._last_doc_channels: Dict[str, str] = {}
        self._apk_artifacts: List[Dict[str, Any]] = []
        self._db_ods_rows: List[Dict[str, Any]] = []
        self._relational_db_status: Dict[str, Any] = {
            "supabase_connected": False,
            "source_mode": "olap_dwh_local",
            "tables": {},
            "total_records": 0,
            "error": None,
        }
        self._supabase_model = self._resolve_supabase_model(supabase_model, auto_connect_supabase)
        self.db_engine: HybridDatabaseEngine = HybridDatabaseEngine(supabase_model=self._supabase_model)
        self._last_db_refresh_ts: float = 0.0
        self.vector_store: QdrantVectorStore = vector_store or QdrantVectorStore()
        self._build_index()

    def _resolve_supabase_model(
        self,
        explicit_model: Optional[Any],
        auto_connect_supabase: Optional[bool],
    ) -> Optional[Any]:
        if explicit_model is not None:
            return explicit_model
        if self.controller is not None and getattr(self.controller, "model", None) is not None:
            return self.controller.model
        if auto_connect_supabase is False:
            return None
        # En suites de pytest sin modelo explícito evitamos bloquear por red con credenciales reales locales
        if auto_connect_supabase is None and os.getenv("PYTEST_CURRENT_TEST"):
            return None
        try:
            from app.dashboard.config.settings import get_supabase_settings
            from app.dashboard.models.supabase_model import SupabaseModel

            cfg = get_supabase_settings()
            url = str(cfg.get("url") or "").strip().lower()
            key = str(cfg.get("service_role_key") or "").strip()
            if (
                not url
                or not key
                or not url.startswith("https://")
                or any(ph in url for ph in ("example.", "dummy", "localhost", "127.0.0.1", "tu-proyecto", "your-project"))
                or any(ph in key.lower() for ph in ("dummy", "test", "tu-service", "your-"))
            ):
                return None
            return SupabaseModel()
        except Exception:
            return None

    def _hydrate_from_relational_db(self) -> None:
        """
        Alimenta el índice RAG desde la BD Relacional (Supabase PostgreSQL:
        apk_scans, apk_findings, apk_artifacts, vulnerabilidades, map_categoria_ods)
        combinando de forma segura con los datos cargados en sesión y DWH Gold.
        """
        merged_scans: List[Dict[str, Any]] = [dict(s) for s in self._base_apk_scans]
        seen_scan_keys = {
            str(s.get("id") or f"{s.get('file_name')}:{s.get('created_at')}")
            for s in merged_scans
        }
        merged_reports: List[Dict[str, Any]] = [dict(r) for r in self._base_reports]
        seen_rep_keys = {
            str(r.get("id") or f"{r.get('vulnerabilidad')}:{r.get('dispositivo')}:{r.get('fecha')}")
            for r in merged_reports
        }
        artifacts_list: List[Dict[str, Any]] = []
        ods_rows: List[Dict[str, Any]] = []
        supabase_connected = False
        db_error: Optional[str] = None
        prefetched_findings_count = 0

        # 1. Artefactos desde controlador de sesión (si existe)
        if self.controller is not None and hasattr(self.controller, "fetch_apk_artifacts"):
            for scan in merged_scans[:25]:
                sid = scan.get("id")
                if not sid:
                    continue
                try:
                    arts = self.controller.fetch_apk_artifacts(sid)
                    if isinstance(arts, list):
                        for a in arts:
                            if isinstance(a, dict):
                                a_copy = dict(a)
                                a_copy.setdefault("file_name", scan.get("file_name", "APK"))
                                artifacts_list.append(a_copy)
                except Exception:
                    continue

        # 2. Consulta global read-only a SupabaseModel (si está disponible)
        model = self._supabase_model
        if model is not None:
            try:
                findings_by_scan: Dict[str, List[Dict[str, Any]]] = {}
                if hasattr(model, "get_all_apk_findings"):
                    res_f = model.get_all_apk_findings(limit=600)
                    f_data = getattr(res_f, "data", None)
                    if isinstance(f_data, list):
                        supabase_connected = True
                        for f in f_data:
                            if isinstance(f, dict):
                                sid = str(f.get("scan_id", ""))
                                if sid:
                                    findings_by_scan.setdefault(sid, []).append(f)
                                    prefetched_findings_count += 1

                if hasattr(model, "get_all_apk_scans"):
                    res_s = model.get_all_apk_scans(limit=150)
                    s_data = getattr(res_s, "data", None)
                    if isinstance(s_data, list):
                        supabase_connected = True
                        for s in s_data:
                            if not isinstance(s, dict):
                                continue
                            skey = str(s.get("id") or f"{s.get('file_name')}:{s.get('created_at')}")
                            if skey not in seen_scan_keys:
                                seen_scan_keys.add(skey)
                                s_copy = dict(s)
                                sid_str = str(s_copy.get("id", ""))
                                if sid_str in findings_by_scan:
                                    s_copy["_prefetched_findings"] = findings_by_scan[sid_str]
                                merged_scans.append(s_copy)
                            else:
                                # Enriquecer scans ya cargados si no tenían findings pre-cargados
                                for ex in merged_scans:
                                    ex_key = str(ex.get("id") or f"{ex.get('file_name')}:{ex.get('created_at')}")
                                    if ex_key == skey and not ex.get("_prefetched_findings"):
                                        sid_str = str(ex.get("id", ""))
                                        if sid_str in findings_by_scan:
                                            ex["_prefetched_findings"] = findings_by_scan[sid_str]

                scan_name_map = {str(s.get("id", "")): str(s.get("file_name", "APK")) for s in merged_scans}
                if hasattr(model, "get_all_apk_artifacts"):
                    res_a = model.get_all_apk_artifacts(limit=400)
                    a_data = getattr(res_a, "data", None)
                    if isinstance(a_data, list):
                        supabase_connected = True
                        for a in a_data:
                            if isinstance(a, dict):
                                a_copy = dict(a)
                                sid_a = str(a_copy.get("scan_id", ""))
                                a_copy.setdefault("file_name", scan_name_map.get(sid_a, "APK"))
                                artifacts_list.append(a_copy)

                if hasattr(model, "get_all_vulnerabilities"):
                    res_v = model.get_all_vulnerabilities(limit=200)
                    v_data = getattr(res_v, "data", None)
                    if isinstance(v_data, list):
                        supabase_connected = True
                        for r in v_data:
                            if not isinstance(r, dict):
                                continue
                            rkey = str(r.get("id") or f"{r.get('vulnerabilidad')}:{r.get('dispositivo')}:{r.get('fecha')}")
                            if rkey not in seen_rep_keys:
                                seen_rep_keys.add(rkey)
                                merged_reports.append(dict(r))

                if hasattr(model, "get_map_categoria_ods"):
                    res_o = model.get_map_categoria_ods(limit=100)
                    o_data = getattr(res_o, "data", None)
                    if isinstance(o_data, list):
                        supabase_connected = True
                        ods_rows = [dict(o) for o in o_data if isinstance(o, dict)]
            except Exception as exc:
                db_error = str(exc)

        if not ods_rows:
            for sec in CONFIG_ODS_SECTOR:
                ods_rows.extend(obtener_tabla_map_categoria_ods(sec))

        gold_data = DWHClient()._load_gold_dataset()
        dwh_facts = len(gold_data.get("fact_apk_findings", [])) + len(gold_data.get("fact_rosi_simulation", []))

        self.apk_scans = merged_scans
        self.reports = merged_reports
        self._apk_artifacts = artifacts_list
        self._db_ods_rows = ods_rows
        tables_summary = {
            "apk_scans": len(merged_scans),
            "apk_findings_bd": prefetched_findings_count,
            "apk_artifacts": len(artifacts_list),
            "vulnerabilidades_agente": len(merged_reports),
            "map_categoria_ods": len(ods_rows),
            "dwh_gold_facts": dwh_facts,
        }
        self._relational_db_status = {
            "supabase_connected": supabase_connected,
            "source_mode": "supabase_postgresql+olap_dwh" if supabase_connected else "olap_dwh_local",
            "tables": tables_summary,
            "total_records": sum(tables_summary.values()),
            "error": db_error,
        }

    def _get_olap_package(self) -> Dict[str, Any]:
        if self._olap_cache is None:
            self._olap_cache = ReportesTiempoService.generar_paquete_6_reportes(
                anio="Todos",
                mes="Todos",
                dia="Todos",
                apk_scans_reales=self.apk_scans or None,
                controller=self.controller,
            )
        return self._olap_cache

    def _build_index(self) -> None:
        self._olap_cache = None
        self._hydrate_from_relational_db()
        docs: List[RagDocument] = []
        real_scan_ids = {str(s.get("id", "")) for s in self.apk_scans if s.get("id")}

        # 1. Datos OLAP consolidados + sincronización espejo SQL directo
        olap = self._get_olap_package()
        self.db_engine.set_supabase_model(self._supabase_model)
        self.db_engine.sync_tables(
            escaneos=olap["hechos_escaneos_filtrados"],
            hallazgos=olap["hechos_hallazgos_filtrados"],
            artifacts=self._apk_artifacts,
            agent_reports=self.reports,
        )
        self._last_db_refresh_ts = time.time()
        kpis = olap["kpis_periodo"]
        docs.append(
            RagDocument(
                doc_id="olap-kpis-globales",
                source="ReportesTiempoService (Cubo OLAP)",
                category="metricas",
                title="Resumen Global de KPIs, Riesgo FAIR, ROSI y Postura de Seguridad",
                content=(
                    f"Total auditorias: {kpis['total_escaneos']} aplicaciones y {kpis['total_hallazgos']} hallazgos. "
                    f"Security Score del periodo: {kpis.get('security_score_periodo', 0)}/100 "
                    f"(Calificacion {kpis.get('calificacion_periodo', 'N/A')}). "
                    f"CVSS promedio: {kpis.get('cvss_promedio_periodo', 0)}, maximo: {kpis.get('cvss_maximo_periodo', 0)}. "
                    f"Indice de Riesgo Ponderado WRI: {kpis.get('indice_riesgo_ponderado', 0)}. "
                    f"Riesgo financiero esperado ALE P50: S/. {kpis['ale_p50_total_pen']:,.2f}, "
                    f"optimista P10: S/. {kpis['ale_p10_total_pen']:,.2f}, "
                    f"peor escenario P90: S/. {kpis['ale_p90_total_pen']:,.2f}. "
                    f"Inversion remediacion: S/. {kpis['costo_remediacion_total_pen']:,.2f}, "
                    f"perdida evitada Delta ALE: S/. {kpis['perdida_evitada_total_pen']:,.2f}, "
                    f"ROSI global: {kpis['rosi_global_pct']:,.1f}%. "
                    f"Cumplimiento MASVS L1: {kpis['tasa_masvs_l1_pct']:.1f}%, "
                    f"aprobacion SBS 504-2021: {kpis['tasa_aprobacion_sbs_pct']:.1f}%. "
                    f"Anios disponibles: {olap['dimension_tiempo_opciones']['anios']}."
                ),
                metadata={**kpis, "db_origin": "bd_analitica_olap_dwh"},
            )
        )

        # 2. Cada auditoría del cubo OLAP y/o Supabase OLTP
        seen_apps: Dict[str, Dict[str, str]] = {}
        for scan in olap["hechos_escaneos_filtrados"]:
            fname = str(scan.get("file_name", ""))
            pkg = str(scan.get("package_name", ""))
            if fname and fname not in seen_apps:
                base_slug = re.sub(r"_v?\d+.*$", "", fname.replace(".apk", ""), flags=re.IGNORECASE)
                seen_apps[fname] = {
                    "file_name": fname,
                    "package_name": pkg,
                    "alias": _normalize_text(base_slug).strip(),
                }
            origin = "bd_relacional_supabase" if str(scan.get("scan_id", "")) in real_scan_ids else "bd_analitica_olap_dwh"
            docs.append(
                RagDocument(
                    doc_id=f"scan-{scan['scan_id']}",
                    source=f"Auditoría {scan['file_name']} ({scan['fecha_iso']})",
                    category="escaneos",
                    title=f"Auditoría {scan['file_name']} — {scan['fecha_iso']} ({scan['sector']})",
                    content=(
                        f"Auditoria APK de la aplicacion {scan['file_name']} paquete {scan['package_name']} auditada el {scan['fecha_iso']} "
                        f"(anio {scan['anio']}, mes {scan['nombre_mes']}, dia {scan['dia']}, trimestre {scan['trimestre']}). "
                        f"Sector {scan['sector']}, ambiente IaC {scan['ambiente_iac']}. "
                        f"Hallazgos: {scan['total_hallazgos']}. Score SBS: {scan['score_sbs_pct']}%, dictamen: {scan['dictamen_sbs']}. "
                        f"MASVS L1: {'Cumple' if scan['cumple_masvs_l1'] else 'Brecha'} ({scan['pct_controles_masvs_l1']}% controles), "
                        f"ODS sectorial: {scan['ods_sectorial']}. "
                        f"ALE P10: S/. {scan['ale_p10_pen']:,.2f}, ALE P50: S/. {scan['ale_p50_pen']:,.2f}, ALE P90: S/. {scan['ale_p90_pen']:,.2f}. "
                        f"Costo remediacion: S/. {scan['costo_remediacion_pen']:,.2f}, perdida evitada: S/. {scan['perdida_evitada_pen']:,.2f}, "
                        f"ROSI: {scan['rosi_promedio_pct']}%."
                    ),
                    metadata={**scan, "db_origin": origin},
                )
            )
        self._known_apps = list(seen_apps.values())

        # 3. Hallazgos cuantificados individuales
        for h in olap["hechos_hallazgos_filtrados"]:
            kb_rec = (APK_FINDING_KB.get(h.get("finding_type", ""), {}) or {}).get("recommendation", "")
            origin_h = "bd_relacional_supabase" if str(h.get("scan_id", "")) in real_scan_ids else "bd_analitica_olap_dwh"
            docs.append(
                RagDocument(
                    doc_id=f"finding-{h['id_hecho']}",
                    source=f"Hallazgo {h['cwe_id']} en {h['file_name']}",
                    category="hallazgos",
                    title=f"{h['titulo_hallazgo']} ({h['severidad']} — {h['cwe_id']})",
                    content=(
                        f"Vulnerabilidad y hallazgo '{h['titulo_hallazgo']}' tipo {h['finding_type']} en APK {h['file_name']} fecha {h['fecha_iso']}. "
                        f"Severidad {h['severidad']}, CVSS v3.1 {h['cvss_score']}, CWE {h['cwe_id']}, "
                        f"OWASP {h['owasp_mobile_2024']}, MASVS {h['masvs_categoria']} ({h['masvs_control']}, nivel {h['masvs_nivel']}). "
                        f"Regla regulatoria {h['codigo_regla_sbs']} ({h['articulo_sbs']}). "
                        f"ALE P50: S/. {h['ale_p50_pen']:,.2f}, esfuerzo {h['horas_remediacion']} horas, "
                        f"costo parche S/. {h['costo_remediacion_pen']:,.2f}, perdida evitada S/. {h['perdida_evitada_pen']:,.2f}, "
                        f"ROSI {h['rosi_porcentaje']}%. "
                        + (f"Recomendacion tecnica: {kb_rec}" if kb_rec else "")
                    ).strip(),
                    metadata={**h, "db_origin": origin_h},
                )
            )

        # 3b. Artefactos extraídos desde Supabase (`apk_artifacts`: URLs, IPs, certificados, permisos)
        for idx_a, art in enumerate(self._apk_artifacts[:120], start=1):
            a_type = str(art.get("artifact_type", "artefacto"))
            a_val = str(art.get("artifact_value", ""))
            a_file = str(art.get("file_name", "APK"))
            src_file = str(art.get("source_file", ""))
            docs.append(
                RagDocument(
                    doc_id=f"artifact-{art.get('id', idx_a)}",
                    source=f"Supabase apk_artifacts ({a_file})",
                    category="artefactos",
                    title=f"Artefacto {a_type} en {a_file}",
                    content=(
                        f"Artefacto extraido de BD Relacional apk_artifacts para APK {a_file}. "
                        f"Tipo: {a_type}. Valor: {a_val}. Archivo fuente: {src_file}."
                    ).strip(),
                    metadata={**art, "db_origin": "bd_relacional_supabase"},
                )
            )

        # 4. Reportes individuales del Agente Móvil / Escaneo Manual del usuario
        if self.reports:
            for idx, r in enumerate(self.reports[:50], start=1):
                vuln = r.get("vulnerabilidad", "Vulnerabilidad reportada")
                nivel = r.get("nivel", "Info")
                disp = r.get("dispositivo", "Dispositivo")
                detalle = r.get("detalle", r.get("descripcion", ""))
                fecha_r = r.get("created_at", r.get("fecha", ""))
                kb_v = VULN_KB.get(vuln, {})
                rec_v = kb_v.get("recommendation", "")
                docs.append(
                    RagDocument(
                        doc_id=f"agent-report-{r.get('id', idx)}",
                        source=f"Agente Móvil ({disp})",
                        category="agente",
                        title=f"Reporte Agente: {vuln} ({nivel}) — {disp}",
                        content=(
                            f"Reporte individual del agente movil o escaneo manual en dispositivo {disp}. "
                            f"Vulnerabilidad: {vuln}. Nivel de severidad: {nivel}. Fecha: {fecha_r}. {detalle} "
                            + (f"Recomendacion: {rec_v}" if rec_v else "")
                        ).strip(),
                        metadata={**dict(r), "db_origin": "bd_relacional_supabase"},
                    )
                )

        # 5. Costos Cloud IaC (Terraform / OpenTofu / Infracost)
        costos = IaCCostService.consolidar_todos_los_ambientes()
        for env in ("dev", "staging", "prod"):
            d = costos[env]
            recursos_txt = "; ".join(
                f"{r['servicio_cloud']}: ${r['costo_mensual_usd']:.2f} USD (S/. {r['costo_mensual_pen']:.2f})"
                for r in d["recursos"]
            )
            docs.append(
                RagDocument(
                    doc_id=f"iac-cost-{env}",
                    source=f"IaCCostService ({env})",
                    category="finops",
                    title=f"Costos Infraestructura Cloud IaC — Ambiente {env.upper()}",
                    content=(
                        f"Ambiente {env} en Azure {d['region']} aprovisionado con Terraform/OpenTofu e Infracost. "
                        f"Subtotal Azure: ${d['subtotal_azure_mensual_usd']:.2f} USD/mes (S/. {d['subtotal_azure_mensual_pen']:.2f}), "
                        f"Supabase DWH: ${d['subtotal_dwh_mensual_usd']:.2f} USD/mes (S/. {d['subtotal_dwh_mensual_pen']:.2f}). "
                        f"Total mensual {env}: ${d['total_mensual_usd']:.2f} USD (S/. {d['total_mensual_pen']:.2f}), "
                        f"anual: ${d['total_anual_usd']:.2f} USD (S/. {d['total_anual_pen']:.2f}). "
                        f"Ahorro serverless vs AKS: {d['comparativa_finops'][0]['ahorro_vs_aks_pct']:.1f}%. "
                        f"Recursos: {recursos_txt}."
                    ),
                    metadata={**d, "db_origin": "bd_analitica_olap_dwh"},
                )
            )

        # 6. Reglas Fintech SBS 504-2021
        for cod, reg in REGLAS_FINTECH_DEF.items():
            docs.append(
                RagDocument(
                    doc_id=f"regla-{cod.lower()}",
                    source="Reglas Fintech (SBS N° 504-2021)",
                    category="normativa",
                    title=f"{cod}: {reg['nombre']}",
                    content=(
                        f"Regla {cod} ({reg['nombre']}), prioridad {reg['prioridad']}, "
                        f"bloqueante: {'si' if reg['es_bloqueante'] else 'no'}, peso {reg['peso']}. "
                        f"Normativa: {reg['articulo_sbs']}. Tipo hallazgo: {reg['tipo_hallazgo']}. "
                        f"Mitigacion recomendada: {reg['mitigacion']}"
                    ),
                    metadata={**reg, "db_origin": "bd_analitica_olap_dwh"},
                )
            )

        # 7. Sostenibilidad ODS (Punto 8)
        for sec, cfg in CONFIG_ODS_SECTOR.items():
            tabla = obtener_tabla_map_categoria_ods(sec)
            cats = ", ".join(r["categoria_masvs"] for r in tabla)
            docs.append(
                RagDocument(
                    doc_id=f"ods-{sec.lower()}",
                    source=f"Mapeador ODS ({sec})",
                    category="ods",
                    title=f"Alineación ODS Sector {sec}: {cfg['ods_nombre']}",
                    content=(
                        f"Sector {sec} mapeado transversalmente a ODS 9 y ODS 16 y sectorialmente a {cfg['ods_nombre']}. "
                        f"{cfg['meta_onu']} Enfoque: {cfg['enfoque']}. "
                        f"Categorias MASVS cubiertas en map_categoria_ods: {cats}."
                    ),
                    metadata={**cfg, "db_origin": "bd_relacional_supabase" if self._relational_db_status["supabase_connected"] else "bd_analitica_olap_dwh"},
                )
            )

        # 8. Catálogo de los 7 Reportes Temporales
        for rpt in olap["catalogo_reportes"]:
            docs.append(
                RagDocument(
                    doc_id=f"catalogo-{rpt['id_reporte'].lower()}",
                    source="Catálogo de Reportes BI",
                    category="reportes",
                    title=rpt["titulo"],
                    content=(
                        f"{rpt['id_reporte']} - {rpt['titulo']}. Categoria: {rpt['categoria_bi']}. "
                        f"Filtros de tiempo: {rpt['granularidad_tiempo']}. Metricas: {rpt['metricas_clave']}."
                    ),
                    metadata={**rpt, "db_origin": "bd_analitica_olap_dwh"},
                )
            )

        # 9. Snapshot ETL & Capa Gold del Data Lakehouse
        snapshot_path = os.path.join(self.project_root, "data", "etl_snapshots", "ultimo_lote_etl_dwh.json")
        if os.path.exists(snapshot_path):
            try:
                with open(snapshot_path, "r", encoding="utf-8") as fh:
                    snap = json.load(fh)
                calidad = snap.get("metricas_calidad_datos", {})
                tiempos = snap.get("tiempos_ejecucion_ms", {})
                conteo = snap.get("conteo_tablas_estrella", {})
                kpis_snap = snap.get("kpis_consolidados_dwh", {})
                docs.append(
                    RagDocument(
                        doc_id="etl-snapshot-ultimo-lote",
                        source="Pipeline ETL / Snapshot DWH (ultimo_lote_etl_dwh.json)",
                        category="etl_dwh",
                        title=f"Último Lote ETL Automatizado ({snap.get('batch_id', 'ETL')})",
                        content=(
                            f"Batch ETL {snap.get('batch_id')} ejecutado {snap.get('timestamp_utc')} bajo programacion "
                            f"{snap.get('cron_descripcion', snap.get('cron_schedule'))}. "
                            f"Modo ingesta: {snap.get('modo_ingesta')}. Integridad FK: {calidad.get('integridad_referencial_fk')}, "
                            f"nulos: {calidad.get('registros_nulos')}, duplicados: {calidad.get('registros_duplicados')}, "
                            f"idempotencia: {calidad.get('idempotencia_upsert')}. "
                            f"Tiempos (ms): extract={tiempos.get('extract_ms')}, transform={tiempos.get('transform_ms')}, load={tiempos.get('load_ms')}. "
                            f"Tablas estrella: {conteo}. KPIs DWH: {kpis_snap}."
                        ),
                        metadata={"batch_id": snap.get("batch_id"), "conteo": conteo, "db_origin": "bd_analitica_olap_dwh"},
                    )
                )
            except (OSError, json.JSONDecodeError):
                pass

        dwh_client = DWHClient()
        dwh_kpis = dwh_client.get_executive_kpis()
        if dwh_kpis.get("total_aplicaciones_analizadas", 0) > 0:
            dwh_trends = dwh_client.get_monthly_trends()
            dwh_vectors = dwh_client.get_top_attack_vectors()
            docs.append(
                RagDocument(
                    doc_id="dwh-gold-executive-kpis",
                    source="DWHClient (Capa Gold Lakehouse)",
                    category="etl_dwh",
                    title="KPIs, Tendencias y Vectores de Capa Gold del Data Lakehouse",
                    content=(
                        f"Capa Gold DWH: {dwh_kpis['total_aplicaciones_analizadas']} apps analizadas, "
                        f"{dwh_kpis['total_vulnerabilidades_detectadas']} vulnerabilidades, "
                        f"criticas: {dwh_kpis['total_criticas']}, altas: {dwh_kpis['total_altas']}, "
                        f"CVSS promedio: {dwh_kpis['promedio_cvss_global']}, ROSI promedio: {dwh_kpis['promedio_retorno_inversion_rosi']}%. "
                        f"Vectores ataque Gold: {dwh_vectors}. Cortes mensuales Gold: {len(dwh_trends)}."
                    ),
                    metadata={**dwh_kpis, "db_origin": "bd_analitica_olap_dwh"},
                )
            )

        # 9b. Catálogo Técnico de Remediación y Base de Conocimiento (APK_FINDING_KB + VULN_KB)
        for kb_key, kb_meta in APK_FINDING_KB.items():
            docs.append(
                RagDocument(
                    doc_id=f"kb-apk-{kb_key.lower()}",
                    source="Base de Conocimiento SAST (APK_FINDING_KB)",
                    category="kb_tecnica",
                    title=f"KB SAST: {kb_meta.get('title', kb_key)} ({kb_meta.get('cwe', '')})",
                    content=(
                        f"Tipo hallazgo SAST {kb_key}: {kb_meta.get('title', kb_key)}. "
                        f"Severidad base: {kb_meta.get('severity', '')}. CWE: {kb_meta.get('cwe', '')}. "
                        f"OWASP Mobile: {kb_meta.get('owasp_mobile', '')}. "
                        f"Recomendacion tecnica: {kb_meta.get('recommendation', '')}"
                    ).strip(),
                    metadata={"finding_type": kb_key, "cwe_id": kb_meta.get("cwe", ""), "db_origin": "bd_vectorial_docs_kb"},
                )
            )

        # 10. Documentación técnica, manuales e informes completos con chunking jerárquico + overlap
        doc_files = [
            ("README.md", "Documentación Principal"),
            (os.path.join("docs", "tecnico", "api.md"), "Referencia API"),
            (os.path.join("docs", "tecnico", "dwh.md"), "Data Warehouse"),
            (os.path.join("docs", "tecnico", "mcp_rag.md"), "Arquitectura RAG y MCP"),
            (os.path.join("docs", "arquitectura", "diagramas.md"), "Diagramas ETL y Cloud"),
            (os.path.join("docs", "arquitectura", "infraestructura.md"), "Infraestructura Azure"),
            (os.path.join("docs", "arquitectura", "REPORTE_COSTOS_IAC.md"), "Reporte FinOps IaC"),
            (os.path.join("docs", "manuales", "MANUAL_TECNICO.md"), "Manual Técnico"),
            (os.path.join("docs", "manuales", "MANUAL_USUARIO.md"), "Manual de Usuario"),
            (os.path.join("docs", "INFORME_PROYECTO_BI_ANZENCORE.md"), "Informe Proyecto BI"),
            (os.path.join("docs", "INFORME_ODS_PUNTO_8.md"), "Informe Sostenibilidad ODS"),
        ]
        for rel_path, label in doc_files:
            full_path = os.path.join(self.project_root, rel_path)
            if not os.path.exists(full_path):
                continue
            try:
                with open(full_path, "r", encoding="utf-8") as fh:
                    raw = fh.read()
            except OSError:
                continue

            chunks = _chunk_markdown_hierarchical(raw, max_chars=750, overlap_chars=120)
            base_name = os.path.basename(rel_path)
            for idx, (sec_path, chunk_txt) in enumerate(chunks[:50]):
                docs.append(
                    RagDocument(
                        doc_id=f"doc-{base_name}-{idx}",
                        source=f"{label} ({rel_path})",
                        category="documentacion",
                        title=f"{label} · {sec_path}",
                        content=chunk_txt,
                        metadata={
                            "file": rel_path,
                            "section_path": sec_path,
                            "chunk_index": idx,
                            "db_origin": "bd_vectorial_docs_kb",
                        },
                    )
                )

        self.documents = docs
        self._doc_by_id = {d.doc_id: idx for idx, d in enumerate(docs)}
        self._build_bm25_and_vector_indices()

        # Sincronización opcional y resiliente con Qdrant si está configurado
        if self.vector_store.is_configured and self.vector_store.auto_sync:
            self.sync_to_qdrant()

    def sync_to_qdrant(self, batch_size: int = 64) -> Dict[str, Any]:
        """Sincroniza todos los documentos indexados con la colección de Qdrant."""
        return self.vector_store.upsert_documents(self.documents, batch_size=batch_size)

    def refresh_from_databases(
        self,
        apk_scans: Optional[List[Dict[str, Any]]] = None,
        reports: Optional[List[Dict[str, Any]]] = None,
        controller: Any = None,
        supabase_model: Optional[Any] = None,
        sync_qdrant: bool = True,
    ) -> Dict[str, Any]:
        """Re-alimenta el RAG desde ambas bases de datos (Supabase Relacional/OLAP/DWH y Qdrant Vectorial)."""
        if apk_scans is not None:
            self._base_apk_scans = list(apk_scans)
        if reports is not None:
            self._base_reports = list(reports)
        if controller is not None:
            self.controller = controller
        if supabase_model is not None:
            self._supabase_model = supabase_model
        elif self._supabase_model is None:
            self._supabase_model = self._resolve_supabase_model(None, auto_connect_supabase=True)

        self._build_index()
        q_sync = (
            self.sync_to_qdrant()
            if (sync_qdrant and self.vector_store.is_configured)
            else {"ok": False, "reason": "sync_disabled_or_not_configured"}
        )
        return {
            "ok": True,
            "total_documents": len(self.documents),
            "relational_db": self._relational_db_status,
            "qdrant_sync": q_sync,
            "vector_store": self.get_vector_store_status(),
        }

    def refresh_if_stale(self, ttl_seconds: float = 60.0) -> bool:
        """Refresca automáticamente desde Supabase si la caché relacional superó el TTL."""
        if self._supabase_model is None:
            return False
        if (time.time() - self._last_db_refresh_ts) >= max(5.0, float(ttl_seconds)):
            self.refresh_from_databases(sync_qdrant=False)
            return True
        return False

    def get_hybrid_sources_status(self) -> Dict[str, Any]:
        """Retorna telemetría consolidada de alimentación híbrida (BD Vectorial + BD Relacional/SQL/OLAP)."""
        origins: Dict[str, int] = {}
        for d in self.documents:
            orig = str((d.metadata or {}).get("db_origin", "bd_analitica_olap_dwh"))
            origins[orig] = origins.get(orig, 0) + 1
        return {
            "formato": "hibrido_vectorial_relacional",
            "total_chunks_corpus": len(self.documents),
            "distribucion_por_origen": origins,
            "bd_relacional": self._relational_db_status,
            "sql_engine_tables": self.db_engine.get_table_counts(),
            "bd_vectorial": self.get_vector_store_status(),
        }

    def configure_qdrant(
        self,
        local_path: Optional[str] = None,
        url: Optional[str] = None,
        api_key: Optional[str] = None,
        collection_name: str = "anzencore_rag_docs",
        auto_sync: bool = True,
        prefer_embedded: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Permite configurar/reconectar Qdrant Local (disco embebido o servidor HTTP localhost:6333) y sincronizar."""
        self.vector_store = QdrantVectorStore(
            local_path=local_path,
            url=url if url is not None else "",
            api_key=api_key if api_key is not None else "",
            collection_name=collection_name,
            auto_sync=auto_sync,
            prefer_embedded=prefer_embedded,
        )
        if auto_sync and self.vector_store.is_configured:
            return self.sync_to_qdrant()
        self.vector_store.get_collection_info()
        return self.vector_store.get_status()

    def get_vector_store_status(self) -> Dict[str, Any]:
        """Retorna el estado operativo actual de Qdrant Local y el motor de recuperación activo."""
        status = self.vector_store.get_status()
        status["motor_recuperacion"] = (
            "hybrid_bm25_qdrant_local_rrf_mmr"
            if status["connected"]
            else "hybrid_bm25_char_ngram_rrf_mmr"
        )
        return status

    def _build_bm25_and_vector_indices(self) -> None:
        """Construye índices léxicos (BM25) y vectoriales locales (TF-IDF n-gramas L2) como respaldo."""
        self._doc_tokens = [_tokenize(f"{d.title} {d.content}") for d in self.documents]
        n_docs = max(1, len(self._doc_tokens))
        df: Dict[str, int] = {}
        tf_list: List[Dict[str, int]] = []
        total_len = 0

        for toks in self._doc_tokens:
            total_len += len(toks)
            tf: Dict[str, int] = {}
            for tok in toks:
                tf[tok] = tf.get(tok, 0) + 1
            tf_list.append(tf)
            for tok in tf:
                df[tok] = df.get(tok, 0) + 1

        self._doc_tf = tf_list
        self._avg_doc_len = max(1.0, total_len / n_docs)
        self._idf = {
            tok: math.log(1.0 + (n_docs - freq + 0.5) / (freq + 0.5))
            for tok, freq in df.items()
        }

        ngram_df: Dict[str, int] = {}
        raw_ngrams: List[Dict[str, int]] = []
        for doc in self.documents:
            ng = _extract_char_ngrams(f"{doc.title} {doc.content[:900]}")
            raw_ngrams.append(ng)
            for gram in ng:
                ngram_df[gram] = ngram_df.get(gram, 0) + 1

        self._ngram_idf = {
            gram: math.log((n_docs + 1.0) / (freq + 1.0)) + 1.0
            for gram, freq in ngram_df.items()
        }
        self._doc_ngram_vecs = [self._to_l2_ngram_vec(ng) for ng in raw_ngrams]

    def _to_l2_ngram_vec(self, ngram_counts: Dict[str, int]) -> Dict[str, float]:
        weighted: Dict[str, float] = {}
        sq_sum = 0.0
        for gram, cnt in ngram_counts.items():
            idf = self._ngram_idf.get(gram)
            if idf is None:
                continue
            w = (1.0 + math.log(cnt)) * idf
            weighted[gram] = w
            sq_sum += w * w
        if sq_sum == 0.0:
            return {}
        inv_norm = 1.0 / math.sqrt(sq_sum)
        return {g: v * inv_norm for g, v in weighted.items()}

    def _embed_text_remote(self, text: str) -> Optional[List[float]]:
        """Opcionalmente calcula embeddings neuronales cuando RAG_USE_CLOUD_EMBEDDINGS=true."""
        if os.getenv("RAG_USE_CLOUD_EMBEDDINGS", "").lower() not in ("1", "true", "yes"):
            return None
        gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
        openai_key = os.getenv("OPENAI_API_KEY", "").strip()
        cache_key = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if cache_key in self._dense_embeddings:
            return self._dense_embeddings[cache_key]

        if gemini_key:
            try:
                model = os.getenv("GEMINI_EMBEDDING_MODEL", "text-embedding-004")
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:embedContent?key={gemini_key}"
                resp = requests.post(
                    url,
                    json={"content": {"parts": [{"text": text[:2000]}]}},
                    timeout=8,
                )
                if resp.ok:
                    emb = resp.json().get("embedding", {}).get("values")
                    if emb:
                        self._dense_embeddings[cache_key] = emb
                        return emb
            except Exception:
                pass

        if openai_key:
            try:
                model = os.getenv("OPENAI_EMBEDDING_MODEL", "text-embedding-3-small")
                resp = requests.post(
                    "https://api.openai.com/v1/embeddings",
                    headers={"Authorization": f"Bearer {openai_key}"},
                    json={"model": model, "input": text[:2000]},
                    timeout=8,
                )
                if resp.ok:
                    emb = resp.json()["data"][0]["embedding"]
                    if emb:
                        self._dense_embeddings[cache_key] = emb
                        return emb
            except Exception:
                pass
        return None

    def _compute_entity_boost(self, doc: RagDocument, q_norm: str, filtros: Dict[str, Any]) -> float:
        boost = 0.0
        title_src_norm = _normalize_text(f"{doc.title} {doc.source}")
        content_norm = _normalize_text(doc.content)

        for year in ("2024", "2025", "2026"):
            if year in q_norm and year in title_src_norm:
                boost += 0.25
        for token_hi in re.findall(r"(cwe-\d+|fintech-0\d|rpt-0\d|ods\s*\d+|masvs-[a-z]+)", q_norm):
            if token_hi in content_norm or token_hi in title_src_norm:
                boost += 0.35

        apps_list = filtros.get("aplicaciones") or ([filtros["aplicacion"]] if filtros.get("aplicacion") else [])
        for app_name in apps_list:
            app_norm = _normalize_text(app_name)
            if app_norm and (app_norm in title_src_norm or app_norm in content_norm):
                boost += 0.85
                break
        if filtros.get("severidad"):
            sev_norm = _normalize_text(filtros["severidad"])
            if sev_norm in title_src_norm:
                boost += 0.35
        if filtros.get("tipo_vulnerabilidad") and doc.category == "hallazgos":
            if filtros["tipo_vulnerabilidad"] in content_norm:
                boost += 0.65
        if filtros.get("ambiente") and doc.category == "finops":
            if filtros["ambiente"] in title_src_norm:
                boost += 3.2
        if filtros.get("sector") and doc.category == "ods":
            if _normalize_text(filtros["sector"]) in title_src_norm:
                boost += 2.2
        if (filtros.get("entidad_objetivo") == "apks" or filtros.get("todos")) and doc.category == "escaneos":
            boost += 2.8
        if filtros.get("todos") and doc.doc_id == "olap-kpis-globales":
            boost += 2.2
        if filtros.get("entidad_objetivo") == "hallazgos" and doc.category in ("hallazgos", "normativa"):
            boost += 1.8
        if (
            filtros.get("presupuesto_pen") is not None
            or filtros.get("max_horas") is not None
            or any(k in q_norm for k in ("corregir", "remediar", "mitigar", "prioriz", "soles evitados"))
        ) and doc.category in ("hallazgos", "normativa"):
            boost += 1.6
        return boost

    def _rerank_mmr(
        self,
        candidates: List[Tuple[int, float]],
        top_k: int,
        lambda_mult: float = 0.72,
    ) -> List[Tuple[RagDocument, float]]:
        """Maximal Marginal Relevance (MMR) para balancear relevancia y diversidad de chunks."""
        if not candidates:
            return []
        selected: List[Tuple[int, float]] = []
        remaining = list(candidates)

        while remaining and len(selected) < top_k:
            if not selected:
                best_idx = 0
            else:
                best_idx = 0
                best_mmr = -1e9
                for i, (cand_doc_idx, cand_score) in enumerate(remaining):
                    vec_cand = self._doc_ngram_vecs[cand_doc_idx]
                    max_sim = max(
                        _cosine_similarity(vec_cand, self._doc_ngram_vecs[sel_doc_idx])
                        for sel_doc_idx, _ in selected
                    )
                    same_source_pen = sum(
                        0.06
                        for sel_doc_idx, _ in selected
                        if self.documents[sel_doc_idx].source == self.documents[cand_doc_idx].source
                    )
                    mmr_score = lambda_mult * cand_score - (1.0 - lambda_mult) * max_sim - same_source_pen
                    if mmr_score > best_mmr:
                        best_mmr = mmr_score
                        best_idx = i
            selected.append(remaining.pop(best_idx))

        return [(self.documents[doc_idx], round(score, 4)) for doc_idx, score in selected]

    def retrieve(
        self,
        query: str,
        top_k: int = 5,
        filtros: Optional[Dict[str, Any]] = None,
    ) -> List[Tuple[RagDocument, float]]:
        """
        Recuperación híbrida (BM25 + Vectorial Qdrant Cloud o TF-IDF subword local + Boost de Entidades)
        fusionada mediante Reciprocal Rank Fusion (RRF) y diversificada con MMR.
        """
        q_tokens = _tokenize(query, expand_synonyms=True)
        q_norm = _normalize_text(query)
        active_filters = filtros if filtros is not None else self._extract_query_filters(query)

        if not q_tokens and not q_norm:
            return [(d, 1.0) for d in self.documents[:top_k]]

        # 1. Ranking léxico BM25 + medición de cobertura
        k1 = 1.5
        b = 0.75
        q_unique = set(q_tokens)
        max_overlap_ratio = 0.0
        bm25_scores: List[Tuple[int, float]] = []
        for idx, tf in enumerate(self._doc_tf):
            dl = len(self._doc_tokens[idx])
            if dl == 0:
                continue
            score = 0.0
            for qt in q_tokens:
                freq = tf.get(qt)
                if not freq:
                    continue
                idf = self._idf.get(qt, 0.5)
                score += idf * ((freq * (k1 + 1.0)) / (freq + k1 * (1.0 - b + b * dl / self._avg_doc_len)))
            if q_unique:
                matched_tokens = sum(1 for qt in q_unique if qt in tf)
                overlap_ratio = matched_tokens / len(q_unique)
                if overlap_ratio > max_overlap_ratio:
                    max_overlap_ratio = overlap_ratio
            if score > 0:
                bm25_scores.append((idx, score))
        bm25_scores.sort(key=lambda item: item[1], reverse=True)
        bm25_ranks = {doc_idx: rank for rank, (doc_idx, _) in enumerate(bm25_scores, start=1)}

        # 2. Rama Vectorial: Qdrant Cloud (ANN Cosine) si está conectado, o respaldo local n-gramas
        qdrant_ranks: Dict[int, int] = {}
        max_qdrant_score = 0.0
        if self.vector_store.connected:
            q_hits = self.vector_store.search(
                query,
                limit=max(30, top_k * 5),
                filters={
                    "cwe_id": active_filters.get("cwe_id"),
                    "aplicacion": active_filters.get("aplicacion"),
                    "aplicaciones_multiples": bool(len(active_filters.get("aplicaciones") or []) > 1),
                },
            )
            rank_counter = 1
            for doc_id, q_score in q_hits:
                doc_idx = self._doc_by_id.get(doc_id)
                if doc_idx is not None and doc_idx not in qdrant_ranks:
                    qdrant_ranks[doc_idx] = rank_counter
                    rank_counter += 1
                    if q_score > max_qdrant_score:
                        max_qdrant_score = q_score

        q_ngram_vec = self._to_l2_ngram_vec(_extract_char_ngrams(query))
        q_remote_emb = None if qdrant_ranks else self._embed_text_remote(query)
        max_cos = 0.0
        vec_scores: List[Tuple[int, float]] = []
        for idx, doc_vec in enumerate(self._doc_ngram_vecs):
            sim = _cosine_similarity(q_ngram_vec, doc_vec)
            if q_remote_emb is not None:
                doc_emb = self._embed_text_remote(f"{self.documents[idx].title}\n{self.documents[idx].content}")
                if doc_emb is not None:
                    sim = 0.35 * sim + 0.65 * max(0.0, _dense_cosine_similarity(q_remote_emb, doc_emb))
            if sim > max_cos:
                max_cos = sim
            if sim > 0.08:
                vec_scores.append((idx, sim))
        vec_scores.sort(key=lambda item: item[1], reverse=True)
        vec_ranks = {doc_idx: rank for rank, (doc_idx, _) in enumerate(vec_scores, start=1)}

        self._last_retrieval_stats = {
            "max_bm25": bm25_scores[0][1] if bm25_scores else 0.0,
            "max_cos": max_cos,
            "max_qdrant_score": max_qdrant_score,
            "max_overlap_ratio": max_overlap_ratio,
            "qdrant_hits": float(len(qdrant_ranks)),
            "bm25_hits": float(len(bm25_ranks)),
            "vec_hits": float(len(vec_ranks)),
        }

        # 3. Fusión Reciprocal Rank Fusion (RRF, k=60) + Inclusión garantizada de entidades estructuradas + Entity Boost
        rrf_k = 60.0
        candidate_indices = (
            set(list(bm25_ranks.keys())[:40])
            | set(list(vec_ranks.keys())[:40])
            | set(list(qdrant_ranks.keys())[:40])
        )
        # Garantizar que documentos estructurados directamente aludidos por los filtros participen en RRF/MMR
        for idx, doc in enumerate(self.documents):
            if active_filters.get("ambiente") and doc.category == "finops":
                candidate_indices.add(idx)
            elif (active_filters.get("entidad_objetivo") == "apks" or active_filters.get("todos")) and doc.category == "escaneos":
                candidate_indices.add(idx)
            elif active_filters.get("sector") and doc.category == "ods":
                candidate_indices.add(idx)
            elif (active_filters.get("cwe_id") or active_filters.get("tipo_vulnerabilidad")) and doc.category in ("hallazgos", "normativa"):
                candidate_indices.add(idx)

        if not candidate_indices:
            return [(d, 0.01) for d in self.documents[:top_k]]

        doc_channels: Dict[str, str] = {}
        fused: List[Tuple[int, float]] = []
        for idx in candidate_indices:
            rrf = 0.0
            in_bm25 = idx in bm25_ranks
            in_qdrant = idx in qdrant_ranks
            in_vec = idx in vec_ranks
            if in_bm25:
                rrf += 1.0 / (rrf_k + bm25_ranks[idx])
            if in_qdrant:
                rrf += 1.15 / (rrf_k + qdrant_ranks[idx])
            if in_vec:
                weight_local = 0.45 if qdrant_ranks else 0.9
                rrf += weight_local / (rrf_k + vec_ranks[idx])

            if in_qdrant and in_bm25:
                doc_channels[self.documents[idx].doc_id] = "qdrant+bm25"
            elif in_qdrant:
                doc_channels[self.documents[idx].doc_id] = "qdrant_vectorial"
            elif in_bm25 and in_vec:
                doc_channels[self.documents[idx].doc_id] = "bm25+vector_local"
            elif in_bm25:
                doc_channels[self.documents[idx].doc_id] = "bm25_lexico"
            else:
                doc_channels[self.documents[idx].doc_id] = "vector_local"

            boost = self._compute_entity_boost(self.documents[idx], q_norm, active_filters)
            combined = rrf * 100.0 + boost
            fused.append((idx, combined))

        self._last_doc_channels = doc_channels
        fused.sort(key=lambda item: item[1], reverse=True)
        pool = fused[: max(top_k * 3, 15)]

        # 4. Reranking MMR para diversidad
        return self._rerank_mmr(pool, top_k=top_k, lambda_mult=0.72)

    @staticmethod
    def _extract_limit_and_entity(q_norm: str) -> Tuple[Optional[int], Optional[str]]:
        """
        Extrae límites flexibles (`5 apk`, `top 3`, `últimas 5 apps`, `cinco apks`, `4 hallazgos`)
        y la entidad objetivo (`apks`, `hallazgos`, `agente`, `reportes`).
        """
        # Reemplazar palabras numéricas en español seguidas o precedidas por sustantivos clave
        q_work = q_norm
        for word, val in _SPANISH_NUMBER_WORDS.items():
            q_work = re.sub(
                rf"\b(de|las|los|top|ultimas|ultimos|primeras|primeros|dame|muestra|ver|con)\s+{word}\b",
                rf"\1 {val}",
                q_work,
            )
            q_work = re.sub(
                rf"\b{word}\s+(apk|apks|app|apps|aplicacion|aplicaciones|auditoria|auditorias|escaneo|escaneos|hallazgo|hallazgos|vulnerabilidad|vulnerabilidades)\b",
                rf"{val} \1",
                q_work,
            )

        # Ignorar números que claramente son años, normativas, CWE o rangos de días
        q_clean_nums = re.sub(r"\b(202[0-9]|504|2030|cwe-\d+|fintech-0\d|rpt-0\d|ods\s*\d+|ultimos\s+\d+\s+dias|ultimo\s+\d+\s+dias|dia\s+\d+)\b", " ", q_work)

        limit_val: Optional[int] = None
        entity: Optional[str] = None

        # Patrón 1: número + entidad (ej. "5 apk", "3 aplicaciones", "5 hallazgos")
        m_num_ent = re.search(
            r"\b(\d{1,2})\s+(?:ultimas?\s+|primeras?\s+|mejores?\s+|peores?\s+|nuevas?\s+)?"
            r"(apks?|apps?|aplicaciones?|auditorias?|escaneos?|hallazgos?|vulnerabilidades?|fallos?|reportes?\s+del\s+agente)\b",
            q_clean_nums,
        )
        if m_num_ent:
            num = int(m_num_ent.group(1))
            noun = m_num_ent.group(2)
            if 1 <= num <= 50:
                limit_val = num
                if any(k in noun for k in ("apk", "app", "aplicacion", "auditoria", "escaneo")):
                    entity = "apks"
                elif "agente" in noun:
                    entity = "agente"
                else:
                    entity = "hallazgos"

        # Patrón 2: "top 5 ...", "ultimas 5 ...", "las 5 mas riesgosas"
        if limit_val is None:
            m_top = re.search(
                r"\b(top|ultimas?|ultimos?|primeras?|primeros?|las|los|peores?|mejores?)\s+(\d{1,2})\b",
                q_clean_nums,
            )
            if m_top:
                num = int(m_top.group(2))
                if 1 <= num <= 50:
                    limit_val = num

        # Determinar entidad si todavía es None
        if entity is None:
            if re.search(r"\b(apks?|apps?|aplicaciones?|auditorias?|escaneos?)\b", q_norm):
                entity = "apks"
            elif re.search(r"\b(hallazgos?|vulnerabilidades?|fallos?|brechas?|cwe-\d+)\b", q_norm):
                entity = "hallazgos"
            elif re.search(r"\b(agente\s+movil|dispositivos?|escaneo\s+manual)\b", q_norm):
                entity = "agente"

        return limit_val, entity

    @staticmethod
    def _extract_ordering(q_norm: str) -> Optional[str]:
        if any(k in q_norm for k in ("mas riesgos", "mayor riesgo", "mas critic", "mas peligros", "mas vulnerabl", "peor", "peores", "mayor ale", "mas grave")):
            return "mayor_riesgo"
        if any(k in q_norm for k in ("mas segur", "mejor score", "mejores", "menos riesgos", "menor riesgo", "mas limpia", "mejor calificacion")):
            return "mas_seguras"
        if any(k in q_norm for k in ("mayor rosi", "mas rentabl", "mejor rosi", "mayor ahorro", "mayor retorno")):
            return "mayor_rosi"
        if any(k in q_norm for k in ("mas hallazgos", "mayor cantidad de hallazgos", "mas fallos", "mas errores")):
            return "mas_hallazgos"
        if any(k in q_norm for k in ("mayor cvss", "cvss mas alto", "severidad mas alta")):
            return "mayor_cvss"
        if any(k in q_norm for k in ("por hora", "eficiencia devsecops", "soles evitados", "rapido de corregir")):
            return "eficiencia_devsecops"
        if any(k in q_norm for k in ("mas antigu", "primeras", "primeros", "iniciales")):
            return "antiguas"
        if any(k in q_norm for k in ("mas recient", "ultimas", "ultimos", "recientes", "nuevas")):
            return "recientes"
        return None

    def _extract_query_filters(self, query: str) -> Dict[str, Any]:
        """
        Extrae filtros flexibles (cantidad/top-N, orden, múltiples APKs, estado SBS/MASVS,
        tipo de vulnerabilidad, Año, Mes, Día, períodos relativos, Sector, Ambiente, Severidad, CWE, PDF).
        """
        q_norm = _normalize_text(query)
        filtros: Dict[str, Any] = {}

        # Períodos relativos
        if any(k in q_norm for k in ("ultimo mes", "mes pasado", "este mes", "ultimos 30 dias", "ultimo 30 dias", "ultimos mes")):
            filtros["periodo_relativo"] = "ultimo_mes"
        elif any(k in q_norm for k in ("ultima semana", "ultimos 7 dias", "esta semana", "semana pasada")):
            filtros["periodo_relativo"] = "ultima_semana"
        elif any(k in q_norm for k in ("ultimo trimestre", "ultimos 3 meses", "ultimos 90 dias")):
            filtros["periodo_relativo"] = "ultimo_trimestre"
        elif any(k in q_norm for k in ("ultimo anio", "ultimo ano", "este anio", "este ano")):
            filtros["periodo_relativo"] = "ultimo_anio"

        # Solicitud de PDF / reporte
        if any(k in q_norm for k in ("pdf", "descarg", "export", "informe", "reporte", "estadistica", "resumen")):
            filtros["solicita_pdf"] = True

        # Cantidad / límite (ej. "5 apk", "top 3") y entidad objetivo
        limite, entidad = self._extract_limit_and_entity(q_norm)
        if limite is not None:
            filtros["limite"] = limite
        if entidad is not None:
            filtros["entidad_objetivo"] = entidad

        # Ordenamiento / criterio de ranking
        orden = self._extract_ordering(q_norm)
        if orden:
            filtros["orden"] = orden

        # Desglose individual vs consolidado / solicitud de TODOS los APKs / Tabla completa de todo
        asks_all_apks = bool(
            re.search(
                r"\b(tod[oa]s?\s+l[oa]s?\s+(apks?|apps?|aplicaciones?|escaneos?|auditorias?|hallazgos?|vulnerabilidades?)|"
                r"tabla\s+(completa\s+)?de\s+todo|tabla\s+completa|informe\s+completo|reporte\s+completo|"
                r"todo\s+el\s+portafolio|toda\s+la\s+base|todos\s+los\s+datos|genera\s+una\s+tabla\s+de\s+todo)\b",
                q_norm,
            )
        )
        if asks_all_apks:
            filtros["todos"] = True
            filtros["solicita_tabla_completa"] = True
            # Si pidió "todas las APKs" sin número específico, asegurar que no quede un límite accidental
            if not re.search(r"\b(top\s+\d+|\d+\s+apks?)\b", q_norm):
                filtros.pop("limite", None)

        if any(
            k in q_norm
            for k in (
                "resumen dashboard", "resumen dasboard", "dashboard resumen", "dasboard resumen",
                "dashboard ejecutivo", "panel ejecutivo", "resumen visual", "resumen del dashboard",
                "dame un dashboard", "hazme un dashboard", "genera un dashboard",
            )
        ):
            filtros["solicita_dashboard_resumen"] = True

        if any(k in q_norm for k in ("tabla", "tablas", "matriz", "cuadro comparativo")):
            filtros["solicita_tabla"] = True

        # Filtro de origen de datos (Supabase Live vs DWH Histórico)
        if any(
            k in q_norm
            for k in (
                "solo supabase", "solo bd", "solo reales", "escaneos reales",
                "apks reales", "directo de supabase", "en la base de datos real",
            )
        ):
            filtros["origen_datos"] = "supabase_live"
        elif any(k in q_norm for k in ("solo historico", "solo dwh", "datos historicos semilla")):
            filtros["origen_datos"] = "dwh_historico"

        if (
            limite is not None
            or asks_all_apks
            or any(k in q_norm for k in ("individual", "por apk", "cada apk", "por app", "cada app", "desglos", "detallad", "una por una"))
        ):
            filtros["detalle_individual"] = True

        # Umbrales numéricos avanzados (preguntas complejas con operadores)
        m_score_lt = re.search(r"score\s*(?:menor\s*(?:a|que|o\s*igual\s*a)|por\s+debajo\s+de|<=|<)\s*(\d+(?:\.\d+)?)", q_norm)
        if m_score_lt:
            filtros["max_score"] = float(m_score_lt.group(1))
        m_score_gt = re.search(r"score\s*(?:mayor\s*(?:a|que|o\s*igual\s*a)|superior\s*a|>=|>)\s*(\d+(?:\.\d+)?)", q_norm)
        if m_score_gt:
            filtros["min_score"] = float(m_score_gt.group(1))

        m_cvss_gt = re.search(r"cvss\s*(?:mayor\s*(?:a|que|o\s*igual\s*a)|superior\s*a|>=|>)\s*(\d+(?:\.\d+)?)", q_norm)
        if m_cvss_gt:
            filtros["min_cvss"] = float(m_cvss_gt.group(1))
        m_cvss_lt = re.search(r"cvss\s*(?:menor\s*(?:a|que|o\s*igual\s*a)|<=|<)\s*(\d+(?:\.\d+)?)", q_norm)
        if m_cvss_lt:
            filtros["max_cvss"] = float(m_cvss_lt.group(1))

        m_ale_gt = re.search(r"(?:ale|riesgo)\s*(?:p50\s*)?(?:mayor\s*(?:a|que|o\s*igual\s*a)|superior\s*a|>=|>)\s*(?:s/\.?\s*)?(\d{1,3}(?:[\s,._]\d{3})+|\d+(?:\.\d+)?)", q_norm)
        if m_ale_gt:
            raw_num = re.sub(r"[\s,_]", "", m_ale_gt.group(1))
            if raw_num.count(".") == 1 and len(raw_num.split(".")[1]) == 3:
                raw_num = raw_num.replace(".", "")
            if raw_num:
                filtros["min_ale"] = float(raw_num)

        m_hall_gt = re.search(r"(?:mas\s+de|al\s+menos|mayor\s+a|>=|>)\s*(\d{1,2})\s+(?:hallazgos?|vulnerabilidades?)", q_norm)
        if m_hall_gt:
            val_h = int(m_hall_gt.group(1))
            filtros["min_hallazgos"] = val_h + 1 if "mas de" in m_hall_gt.group(0) else val_h
        if any(k in q_norm for k in ("sin hallazgos", "0 hallazgos", "cero hallazgos", "apps limpias", "apks limpias")):
            filtros["max_hallazgos"] = 0

        m_rosi_gt = re.search(r"rosi\s*(?:mayor\s*(?:a|que|o\s*igual\s*a)|superior\s*a|>=|>)\s*(\d+(?:\.\d+)?)", q_norm)
        if m_rosi_gt:
            filtros["min_rosi"] = float(m_rosi_gt.group(1))

        # Negaciones ("sin críticos", "que no sean de almacenamiento", "excepto ...")
        if any(k in q_norm for k in ("sin criticos", "sin criticas", "sin vulnerabilidades criticas", "que no tengan criticos", "que no tengan criticas")):
            filtros["sin_criticos"] = True
        m_excl_sev = re.search(r"(?:que\s+no\s+sean|excepto|excluyendo|sin)\s+(criticos?|criticas?|altos?|altas?|medios?|medias?|bajos?|bajas?)\b", q_norm)
        if m_excl_sev and not filtros.get("sin_criticos"):
            sev_ex = _SEVERIDAD_ALIASES.get(m_excl_sev.group(1))
            if sev_ex:
                filtros["excluir_severidad"] = sev_ex

        for ftype, aliases in _FINDING_TYPE_ALIASES.items():
            if any(
                re.search(rf"(?:sin|excepto|excluyendo|que\s+no\s+(?:sean|tengan)(?:\s+de)?)\s+{re.escape(al)}", q_norm)
                for al in aliases
            ):
                filtros["excluir_tipo_vulnerabilidad"] = ftype
                break

        # Optimización What-If de presupuesto (S/.) u horas de ingeniería
        num_tok = r"(\d{1,3}(?:[\s,._]\d{3})+|\d+(?:\.\d+)?)"
        m_budget = re.search(
            rf"(?:presupuesto\s*(?:de\s*)?|con\s+(?:un\s+)?(?:monto|presupuesto)\s*(?:de\s*)?|tengo\s+)(?:s/\.?\s*|pen\s*)?{num_tok}\s*(?:soles|pen|s/\.)?",
            q_norm,
        )
        if not m_budget:
            m_budget = re.search(rf"(?:s/\.?\s*){num_tok}\s*(?:soles|pen)?\s*(?:de\s+presupuesto|para\s+remediar|para\s+corregir)", q_norm)
        if not m_budget:
            m_budget = re.search(rf"\b{num_tok}\s+soles\b", q_norm)
        if m_budget:
            raw_b = re.sub(r"[\s,_]", "", m_budget.group(1))
            # Si tiene punto como separador de miles (ej. 10.000) vs decimal
            if raw_b.count(".") == 1 and len(raw_b.split(".")[1]) == 3:
                raw_b = raw_b.replace(".", "")
            try:
                b_val = float(raw_b)
                if b_val >= 100.0:
                    filtros["presupuesto_pen"] = b_val
            except ValueError:
                pass

        m_hours = re.search(
            r"(?:con\s+|maximo\s+|limite\s+de\s+|tengo\s+|en\s+)(\d+(?:\.\d+)?)\s+horas?\b",
            q_norm,
        )
        if m_hours and any(k in q_norm for k in ("corregir", "remediar", "mitigar", "presupuesto", "prioriz", "ingenieria", "devsecops", "optimiz")):
            try:
                h_val = float(m_hours.group(1))
                if 1.0 <= h_val <= 2000.0:
                    filtros["max_horas"] = h_val
            except ValueError:
                pass

        # Agregaciones SQL GROUP BY & preguntas estadísticas complejas
        group_patterns = [
            ("sector", (r"por\s+sector", r"agrup\w*\s+por\s+sector", r"cada\s+sector")),
            ("anio", (r"por\s+an[io]o?", r"agrup\w*\s+por\s+an[io]o?", r"an[io]o?\s+a\s+an[io]o?", r"interanual")),
            ("severidad", (r"por\s+severidad", r"agrup\w*\s+por\s+severidad", r"distribucion\s+de\s+severidad", r"porcentaje\s+de\s+hallazgos\s+criticos")),
            ("masvs", (r"por\s+(?:categoria\s+)?(?:owasp\s+)?masvs", r"agrup\w*\s+por\s+masvs", r"por\s+categoria\s+owasp")),
            ("cwe", (r"por\s+cwe", r"cwe\s+mas\s+frecuente", r"cwe\s+mas\s+comun", r"top\s+cwe", r"cwes?\s+mas\s+frecuentes")),
            ("tipo", (r"vulnerabilidad(?:es)?\s+mas\s+(?:frecuente|comun|repetid)", r"fallo\s+mas\s+comun", r"por\s+tipo\s+de\s+vulnerabilidad")),
            ("regla_sbs", (r"por\s+regla\s+sbs", r"regla\s+sbs\s+mas\s+infringida", r"por\s+regla\s+fintech")),
            ("dictamen_sbs", (r"por\s+dictamen", r"aprobadas\s+vs\s+rechazadas", r"aprobadas\s+y\s+bloqueadas")),
            ("origen_datos", (r"por\s+origen", r"supabase\s+vs\s+dwh", r"reales\s+vs\s+historicos")),
        ]
        for dim_name, pats in group_patterns:
            if any(re.search(p, q_norm) for p in pats):
                filtros["agrupar_por"] = dim_name
                break

        if (
            ("masvs" in q_norm and "sbs" in q_norm and any(k in q_norm for k in ("pero", "cruce", "vs", "bloquead", "incumplen", "cumplen")))
        ):
            filtros["cruce_sbs_masvs"] = True

        if any(
            k in q_norm
            for k in (
                "promedio", "media de", "minimo y maximo", "porcentaje de", "mas frecuente",
                "mas comun", "cuantas apks", "cuantos hallazgos", "distribucion por", "agrupa por",
            )
        ):
            filtros["solicita_estadisticas_sql"] = True

        # Reporte BI específico (RPT-01..RPT-07 o "reporte 1".."reporte 7")
        rpt_match = re.search(r"\b(?:rpt-?0?([1-7])|reporte\s+([1-7]))\b", q_norm)
        if rpt_match:
            r_num = int(rpt_match.group(1) or rpt_match.group(2))
            filtros["reporte_id"] = f"RPT-0{r_num}"

        # Años (puede haber múltiples para comparativa: "2024 vs 2026")
        years_found = sorted({int(y) for y in re.findall(r"\b(2024|2025|2026)\b", q_norm)})
        if len(years_found) == 1:
            filtros["anio"] = years_found[0]
        elif len(years_found) > 1:
            filtros["anios_comparar"] = years_found

        for mes_nombre, mes_num in _MESES_MAP.items():
            if re.search(rf"\b{mes_nombre}\b", q_norm):
                filtros["mes"] = mes_num
                break

        day_match = re.search(r"\bdia\s+(\d{1,2})\b", q_norm)
        if day_match:
            day_val = int(day_match.group(1))
            if 1 <= day_val <= 31:
                filtros["dia"] = day_val

        # Sectores (uno o varios) — usar límites de palabra para evitar falsos positivos en nombres de APK (ej. BancaMovil)
        sectores_found: List[str] = []
        if re.search(r"\b(salud|mhealth)\b|ods\s*3\b", q_norm):
            sectores_found.append("Salud")
        if re.search(r"\b(educacion|edtech)\b|ods\s*4\b", q_norm):
            sectores_found.append("Educacion")
        if re.search(r"\b(fintech|banca)\b|ods\s*8\b", q_norm):
            sectores_found.append("Fintech")
        if len(sectores_found) == 1:
            filtros["sector"] = sectores_found[0]
        elif len(sectores_found) > 1:
            filtros["sectores_comparar"] = sectores_found

        # Ambientes IaC
        ambientes_found: List[str] = []
        if re.search(r"\bdev\b|desarrollo", q_norm):
            ambientes_found.append("dev")
        if re.search(r"\bstaging\b|pre-?produccion", q_norm):
            ambientes_found.append("staging")
        if re.search(r"\bprod\b|produccion", q_norm):
            ambientes_found.append("prod")
        if len(ambientes_found) == 1:
            filtros["ambiente"] = ambientes_found[0]
        elif len(ambientes_found) > 1:
            filtros["ambientes_comparar"] = ambientes_found

        # Estado SBS y MASVS
        if any(k in q_norm for k in ("bloquead", "rechazad", "no cumple sbs", "no cumplen sbs", "no apta", "no aptas", "reprobad")):
            filtros["estado_sbs"] = "bloqueado"
        elif any(k in q_norm for k in ("aprobad", "apta para produccion", "aptas para produccion", "pase a produccion exitoso", "certificad")):
            filtros["estado_sbs"] = "aprobado"

        if any(k in q_norm for k in ("brecha masvs", "no cumple masvs", "no cumplen masvs", "incumplen masvs")):
            filtros["estado_masvs"] = "brecha"
        elif any(k in q_norm for k in ("cumple masvs", "cumplen masvs")):
            filtros["estado_masvs"] = "cumple"

        # Severidad
        for tok, sev_std in _SEVERIDAD_ALIASES.items():
            if re.search(rf"\b{tok}\b", q_norm):
                filtros["severidad"] = sev_std
                break

        # CWE
        cwe_match = re.search(r"\b(cwe-\d+)\b", q_norm)
        if cwe_match:
            filtros["cwe_id"] = cwe_match.group(1).upper()

        # Tipo de vulnerabilidad (solo si no fue negado explícitamente)
        for ftype, aliases in _FINDING_TYPE_ALIASES.items():
            if filtros.get("excluir_tipo_vulnerabilidad") == ftype:
                continue
            if any(alias in q_norm for alias in aliases):
                filtros["tipo_vulnerabilidad"] = ftype
                break

        # Coincidencia dinámica de UNA O MÚLTIPLES aplicaciones APK indexadas (incluyendo versiones exactas ej. v2.1.0 vs v4.2.1)
        matched_exact: List[str] = []
        matched_families: Dict[str, List[str]] = {}
        mentioned_versions = re.findall(r"\bv?(\d+\.\d+(?:\.\d+)?)\b", q_norm)

        for app in self._known_apps:
            fname = app["file_name"]
            fname_norm = _normalize_text(fname)
            fname_no_ext = fname_norm.replace(".apk", "")
            alias = app["alias"]
            if fname_norm and (fname_norm in q_norm or (len(fname_no_ext) >= 6 and fname_no_ext in q_norm)):
                if fname not in matched_exact:
                    matched_exact.append(fname)
            elif len(alias) >= 5:
                short_tokens = [t for t in re.split(r"[^a-z0-9]+", alias) if len(t) >= 5]
                if any(st_tok in q_norm for st_tok in short_tokens):
                    # Si el usuario especificó versiones (ej. "BancaMovilPeru v2.1.0 y v4.2.1"), priorizar esas versiones exactas
                    if mentioned_versions and any(ver in fname_norm for ver in mentioned_versions):
                        if fname not in matched_exact:
                            matched_exact.append(fname)
                    else:
                        matched_families.setdefault(alias, []).append(fname)

        if matched_exact:
            filtros["aplicaciones"] = matched_exact
            filtros["aplicacion"] = matched_exact[0]
        elif matched_families:
            # Si menciona varias familias (ej. BancaMovil y BilleteraDigital), tomar la versión más reciente de cada una
            if len(matched_families) > 1:
                selected_multi: List[str] = []
                for fnames in matched_families.values():
                    selected_multi.append(sorted(fnames)[-1])
                filtros["aplicaciones"] = selected_multi
                filtros["aplicacion"] = selected_multi[0]
            else:
                only_alias, fnames = next(iter(matched_families.items()))
                # Si pregunta por evolución/versiones/historial/comparación de esa app, conservar TODAS sus versiones
                if any(k in q_norm for k in ("version", "versiones", "evolucion", "historial", "todas", "todos", "compar", "solucion", "anterior", "nueva")):
                    filtros["aplicaciones"] = sorted(fnames)
                    filtros["aplicacion"] = sorted(fnames)[-1]
                else:
                    best_fname = sorted(fnames)[-1]
                    filtros["aplicacion"] = best_fname
                    filtros["aplicaciones"] = [best_fname]

        return filtros

    def _detect_intents(self, query: str, filtros: Optional[Dict[str, Any]] = None) -> List[str]:
        """Detecta una o múltiples intenciones presentes en la pregunta del usuario de forma flexible."""
        q = _normalize_text(query)
        f = filtros if filtros is not None else self._extract_query_filters(query)
        intents: List[str] = []

        is_compare = (
            any(k in q for k in ("compara", "comparativa", "comparar", " vs ", "versus", "diferencia entre", "frente a", "que se soluciono", "se solucionaron", "regresiones entre"))
            or len(f.get("aplicaciones") or []) >= 2
            or len(f.get("anios_comparar") or []) >= 2
            or len(f.get("sectores_comparar") or []) >= 2
            or len(f.get("ambientes_comparar") or []) >= 2
        )

        # Detección de intención explícita de reporte/ranking/listado flexible o completo de APKs
        asks_apk_report = (
            bool(f.get("todos"))
            or bool(f.get("solicita_tabla_completa"))
            or (f.get("limite") is not None and f.get("entidad_objetivo") != "hallazgos")
            or (
                re.search(r"\b(apks?|apps?|aplicaciones?|escaneos?|portafolio)\b", q) is not None
                and any(
                    k in q
                    for k in (
                        "reporte", "informe", "resumen", "lista", "listar", "muestra", "dame",
                        "tabla", "tablas", "cuales", "que apps", "que apks", "que aplicaciones",
                        "cuantas", "top", "mas riesgos", "mas segur", "mas critic", "peores",
                        "mejores", "bloquead", "aprobad", "individual", "desglos", "detallad",
                        "cada apk", "todos", "todas", "score", "hallazgos", "reales",
                    )
                )
            )
            or f.get("estado_sbs") is not None
            or f.get("estado_masvs") is not None
            or f.get("origen_datos") is not None
            or f.get("max_score") is not None
            or f.get("min_score") is not None
            or f.get("min_hallazgos") is not None
            or f.get("max_hallazgos") is not None
        )

        asks_budget_opt = (f.get("presupuesto_pen") is not None or f.get("max_horas") is not None)
        asks_sql_analytics = (
            f.get("agrupar_por") is not None
            or bool(f.get("cruce_sbs_masvs"))
            or (
                bool(f.get("solicita_estadisticas_sql"))
                and not is_compare
                and not asks_budget_opt
            )
        )
        asks_dashboard_summary = bool(f.get("solicita_dashboard_resumen"))

        # Mantener prioridad de dominios especializados (compatibilidad 100% con benchmark)
        q_sin_qdrant_cloud = re.sub(r"\bqdrant\s+cloud\b", "qdrant", q)
        if any(k in q_sin_qdrant_cloud for k in ("costo", "infracost", "terraform", "opentofu", "finops", "azure", "nube", "cloud", "tco")):
            intents.append("finops_costos")
        if any(k in q for k in ("ods", "sostenibilidad", "agenda 2030", "masvs l1", "map_categoria_ods")):
            intents.append("sostenibilidad_ods")
        if any(k in q for k in ("sbs", "504", "pci", "bloqueante", "dictamen", "regla", "fintech-0")):
            intents.append("cumplimiento_sbs")
        if re.search(r"\b(rosi|roi|retorno|inversion|presupuesto|ahorro)\b", q):
            intents.append("financiero_rosi")
        if re.search(r"\b(ale|sle|fair|p90|p50|p10|perdida|perdidas)\b|monte\s*carlo", q):
            intents.append("riesgo_fair")
        if any(k in q for k in ("etl", "lakehouse", "medallion", "bronze", "silver", "gold", "dwh", "estrella", "snapshot")):
            intents.append("etl_lakehouse")
        if any(k in q for k in ("qdrant", "vectorial", "base vectorial", "embeddings", "coleccion vectorial")):
            intents.append("vector_qdrant")
        if any(k in q for k in ("remediar", "remediacion", "mitigar", "mitigacion", "corregir", "arreglar", "solucionar", "recomendacion", "que corregir", "prioriz", "plan de accion", "backlog", "horas de ingenieria", "devsecops")):
            intents.append("remediacion_priorizada")
        if any(k in q for k in ("agente movil", "dispositivo", "dispositivos", "escaneo manual", "reportes del agente", "puertos abiertos")):
            intents.append("agente_dispositivos")

        if is_compare:
            intents.insert(0, "comparativa")

        if asks_budget_opt:
            intents.insert(0, "optimizacion_presupuesto")

        if asks_sql_analytics:
            if not is_compare and "finops_costos" not in intents and "sostenibilidad_ods" not in intents:
                intents.insert(0, "analitica_agregada")
            else:
                intents.append("analitica_agregada")

        # Si el usuario pide explícitamente un reporte de N APKs o de TODAS las APKs / tabla completa, darle prioridad
        if asks_apk_report:
            if (f.get("todos") or f.get("solicita_tabla_completa") or f.get("limite") is not None) and not is_compare and not asks_budget_opt:
                intents.insert(0, "reporte_apks")
            elif not any(x in intents for x in ("cumplimiento_sbs", "sostenibilidad_ods", "finops_costos", "analitica_agregada", "optimizacion_presupuesto", "comparativa")):
                intents.insert(0, "reporte_apks")
            else:
                intents.append("reporte_apks")

        if asks_dashboard_summary and not any(x in intents for x in ("finops_costos", "cumplimiento_sbs", "sostenibilidad_ods", "comparativa", "optimizacion_presupuesto")):
            if "reporte_apks" not in intents:
                intents.insert(0, "resumen_dashboard")
            else:
                intents.append("resumen_dashboard")

        if any(k in q for k in ("manual", "arquitectura", "mcp", "endpoint", "como funciona", "como usar", "que es ", "explica")):
            intents.append("documentacion_tecnica")

        if (
            any(
                k in q
                for k in (
                    "reporte", "estadistica", "pdf", "filtro", "anio", "mes", "dia",
                    "tendencia", "ultimo mes", "ultima semana", "ultimo trimestre",
                    "2024", "2025", "2026", "rpt-0",
                )
            )
            or re.search(r"\b(ano|anos|anios)\b", q)
        ):
            if "reporte_apks" not in intents:
                intents.append("reportes_temporales")

        if (
            any(
                k in q
                for k in (
                    "score", "metrica", "calificacion", "postura", "cvss", "wri",
                    "critico", "criticos", "criticas", "alto", "altos", "hallazgo",
                    "hallazgos", "vulnerabilidad", "vulnerabilidades", "cwe-",
                )
            )
            or f.get("tipo_vulnerabilidad") is not None
        ):
            intents.append("metricas_seguridad")

        # Quitar duplicados manteniendo orden
        deduped: List[str] = []
        for it in intents:
            if it not in deduped:
                deduped.append(it)

        if not deduped:
            deduped.append("consulta_general")
        return deduped

    @staticmethod
    def _detect_intent(query: str) -> str:
        # Método estático conservado por compatibilidad con llamadas externas
        svc = RagAssistantService.__new__(RagAssistantService)
        svc._known_apps = []
        return svc._detect_intents(query)[0]

    def _contextualize_with_history(
        self,
        question: str,
        history: Optional[List[Dict[str, Any]]],
    ) -> Tuple[str, Dict[str, Any], Optional[str]]:
        """
        Resuelve consultas de seguimiento (multi-turno) heredando contexto de turnos previos.
        Retorna (query_para_retrieval, filtros_combinados, query_reescrita_o_None).
        """
        current_filters = self._extract_query_filters(question)
        if not history:
            return question, current_filters, None

        q_norm = _normalize_text(question)
        is_followup = len(q_norm.split()) <= 8 or any(marker in q_norm for marker in _FOLLOWUP_MARKERS)
        if not is_followup:
            return question, current_filters, None

        prev_user_msgs = [
            str(m.get("content", "")).strip()
            for m in history
            if m.get("role") == "user" and str(m.get("content", "")).strip()
        ]
        if not prev_user_msgs:
            return question, current_filters, None

        last_user_q = prev_user_msgs[-1]
        if _normalize_text(last_user_q) == q_norm and len(prev_user_msgs) >= 2:
            last_user_q = prev_user_msgs[-2]

        prev_filters = self._extract_query_filters(last_user_q)
        merged_filters = dict(prev_filters)
        merged_filters.update(current_filters)

        rewritten = f"{last_user_q} — seguimiento: {question}"
        return rewritten, merged_filters, rewritten

    @staticmethod
    def _extract_relevant_sentences(
        query: str,
        retrieved: List[Tuple[RagDocument, float]],
        max_sentences: int = 4,
    ) -> List[str]:
        """Selecciona las oraciones más relevantes de los fragmentos recuperados con cita [doc_id]."""
        q_tokens = set(_tokenize(query, expand_synonyms=True))
        scored_sents: List[Tuple[float, str]] = []
        seen: set[str] = set()

        for doc, doc_score in retrieved:
            raw_sents = re.split(r"(?<=[.!?])\s+|\n+", doc.content)
            for sent in raw_sents:
                s_clean = re.sub(r"\s+", " ", sent).strip(" -*#")
                if len(s_clean) < 28:
                    continue
                s_key = _normalize_text(s_clean)[:80]
                if s_key in seen:
                    continue
                seen.add(s_key)
                s_toks = set(_tokenize(s_clean))
                overlap = len(q_tokens & s_toks)
                sent_score = overlap * 1.5 + doc_score * 0.25
                if overlap > 0 or len(scored_sents) < 2:
                    scored_sents.append((sent_score, f"[{doc.doc_id}] **{doc.title}**: {s_clean[:240]}"))

        scored_sents.sort(key=lambda x: x[0], reverse=True)
        return [item[1] for item in scored_sents[:max_sentences]]

    @staticmethod
    def _score_scan(scan: Dict[str, Any], hallazgos_del_scan: List[Dict[str, Any]]) -> float:
        return SecurityMetricsService.calculate_findings_metrics(hallazgos_del_scan)["security_score"]

    @classmethod
    def _filter_and_sort_scans_and_findings(
        cls,
        escaneos: List[Dict[str, Any]],
        hallazgos: List[Dict[str, Any]],
        filtros: Dict[str, Any],
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """
        Aplica filtros flexibles (múltiples APKs, estado SBS/MASVS, severidad, CWE, tipo de vulnerabilidad,
        criterio de ordenamiento y límite N) manteniendo coherencia exacta entre escaneos y hallazgos.
        """
        scans_f = [dict(s) for s in escaneos]
        findings_f = [dict(h) for h in hallazgos]

        # 0. Filtro de origen de datos (Supabase Live vs DWH Histórico)
        if filtros.get("origen_datos"):
            orig_t = str(filtros["origen_datos"])
            scans_f = [s for s in scans_f if str(s.get("origen_datos", "dwh_historico")) == orig_t]
            findings_f = [h for h in findings_f if str(h.get("origen_datos", "dwh_historico")) == orig_t]

        # 1. Filtro por múltiples aplicaciones explícitas
        apps_multi = filtros.get("aplicaciones") or []
        if apps_multi:
            apps_set = set(apps_multi)
            scans_f = [s for s in scans_f if s.get("file_name") in apps_set]
            findings_f = [h for h in findings_f if h.get("file_name") in apps_set]

        # 2. Filtro por años múltiples (ej. comparativa 2024 vs 2026)
        anios_cmp = filtros.get("anios_comparar") or []
        if anios_cmp:
            anios_set = {int(a) for a in anios_cmp}
            scans_f = [s for s in scans_f if int(s.get("anio", 0)) in anios_set]
            findings_f = [h for h in findings_f if int(h.get("anio", 0)) in anios_set]

        # 3. Filtro por sectores múltiples
        sectores_cmp = filtros.get("sectores_comparar") or []
        if sectores_cmp:
            sec_set = set(sectores_cmp)
            scans_f = [s for s in scans_f if s.get("sector") in sec_set]
            findings_f = [h for h in findings_f if h.get("sector") in sec_set]

        # 4. Estado SBS / MASVS y umbrales a nivel de escaneo
        if filtros.get("estado_sbs") == "bloqueado":
            scans_f = [s for s in scans_f if not s.get("cumple_produccion_sbs")]
        elif filtros.get("estado_sbs") == "aprobado":
            scans_f = [s for s in scans_f if s.get("cumple_produccion_sbs")]

        if filtros.get("estado_masvs") == "brecha":
            scans_f = [s for s in scans_f if not s.get("cumple_masvs_l1")]
        elif filtros.get("estado_masvs") == "cumple":
            scans_f = [s for s in scans_f if s.get("cumple_masvs_l1")]

        if filtros.get("min_score") is not None:
            scans_f = [s for s in scans_f if float(s.get("security_score", 0.0)) >= float(filtros["min_score"])]
        if filtros.get("max_score") is not None:
            scans_f = [s for s in scans_f if float(s.get("security_score", 100.0)) <= float(filtros["max_score"])]
        if filtros.get("min_hallazgos") is not None:
            scans_f = [s for s in scans_f if int(s.get("total_hallazgos", 0)) >= int(filtros["min_hallazgos"])]
        if filtros.get("max_hallazgos") is not None:
            scans_f = [s for s in scans_f if int(s.get("total_hallazgos", 0)) <= int(filtros["max_hallazgos"])]
        if filtros.get("min_ale") is not None:
            scans_f = [s for s in scans_f if float(s.get("ale_p50_pen", 0.0)) >= float(filtros["min_ale"])]
        if filtros.get("min_rosi") is not None:
            scans_f = [s for s in scans_f if float(s.get("rosi_promedio_pct", 0.0)) >= float(filtros["min_rosi"])]
        if filtros.get("sin_criticos"):
            scans_f = [s for s in scans_f if int(s.get("criticos", 0)) == 0]

        # Alinear hallazgos con scans filtrados hasta ahora
        valid_scan_ids = {str(s.get("scan_id")) for s in scans_f}
        findings_f = [h for h in findings_f if str(h.get("scan_id")) in valid_scan_ids]

        # 5. Filtros a nivel de hallazgo (severidad, exclusiones, CWE, tipo, CVSS)
        has_finding_filter = False
        if filtros.get("severidad"):
            sev_target = _normalize_text(filtros["severidad"])
            findings_f = [h for h in findings_f if _normalize_text(h.get("severidad", "")) == sev_target]
            has_finding_filter = True
        if filtros.get("excluir_severidad"):
            sev_ex = _normalize_text(filtros["excluir_severidad"])
            findings_f = [h for h in findings_f if _normalize_text(h.get("severidad", "")) != sev_ex]
            has_finding_filter = True
        if filtros.get("cwe_id"):
            cwe_target = filtros["cwe_id"].upper()
            findings_f = [h for h in findings_f if str(h.get("cwe_id", "")).upper() == cwe_target]
            has_finding_filter = True
        if filtros.get("tipo_vulnerabilidad"):
            ft_target = filtros["tipo_vulnerabilidad"]
            findings_f = [h for h in findings_f if str(h.get("finding_type", "")) == ft_target]
            has_finding_filter = True
        if filtros.get("excluir_tipo_vulnerabilidad"):
            ft_ex = filtros["excluir_tipo_vulnerabilidad"]
            findings_f = [h for h in findings_f if str(h.get("finding_type", "")) != ft_ex]
            has_finding_filter = True
        if filtros.get("min_cvss") is not None:
            findings_f = [h for h in findings_f if float(h.get("cvss_score", 0.0)) >= float(filtros["min_cvss"])]
            has_finding_filter = True
        if filtros.get("max_cvss") is not None:
            findings_f = [h for h in findings_f if float(h.get("cvss_score", 0.0)) <= float(filtros["max_cvss"])]
            has_finding_filter = True

        if has_finding_filter:
            matching_scan_ids = {str(h.get("scan_id")) for h in findings_f}
            if filtros.get("entidad_objetivo") == "apks" or filtros.get("min_cvss") is not None or filtros.get("severidad") or filtros.get("cwe_id") or filtros.get("tipo_vulnerabilidad"):
                scans_f = [s for s in scans_f if str(s.get("scan_id")) in matching_scan_ids]

        # 6. Calcular security_score individual por scan para ordenamiento preciso
        findings_by_scan: Dict[str, List[Dict[str, Any]]] = {}
        for h in findings_f:
            findings_by_scan.setdefault(str(h.get("scan_id", "")), []).append(h)

        # 7. Ordenamiento de escaneos según criterio solicitado
        orden = filtros.get("orden") or "recientes"
        if orden == "antiguas":
            scans_f.sort(key=lambda s: str(s.get("fecha_iso", "")))
        elif orden == "mayor_riesgo":
            scans_f.sort(key=lambda s: float(s.get("ale_p50_pen", 0.0)), reverse=True)
        elif orden == "mas_seguras":
            scans_f.sort(
                key=lambda s: (
                    cls._score_scan(s, findings_by_scan.get(str(s.get("scan_id", "")), [])),
                    float(s.get("score_sbs_pct", 0.0)),
                ),
                reverse=True,
            )
        elif orden == "mayor_rosi":
            scans_f.sort(key=lambda s: float(s.get("rosi_promedio_pct", 0.0)), reverse=True)
        elif orden == "mas_hallazgos":
            scans_f.sort(key=lambda s: int(s.get("total_hallazgos", 0)), reverse=True)
        elif orden == "mayor_cvss":
            scans_f.sort(
                key=lambda s: max(
                    (float(h.get("cvss_score", 0.0)) for h in findings_by_scan.get(str(s.get("scan_id", "")), [])),
                    default=0.0,
                ),
                reverse=True,
            )
        else:  # recientes
            scans_f.sort(key=lambda s: str(s.get("fecha_iso", "")), reverse=True)

        # 8. Aplicar límite N (ej. "reporte de 5 apk" → exactamente 5 APKs y solo sus hallazgos!)
        limite = filtros.get("limite")
        if limite is not None and int(limite) > 0:
            n = int(limite)
            if filtros.get("entidad_objetivo") == "hallazgos":
                if orden == "mayor_cvss":
                    findings_f.sort(key=lambda h: float(h.get("cvss_score", 0.0)), reverse=True)
                elif orden == "eficiencia_devsecops":
                    findings_f.sort(key=lambda h: float(h.get("soles_evitados_por_hora", 0.0)), reverse=True)
                elif orden == "mayor_rosi":
                    findings_f.sort(key=lambda h: float(h.get("rosi_porcentaje", 0.0)), reverse=True)
                else:
                    findings_f.sort(key=lambda h: float(h.get("ale_p50_pen", 0.0)), reverse=True)
                findings_f = findings_f[:n]
                keep_ids = {str(h.get("scan_id")) for h in findings_f}
                scans_f = [s for s in scans_f if str(s.get("scan_id")) in keep_ids]
            else:
                scans_f = scans_f[:n]
                keep_ids = {str(s.get("scan_id")) for s in scans_f}
                findings_f = [h for h in findings_f if str(h.get("scan_id")) in keep_ids]

        return scans_f, findings_f

    @classmethod
    def _rebuild_filtered_package(
        cls,
        base_paquete: Dict[str, Any],
        escaneos_f: List[Dict[str, Any]],
        hallazgos_f: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Reconstruye KPIs y tablas del paquete OLAP para reflejar exactamente el subconjunto filtrado (ej. 5 APKs)."""
        total_escaneos = len(escaneos_f)
        total_hallazgos = len(hallazgos_f)
        ale_p10 = round(sum(float(r.get("ale_p10_pen", 0.0)) for r in hallazgos_f), 2)
        ale_p50 = round(sum(float(r.get("ale_p50_pen", 0.0)) for r in hallazgos_f), 2)
        ale_p90 = round(sum(float(r.get("ale_p90_pen", 0.0)) for r in hallazgos_f), 2)
        costo_rem = round(sum(float(r.get("costo_remediacion_pen", 0.0)) for r in hallazgos_f), 2)
        perdida_ev = round(sum(float(r.get("perdida_evitada_pen", 0.0)) for r in hallazgos_f), 2)
        horas_tot = round(sum(float(r.get("horas_remediacion", 0.0)) for r in hallazgos_f), 1)
        rosi_pct = round(((perdida_ev - costo_rem) / costo_rem) * 100.0, 1) if costo_rem > 0 else 0.0

        apps_l1 = sum(1 for s in escaneos_f if s.get("cumple_masvs_l1"))
        tasa_l1 = round((apps_l1 / total_escaneos) * 100.0, 1) if total_escaneos > 0 else 0.0
        apps_sbs = sum(1 for s in escaneos_f if s.get("cumple_produccion_sbs"))
        tasa_sbs = round((apps_sbs / total_escaneos) * 100.0, 1) if total_escaneos > 0 else 0.0

        hallazgos_por_scan: Dict[str, List[Dict[str, Any]]] = {}
        for h in hallazgos_f:
            hallazgos_por_scan.setdefault(str(h.get("scan_id", "")), []).append(h)

        # Recalcular cifras exactas por escaneo para que la tabla coincida 100% con los KPIs filtrados
        escaneos_recalc: List[Dict[str, Any]] = []
        scores: List[float] = []
        for s in escaneos_f:
            s_copy = dict(s)
            sf = hallazgos_por_scan.get(str(s.get("scan_id", "")), [])
            m_s = SecurityMetricsService.calculate_findings_metrics(sf)
            s_ale_p10 = round(sum(float(x.get("ale_p10_pen", 0.0)) for x in sf), 2)
            s_ale_p50 = round(sum(float(x.get("ale_p50_pen", 0.0)) for x in sf), 2)
            s_ale_p90 = round(sum(float(x.get("ale_p90_pen", 0.0)) for x in sf), 2)
            s_cost = round(sum(float(x.get("costo_remediacion_pen", 0.0)) for x in sf), 2)
            s_ev = round(sum(float(x.get("perdida_evitada_pen", 0.0)) for x in sf), 2)
            s_hrs = round(sum(float(x.get("horas_remediacion", 0.0)) for x in sf), 1)
            s_rosi = round(((s_ev - s_cost) / s_cost) * 100.0, 1) if s_cost > 0 else 0.0

            s_copy["total_hallazgos"] = len(sf)
            s_copy["criticos"] = int(m_s["conteo_severidad"].get("Critico", 0))
            s_copy["altos"] = int(m_s["conteo_severidad"].get("Alto", 0))
            s_copy["medios"] = int(m_s["conteo_severidad"].get("Medio", 0))
            s_copy["bajos"] = int(m_s["conteo_severidad"].get("Bajo", 0))
            s_copy["security_score"] = float(m_s["security_score"])
            s_copy["calificacion"] = str(m_s["calificacion"])
            s_copy["cvss_promedio"] = float(m_s["cvss_promedio"])
            s_copy["cvss_maximo"] = float(m_s["cvss_maximo"])
            s_copy["ale_p10_pen"] = s_ale_p10
            s_copy["ale_p50_pen"] = s_ale_p50
            s_copy["ale_p90_pen"] = s_ale_p90
            s_copy["costo_remediacion_pen"] = s_cost
            s_copy["perdida_evitada_pen"] = s_ev
            s_copy["horas_remediacion"] = s_hrs
            s_copy["rosi_promedio_pct"] = s_rosi
            scores.append(float(m_s["security_score"]))
            escaneos_recalc.append(s_copy)

        escaneos_f = escaneos_recalc
        metricas_av = SecurityMetricsService.calculate_findings_metrics(hallazgos_f)
        if scores:
            score_avg = round(sum(scores) / len(scores), 1)
        else:
            score_avg = metricas_av["security_score"]

        # Reconstruir tablas de reportes clave para el subconjunto exacto
        rpt1_map: Dict[str, Dict[str, Any]] = {}
        for r in sorted(hallazgos_f, key=lambda x: x["fecha_iso"]):
            clave = r["periodo_anio_mes"]
            if clave not in rpt1_map:
                rpt1_map[clave] = {
                    "Periodo (Año-Mes)": clave,
                    "Año": r["anio"],
                    "Mes": r["nombre_mes"],
                    "Trimestre": r["trimestre"],
                    "Hallazgos Detectados": 0,
                    "SLE Acumulado (PEN)": 0.0,
                    "ALE P10 Optimista (PEN)": 0.0,
                    "ALE P50 Esperado (PEN)": 0.0,
                    "ALE P90 Catastrófico (PEN)": 0.0,
                }
            it = rpt1_map[clave]
            it["Hallazgos Detectados"] += 1
            it["SLE Acumulado (PEN)"] = round(it["SLE Acumulado (PEN)"] + r["sle_pen"], 2)
            it["ALE P10 Optimista (PEN)"] = round(it["ALE P10 Optimista (PEN)"] + r["ale_p10_pen"], 2)
            it["ALE P50 Esperado (PEN)"] = round(it["ALE P50 Esperado (PEN)"] + r["ale_p50_pen"], 2)
            it["ALE P90 Catastrófico (PEN)"] = round(it["ALE P90 Catastrófico (PEN)"] + r["ale_p90_pen"], 2)

        rpt2 = [
            {
                "Fecha Auditoría": s["fecha_iso"],
                "Año": s["anio"],
                "Mes": s["nombre_mes"],
                "Día": s["dia"],
                "Aplicación APK": s["file_name"],
                "Sector": s["sector"],
                "Hallazgos": len(hallazgos_por_scan.get(str(s.get("scan_id", "")), [])),
                "Inversión Remediación (PEN)": s["costo_remediacion_pen"],
                "Pérdida Evitada Delta ALE (PEN)": s["perdida_evitada_pen"],
                "ROSI (%)": s["rosi_promedio_pct"],
                "Soles Salvados / Sol Invertido": round(s["perdida_evitada_pen"] / s["costo_remediacion_pen"], 2)
                if s["costo_remediacion_pen"] > 0
                else 0.0,
            }
            for s in escaneos_f
        ]

        rpt3_map: Dict[str, Dict[str, Any]] = {}
        for r in hallazgos_f:
            cat = r["masvs_categoria"]
            if cat not in rpt3_map:
                rpt3_map[cat] = {
                    "Categoría OWASP MASVS v2.0": cat,
                    "Control Principal": r["masvs_control"],
                    "Nivel MASVS": r["masvs_nivel"],
                    "CWE Asociado": r["cwe_id"],
                    "Total Hallazgos": 0,
                    "CVSS v3.1 Promedio": 0.0,
                    "_sum_cvss": 0.0,
                    "ALE P50 Acumulado (PEN)": 0.0,
                    "Pérdida Evitada (PEN)": 0.0,
                }
            m = rpt3_map[cat]
            m["Total Hallazgos"] += 1
            m["_sum_cvss"] += r["cvss_score"]
            m["CVSS v3.1 Promedio"] = round(m["_sum_cvss"] / m["Total Hallazgos"], 2)
            m["ALE P50 Acumulado (PEN)"] = round(m["ALE P50 Acumulado (PEN)"] + r["ale_p50_pen"], 2)
            m["Pérdida Evitada (PEN)"] = round(m["Pérdida Evitada (PEN)"] + r["perdida_evitada_pen"], 2)
        rpt3 = [
            {k: v for k, v in row.items() if not k.startswith("_")}
            for row in sorted(rpt3_map.values(), key=lambda x: x["ALE P50 Acumulado (PEN)"], reverse=True)
        ]

        rpt4 = [
            {
                "Fecha Evaluación": s["fecha_iso"],
                "Año": s["anio"],
                "Mes": s["nombre_mes"],
                "Día": s["dia"],
                "Aplicación APK": s["file_name"],
                "Score Cumplimiento SBS (%)": s["score_sbs_pct"],
                "Dictamen Pase a Producción": s["dictamen_sbs"],
                "Apto Producción": "✅ SÍ" if s["cumple_produccion_sbs"] else "❌ BLOQUEADO",
                "Riesgo Expuesto ALE P50 (PEN)": s["ale_p50_pen"],
            }
            for s in escaneos_f
        ]

        rpt5 = [
            {
                "Fecha Evaluación": s["fecha_iso"],
                "Año": s["anio"],
                "Mes": s["nombre_mes"],
                "Día": s["dia"],
                "Aplicación APK": s["file_name"],
                "Sector": s["sector"],
                "ODS Transversales": "ODS 9 & ODS 16",
                "ODS Sectorial Dinámico": s["ods_sectorial"],
                "% Controles MASVS L1 Cumplidos": s["pct_controles_masvs_l1"],
                "Cumple Indicador MASVS L1": "✅ CUMPLE L1" if s["cumple_masvs_l1"] else "⚠️ BRECHA L1",
            }
            for s in escaneos_f
        ]

        rpt6 = [
            {
                "Fecha Detección": r["fecha_iso"],
                "Año": r["anio"],
                "Mes": r["nombre_mes"],
                "Día": r["dia"],
                "Aplicación APK": r["file_name"],
                "Vulnerabilidad": r["titulo_hallazgo"],
                "Severidad": r["severidad"],
                "CVSS v3.1": r["cvss_score"],
                "Esfuerzo Ingeniería (Horas)": r["horas_remediacion"],
                "Costo Parche (PEN)": r["costo_remediacion_pen"],
                "Soles Evitados / Hora DevSecOps": r["soles_evitados_por_hora"],
            }
            for r in sorted(hallazgos_f, key=lambda x: x["soles_evitados_por_hora"], reverse=True)
        ]

        updated = dict(base_paquete)
        updated["kpis_periodo"] = {
            "total_escaneos": total_escaneos,
            "total_hallazgos": total_hallazgos,
            "ale_p10_total_pen": ale_p10,
            "ale_p50_total_pen": ale_p50,
            "ale_p90_total_pen": ale_p90,
            "costo_remediacion_total_pen": costo_rem,
            "perdida_evitada_total_pen": perdida_ev,
            "horas_ingenieria_total": horas_tot,
            "rosi_global_pct": rosi_pct,
            "tasa_masvs_l1_pct": tasa_l1,
            "tasa_aprobacion_sbs_pct": tasa_sbs,
            "security_score_periodo": score_avg,
            "calificacion_periodo": _grade_from_score(score_avg),
            "cvss_promedio_periodo": metricas_av["cvss_promedio"],
            "cvss_maximo_periodo": metricas_av["cvss_maximo"],
            "indice_riesgo_ponderado": metricas_av["indice_riesgo_ponderado"],
            "ratio_critico_alto_pct": metricas_av["ratio_critico_alto_pct"],
            "densidad_hallazgos_por_app": round(total_hallazgos / total_escaneos, 2) if total_escaneos > 0 else 0.0,
        }
        updated["reportes"] = {
            **base_paquete.get("reportes", {}),
            "reporte_1_evolucion_riesgo_ale": list(rpt1_map.values()),
            "reporte_2_rentabilidad_rosi": rpt2,
            "reporte_3_taxonomia_masvs_cvss": rpt3,
            "reporte_4_cumplimiento_sbs": rpt4,
            "reporte_5_sostenibilidad_ods": rpt5,
            "reporte_6_eficiencia_devsecops": rpt6,
        }
        updated["hechos_escaneos_filtrados"] = escaneos_f
        updated["hechos_hallazgos_filtrados"] = hallazgos_f
        return updated

    def _render_reporte_apks_section(
        self,
        escaneos: List[Dict[str, Any]],
        hallazgos: List[Dict[str, Any]],
        kpis: Dict[str, Any],
        filtros: Dict[str, Any],
        periodo_desc: str,
    ) -> Tuple[str, Dict[str, Any]]:
        """Construye un reporte flexible (N APKs o TODOS los APKs) con tabla maestra completa y desglose."""
        if not escaneos:
            return (
                f"### 📱 Reporte de APKs ({periodo_desc})\n"
                "No se encontraron aplicaciones APK que cumplan exactamente con los filtros indicados. "
                "Prueba ampliando el período, cambiando el sector o eliminando algún filtro restrictivo.",
                {"apks_incluidos": 0, "total_hallazgos": 0},
            )

        hallazgos_por_scan: Dict[str, List[Dict[str, Any]]] = {}
        for h in hallazgos:
            hallazgos_por_scan.setdefault(str(h.get("scan_id", "")), []).append(h)

        orden_key = filtros.get("orden") or "recientes"
        orden_label = _ORDEN_LABELS.get(orden_key, "más recientes")
        n_sel = len(escaneos)
        n_req = filtros.get("limite")
        es_informe_completo = bool(filtros.get("todos") or filtros.get("solicita_tabla_completa"))
        criterio_txt = (
            f"Portafolio completo ({n_sel} APKs) ordenado por **{orden_label}**"
            if es_informe_completo
            else (f"Top {n_sel} por **{orden_label}**" if n_req else f"{n_sel} APKs ordenadas por **{orden_label}**")
        )

        # Tabla maestra completa (sin truncamiento: incluye TODAS las APKs del subconjunto)
        table_lines = [
            "| # | Origen BD | Aplicación APK | Fecha | Sector | Score | Hallazgos (C/A/M/B) | CVSS Máx | ALE P50 (PEN) | Costo Rem. (PEN) | ROSI (%) | Dictamen SBS | MASVS L1 |",
            "|---:|---|---|---|---|---:|---|---:|---:|---:|---:|---|---|",
        ]
        detail_blocks: List[str] = []
        max_detail = n_sel if (es_informe_completo and n_sel <= 25) else min(n_sel, 10)
        count_live = sum(1 for s in escaneos if s.get("origen_datos") == "supabase_live")
        count_dwh = n_sel - count_live

        for idx, scan in enumerate(escaneos, start=1):
            s_findings = hallazgos_por_scan.get(str(scan.get("scan_id", "")), [])
            s_metrics = SecurityMetricsService.calculate_findings_metrics(s_findings)
            s_score = s_metrics["security_score"]
            s_grade = s_metrics["calificacion"]
            sev_c = s_metrics["conteo_severidad"]
            sev_mix = f"{len(s_findings)} ({sev_c['Critico']}C/{sev_c['Alto']}A/{sev_c['Medio']}M/{sev_c['Bajo']}B)"
            cvss_max = s_metrics["cvss_maximo"]
            origen_lbl = "Supabase Live" if scan.get("origen_datos") == "supabase_live" else "DWH Histórico"
            sbs_badge = "✅ Apto" if scan.get("cumple_produccion_sbs") else "❌ Bloqueado"
            masvs_badge = f"✅ {scan.get('pct_controles_masvs_l1', 0)}%" if scan.get("cumple_masvs_l1") else f"⚠️ {scan.get('pct_controles_masvs_l1', 0)}%"

            table_lines.append(
                f"| {idx} | {origen_lbl} | `{scan['file_name']}` | {scan['fecha_iso']} | {scan['sector']} | "
                f"**{s_score:.1f}** ({s_grade}) | {sev_mix} | {cvss_max:.1f} | S/. {scan['ale_p50_pen']:,.2f} | "
                f"S/. {scan['costo_remediacion_pen']:,.2f} | {scan['rosi_promedio_pct']:,.1f}% | "
                f"{sbs_badge} ({scan['score_sbs_pct']}%) | {masvs_badge} |"
            )

            if idx <= max_detail:
                finding_lines = []
                for h in sorted(s_findings, key=lambda x: float(x.get("cvss_score", 0.0)), reverse=True):
                    kb_rec = (APK_FINDING_KB.get(h.get("finding_type", ""), {}) or {}).get("recommendation", "")
                    rec_snippet = f" — *Mitigación:* {kb_rec[:120]}" if kb_rec else ""
                    finding_lines.append(
                        f"  - `[{h['severidad']}]` **{h['titulo_hallazgo']}** "
                        f"(`{h['cwe_id']}` · CVSS `{h['cvss_score']}` · ALE P50 `S/. {h['ale_p50_pen']:,.2f}` · "
                        f"`{h['horas_remediacion']}h`){rec_snippet}"
                    )
                detail_blocks.append(
                    f"**{idx}. `{scan['file_name']}`** (`{scan['package_name']}` · {scan['fecha_iso']} · Sector {scan['sector']} · {origen_lbl})\n"
                    f"- **Postura:** Security Score **{s_score:.1f}/100 ({s_grade})** | SBS `{scan['score_sbs_pct']}%` ({scan['dictamen_sbs']}) | MASVS L1: {masvs_badge}\n"
                    f"- **Impacto Económico:** ALE P50 **S/. {scan['ale_p50_pen']:,.2f}** (P90 `S/. {scan['ale_p90_pen']:,.2f}`) | "
                    f"Remediación `S/. {scan['costo_remediacion_pen']:,.2f}` → Ahorro `S/. {scan['perdida_evitada_pen']:,.2f}` (ROSI `{scan['rosi_promedio_pct']:,.1f}%`)\n"
                    + ("\n".join(finding_lines) if finding_lines else "  - Sin hallazgos registrados bajo los filtros actuales.")
                )

        # Si el usuario pidió "tabla de todo" / "informe de todas las APKs", anexar también tabla resumen de hallazgos por Severidad y CWE
        extra_tables_md = ""
        if es_informe_completo and hallazgos:
            sev_sql = self.db_engine.query_group_by("severidad", filtros)["rows"]
            if sev_sql:
                sev_lines = [
                    "| Severidad | Total Hallazgos | APKs Afectados | CVSS Prom. | Horas SLA | ALE P50 (PEN) | Costo Rem. (PEN) | Pérdida Evitada (PEN) |",
                    "|---|---:|---:|---:|---:|---:|---:|---:|",
                ]
                for r in sev_sql:
                    sev_lines.append(
                        f"| **{r['grupo']}** | {r['hallazgos']} | {r['apks_afectados']} | {r['cvss_promedio']} | "
                        f"{r['horas_totales']}h | S/. {float(r['ale_p50_total']):,.2f} | "
                        f"S/. {float(r['costo_remediacion_total']):,.2f} | S/. {float(r['perdida_evitada_total']):,.2f} |"
                    )
                extra_tables_md += "\n\n**Resumen Consolidado por Severidad (Consulta SQL Directa):**\n" + "\n".join(sev_lines)

            cwe_sql = self.db_engine.query_group_by("cwe", filtros)["rows"][:10]
            if cwe_sql:
                cwe_lines = [
                    "| CWE | Hallazgos | APKs Afectados | CVSS Prom. | ALE P50 (PEN) | ROSI Prom. (%) |",
                    "|---|---:|---:|---:|---:|---:|",
                ]
                for r in cwe_sql:
                    cwe_lines.append(
                        f"| `{r['grupo']}` | {r['hallazgos']} | {r['apks_afectados']} | {r['cvss_promedio']} | "
                        f"S/. {float(r['ale_p50_total']):,.2f} | {r['rosi_promedio_pct']}% |"
                    )
                extra_tables_md += "\n\n**Top CWEs Detectados en Todo el Portafolio:**\n" + "\n".join(cwe_lines)

        titulo_sec = (
            f"### 📱 Informe Completo y Tabla Maestra de Todas las APKs ({n_sel} APKs · {periodo_desc})"
            if es_informe_completo
            else f"### 📱 Reporte Individual y Comparativo de {n_sel} APKs ({periodo_desc})"
        )
        header = (
            f"{titulo_sec}\n"
            f"- **Criterio de selección:** {criterio_txt} (`{count_live}` Supabase Live + `{count_dwh}` DWH Histórico)\n"
            f"- **KPIs Exactos ({n_sel} APKs):** `{len(hallazgos)}` hallazgos | "
            f"Security Score promedio **{kpis['security_score_periodo']}/100 ({kpis['calificacion_periodo']})** | "
            f"ALE P50 **S/. {kpis['ale_p50_total_pen']:,.2f}** | Costo Remediación `S/. {kpis['costo_remediacion_total_pen']:,.2f}` | "
            f"ROSI `{kpis['rosi_global_pct']:,.1f}%` | Aprobación SBS `{kpis['tasa_aprobacion_sbs_pct']:.1f}%` | "
            f"MASVS L1 `{kpis['tasa_masvs_l1_pct']:.1f}%`\n\n"
            f"**Tabla comparativa ({n_sel} APKs):**\n" + "\n".join(table_lines)
            + extra_tables_md
            + f"\n\n**Desglose individual por APK ({len(detail_blocks)} de {n_sel}):**\n" + "\n\n".join(detail_blocks) + "\n\n"
            "💡 *En el Dashboard interactivo debajo tienes la **tabla maestra completa exportable a CSV** y el **reporte PDF descargable**.*"
        )
        return header, {
            "apks_incluidos": n_sel,
            "apks_supabase_live": count_live,
            "apks_dwh_historico": count_dwh,
            "lista_apks": [s["file_name"] for s in escaneos],
            "total_hallazgos": len(hallazgos),
            "security_score": kpis["security_score_periodo"],
            "ale_p50_pen": kpis["ale_p50_total_pen"],
            "rosi_global_pct": kpis["rosi_global_pct"],
        }

    def _render_comparativa_section(
        self,
        escaneos: List[Dict[str, Any]],
        hallazgos: List[Dict[str, Any]],
        filtros: Dict[str, Any],
        periodo_desc: str,
    ) -> Tuple[str, Dict[str, Any], Optional[Dict[str, Any]]]:
        """
        Compara dinámicamente APKs/versiones (usando ApkVersionComparator real con diff de hallazgos,
        SBS, MASVS L1, artefactos y riesgo FAIR), años, sectores o ambientes IaC.
        """
        # Caso A: Comparativa de ambientes Cloud IaC
        ambs = filtros.get("ambientes_comparar") or []
        if ambs:
            consolidado = IaCCostService.consolidar_todos_los_ambientes()
            rows = [
                "| Ambiente | Azure (USD/mes) | Supabase (USD/mes) | Total Mensual (USD) | Total Mensual (PEN) | Total Anual (USD) | Ahorro vs AKS |",
                "|---|---:|---:|---:|---:|---:|---:|",
            ]
            for env in ambs:
                d = consolidado[env]
                ahorro = d["comparativa_finops"][0]["ahorro_vs_aks_pct"]
                rows.append(
                    f"| `{env.upper()}` | ${d['subtotal_azure_mensual_usd']:,.2f} | ${d['subtotal_dwh_mensual_usd']:,.2f} | "
                    f"**${d['total_mensual_usd']:,.2f}** | S/. {d['total_mensual_pen']:,.2f} | ${d['total_anual_usd']:,.2f} | {ahorro:.1f}% |"
                )
            return (
                "### ⚖️ Comparativa de Costos Cloud IaC por Ambiente\n" + "\n".join(rows),
                {"comparativa_tipo": "ambientes_iac", "ambientes": ambs},
                None,
            )

        # Caso B: Comparativa por Años
        anios_cmp = filtros.get("anios_comparar") or []
        if anios_cmp or (not filtros.get("aplicaciones") and not filtros.get("sectores_comparar") and "anio" in _normalize_text(periodo_desc)):
            years = anios_cmp or sorted({int(s["anio"]) for s in escaneos})
            rows = [
                "| Año | APKs Auditados | Hallazgos | Score Prom. | ALE P50 (PEN) | Pérdida Evitada (PEN) | ROSI (%) | Aprob. SBS | MASVS L1 |",
                "|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
            ]
            for yr in years:
                s_yr = [s for s in escaneos if int(s["anio"]) == yr]
                h_yr = [h for h in hallazgos if int(h["anio"]) == yr]
                if not s_yr:
                    continue
                sub = self._rebuild_filtered_package(self._get_olap_package(), s_yr, h_yr)["kpis_periodo"]
                rows.append(
                    f"| **{yr}** | {sub['total_escaneos']} | {sub['total_hallazgos']} | "
                    f"{sub['security_score_periodo']}/100 ({sub['calificacion_periodo']}) | "
                    f"S/. {sub['ale_p50_total_pen']:,.2f} | S/. {sub['perdida_evitada_total_pen']:,.2f} | "
                    f"{sub['rosi_global_pct']:,.1f}% | {sub['tasa_aprobacion_sbs_pct']:.1f}% | {sub['tasa_masvs_l1_pct']:.1f}% |"
                )
            return (
                f"### ⚖️ Comparativa Interanual ({', '.join(map(str, years))})\n" + "\n".join(rows),
                {"comparativa_tipo": "anios", "anios": years},
                None,
            )

        # Caso C: Comparativa por Sectores
        sectores_cmp = filtros.get("sectores_comparar") or []
        if sectores_cmp:
            rows = [
                "| Sector | APKs | Hallazgos | Score Prom. | ALE P50 (PEN) | Costo Rem. (PEN) | ROSI (%) | Cumpl. MASVS L1 | Aprob. SBS |",
                "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
            ]
            for sec in sectores_cmp:
                s_sec = [s for s in escaneos if s["sector"] == sec]
                h_sec = [h for h in hallazgos if h["sector"] == sec]
                sub = self._rebuild_filtered_package(self._get_olap_package(), s_sec, h_sec)["kpis_periodo"]
                rows.append(
                    f"| **{sec}** | {sub['total_escaneos']} | {sub['total_hallazgos']} | "
                    f"{sub['security_score_periodo']}/100 | S/. {sub['ale_p50_total_pen']:,.2f} | "
                    f"S/. {sub['costo_remediacion_total_pen']:,.2f} | {sub['rosi_global_pct']:,.1f}% | "
                    f"{sub['tasa_masvs_l1_pct']:.1f}% | {sub['tasa_aprobacion_sbs_pct']:.1f}% |"
                )
            return (
                f"### ⚖️ Comparativa por Sector ({' vs '.join(sectores_cmp)})\n" + "\n".join(rows),
                {"comparativa_tipo": "sectores", "sectores": sectores_cmp},
                None,
            )

        # Caso D: Comparativa Profunda de APKs / Versiones (usando ApkVersionComparator real!)
        hallazgos_por_scan: Dict[str, List[Dict[str, Any]]] = {}
        for h in hallazgos:
            hallazgos_por_scan.setdefault(str(h.get("scan_id", "")), []).append(h)

        artifacts_por_scan: Dict[str, List[Dict[str, Any]]] = {}
        for a in self._apk_artifacts:
            artifacts_por_scan.setdefault(str(a.get("scan_id", "")), []).append(a)

        # Ordenar cronológicamente si comparamos exactamente 2 versiones/APKs para base -> nueva
        if len(escaneos) == 2:
            pair = sorted(escaneos, key=lambda x: str(x.get("fecha_iso", "")))
            s_base, s_new = pair[0], pair[1]
            comp = ApkVersionComparator.compare(
                base_scan=s_base,
                base_findings=hallazgos_por_scan.get(str(s_base["scan_id"]), []),
                new_scan=s_new,
                new_findings=hallazgos_por_scan.get(str(s_new["scan_id"]), []),
                base_artifacts=artifacts_por_scan.get(str(s_base["scan_id"]), []),
                new_artifacts=artifacts_por_scan.get(str(s_new["scan_id"]), []),
            )
            vb, vn = comp["version_base"], comp["version_nueva"]
            m_lines = [
                "| Métrica | Versión Base (`" + vb["file_name"] + "`) | Versión Nueva (`" + vn["file_name"] + "`) | Variación (Δ) | Estado |",
                "|---|---|---|---|---|",
            ]
            for r in comp["tabla_comparativa_metricas"]:
                m_lines.append(
                    f"| **{r['Métrica']}** | {r['Versión Base']} | {r['Versión Nueva']} | `{r['Variación (Δ)']}` | {r['Estado']} |"
                )

            sol_lines = [
                f"- ✅ `[{f['severity']}]` **{f['title']}** (`{f['finding_type']}` · `{f.get('cwe_id', '')}` · CVSS `{f.get('cvss_score', 0)}`)"
                for f in comp["solucionados"]
            ] or ["- Ningún hallazgo exclusivo/solucionado respecto a la versión base."]
            per_lines = [
                f"- ⚠️ `[{f['severity']}]` **{f['title']}** (`{f['finding_type']}` · `{f.get('cwe_id', '')}` · CVSS `{f.get('cvss_score', 0)}`)"
                for f in comp["persistentes"]
            ] or ["- Ningún hallazgo idéntico persistente."]
            new_lines = [
                f"- 🚨 `[{f['severity']}]` **{f['title']}** (`{f['finding_type']}` · `{f.get('cwe_id', '')}` · CVSS `{f.get('cvss_score', 0)}`)"
                for f in comp["nuevos"]
            ] or ["- Sin nuevas vulnerabilidades ni regresiones detectadas."]

            clases_txt = (
                f"**Comparativa por Clase de Vulnerabilidad (CWE / Tipo):** "
                f"Erradicadas (`{len(comp['clases_solucionadas'])}`): {', '.join(c['finding_type'] + ' (' + c['cwe_id'] + ')' for c in comp['clases_solucionadas']) or 'ninguna'} | "
                f"Persistentes (`{len(comp['clases_persistentes'])}`): {', '.join(c['finding_type'] + ' (' + c['cwe_id'] + ')' for c in comp['clases_persistentes']) or 'ninguna'} | "
                f"Nuevas (`{len(comp['clases_nuevas'])}`): {', '.join(c['finding_type'] + ' (' + c['cwe_id'] + ')' for c in comp['clases_nuevas']) or 'ninguna'}."
            )

            txt = (
                f"### ⚖️ Comparativa Profunda de APKs: `{vb['file_name']}` vs `{vn['file_name']}`\n"
                f"- **Veredicto Automático:** **{comp['veredicto']}** — {comp['resumen_ejecutivo']}\n"
                f"- **Delta Security Score:** `{comp['delta_security_score']:+.1f} pts` | **Tasa de Remediación:** `{comp['tasa_remediacion_pct']:.1f}%` | "
                f"**Delta SBS:** `{comp['delta_sbs_pct']:+.1f}%` | **Riesgo ALE P50 Reducido:** `S/. {comp['riesgo_financiero_reducido_pen']:,.2f}`\n\n"
                f"**Tabla Comparativa Lado a Lado:**\n" + "\n".join(m_lines) + "\n\n"
                f"{clases_txt}\n\n"
                f"**✅ Solucionados / Solo en Base ({len(comp['solucionados'])}):**\n" + "\n".join(sol_lines) + "\n\n"
                f"**⚠️ Persistentes / En Común ({len(comp['persistentes'])}):**\n" + "\n".join(per_lines) + "\n\n"
                f"**🚨 Nuevos / Regresiones / Solo en Nueva ({len(comp['nuevos'])}):**\n" + "\n".join(new_lines)
            )
            return (
                txt,
                {
                    "comparativa_tipo": "apks_profunda",
                    "apks_comparados": [vb["file_name"], vn["file_name"]],
                    "veredicto": comp["veredicto"],
                    "delta_security_score": comp["delta_security_score"],
                    "tasa_remediacion_pct": comp["tasa_remediacion_pct"],
                    "solucionados": len(comp["solucionados"]),
                    "persistentes": len(comp["persistentes"]),
                    "nuevos": len(comp["nuevos"]),
                },
                comp,
            )

        # Si hay 3 o más APKs (o 1 sola), usar ApkVersionComparator.compare_multiple
        limit_cmp = len(escaneos) if filtros.get("todos") else min(len(escaneos), 10)
        target_scans = escaneos[:limit_cmp]
        multi = ApkVersionComparator.compare_multiple(
            [(s, hallazgos_por_scan.get(str(s["scan_id"]), [])) for s in target_scans]
        )
        rows = [
            "| Aplicación APK | Fecha | Sector | Security Score | Hallazgos (C/A/M/B) | CVSS Prom. | ALE P50 (PEN) | SBS (%) | Dictamen SBS | MASVS L1 |",
            "|---|---|---|---:|---|---:|---:|---:|---|---|",
        ]
        for r in multi["tabla_matriz"]:
            mix = f"{r['Hallazgos']} ({r['Críticos']}C/{r['Altos']}A/{r['Medios']}M/{r['Bajos']}B)"
            rows.append(
                f"| `{r['Aplicación APK']}` | {r['Fecha']} | {r['Sector']} | "
                f"**{r['Security Score']:.1f}** ({r['Calificación']}) | {mix} | {r['CVSS Prom.']:.2f} | "
                f"S/. {r['ALE P50 (PEN)']:,.2f} | {r['SBS (%)']}% | {r['Dictamen SBS']} | {r['Cumple MASVS L1']} |"
            )
        insights = ""
        if multi["mejor_apk"] and multi["apk_mas_riesgosa"] and len(target_scans) >= 2:
            comunes_txt = ", ".join(
                f"`{c['tipo']}` ({c['apks_afectados']} apps)" for c in multi["vulnerabilidades_comunes"][:4]
            ) or "ninguna repetida"
            insights = (
                f"\n\n**Conclusiones rápidas:**\n"
                f"- **Mejor postura global:** `{multi['mejor_apk']['Aplicación APK']}` (Score `{multi['mejor_apk']['Security Score']}/100`, SBS `{multi['mejor_apk']['SBS (%)']}%`).\n"
                f"- **Mayor exposición financiera:** `{multi['apk_mas_riesgosa']['Aplicación APK']}` (ALE P50 **S/. {multi['apk_mas_riesgosa']['ALE P50 (PEN)']:,.2f}**, `{multi['apk_mas_riesgosa']['Hallazgos']}` hallazgos).\n"
                f"- **Vulnerabilidades transversales comunes:** {comunes_txt}."
            )
        return (
            f"### ⚖️ Matriz Comparativa de {len(target_scans)} Aplicaciones APK ({periodo_desc})\n" + "\n".join(rows) + insights,
            {"comparativa_tipo": "apks", "apks_comparados": [s["file_name"] for s in target_scans]},
            None,
        )

    def _render_analitica_agregada_section(
        self,
        filtros: Dict[str, Any],
        periodo_desc: str,
    ) -> Tuple[str, Dict[str, Any], Dict[str, Any]]:
        """Ejecuta consultas SQL directas (GROUP BY, COUNT/AVG/MIN/MAX, cruces SBS vs MASVS) sobre HybridDatabaseEngine."""
        stats = self.db_engine.query_statistics(filtros)
        resumen = stats["resumen"]
        dim = filtros.get("agrupar_por")
        grp = self.db_engine.query_group_by(dim or "cwe", filtros) if (dim or not filtros.get("cruce_sbs_masvs")) else None

        parts: List[str] = [f"### 📊 Analítica Directa en Base de Datos SQL ({periodo_desc})"]

        total_apks = int(resumen.get("total_apks") or 0)
        total_h = int(resumen.get("total_hallazgos_scans") or 0)
        sbs_ok = int(resumen.get("sbs_aprobadas") or 0)
        sbs_blk = int(resumen.get("sbs_bloqueadas") or 0)
        masvs_ok = int(resumen.get("masvs_cumple") or 0)
        masvs_ok_sbs_blk = int(resumen.get("masvs_ok_pero_sbs_bloqueado") or 0)
        sbs_ok_masvs_br = int(resumen.get("sbs_ok_pero_masvs_brecha") or 0)

        parts.append(
            f"- **Resumen SQL Exacto:** `{total_apks}` APKs (`{int(resumen.get('apks_supabase_live') or 0)}` Supabase Live · `{int(resumen.get('apks_dwh_historico') or 0)}` DWH) | "
            f"`{total_h}` hallazgos (`{int(resumen.get('total_criticos') or 0)}` Críticos, `{int(resumen.get('total_altos') or 0)}` Altos, `{int(resumen.get('total_medios') or 0)}` Medios, `{int(resumen.get('total_bajos') or 0)}` Bajos)\n"
            f"- **Security Score:** Promedio **{resumen.get('score_promedio', 0)}/100** (Mín: `{resumen.get('score_minimo', 0)}` · Máx: `{resumen.get('score_maximo', 0)}`)\n"
            f"- **Exposición & Remediación:** ALE P50 **S/. {float(resumen.get('ale_p50_total') or 0):,.2f}** | "
            f"Costo Remediación `S/. {float(resumen.get('costo_total_pen') or 0):,.2f}` (`{float(resumen.get('horas_totales') or 0):.1f}h`) | "
            f"Pérdida Evitada **S/. {float(resumen.get('perdida_evitada_total_pen') or 0):,.2f}**\n"
            f"- **Cruce Regulatorio SBS vs MASVS L1:** `{sbs_ok}` aprobadas / `{sbs_blk}` bloqueadas SBS | "
            f"`{masvs_ok}` cumplen MASVS L1 | `{masvs_ok_sbs_blk}` cumplen MASVS L1 pero bloqueadas por SBS | "
            f"`{sbs_ok_masvs_br}` aprobadas SBS pero con brecha MASVS L1."
        )

        if stats.get("top_cwes"):
            top1 = stats["top_cwes"][0]
            parts.append(
                f"- **Vulnerabilidad / CWE más frecuente:** **`{top1['cwe_id']}`** (`{top1['finding_type']}`) con "
                f"**{top1['frecuencia']} ocurrencias** en `{top1['apks_afectados']}` APKs (CVSS prom. `{top1['cvss_prom']}`, ALE P50 `S/. {float(top1['ale_p50_total']):,.2f}`)."
            )

        if grp and grp["rows"]:
            if grp["table"] == "apk_scans":
                g_lines = [
                    f"| {grp['label']} | APKs | Hallazgos | Críticos | Score Prom. (Mín–Máx) | ALE P50 (PEN) | Costo Rem. (PEN) | Aprob. SBS | MASVS L1 |",
                    "|---|---:|---:|---:|---|---:|---:|---:|---:|",
                ]
                for r in grp["rows"]:
                    g_lines.append(
                        f"| **{r['grupo']}** | {r['apks']} | {r['hallazgos']} | {r['criticos']} | "
                        f"{r['score_promedio']} ({r['score_min']}–{r['score_max']}) | "
                        f"S/. {float(r['ale_p50_total']):,.2f} | S/. {float(r['costo_remediacion_total']):,.2f} | "
                        f"{r['aprobacion_sbs_pct']}% | {r['cumplimiento_masvs_l1_pct']}% |"
                    )
            else:
                g_lines = [
                    f"| {grp['label']} | Hallazgos | APKs Afectados | CVSS Prom. | CVSS Máx | Horas | ALE P50 (PEN) | Costo Rem. (PEN) | ROSI Prom. (%) |",
                    "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
                ]
                for r in grp["rows"]:
                    g_lines.append(
                        f"| **{r['grupo']}** | {r['hallazgos']} | {r['apks_afectados']} | {r['cvss_promedio']} | "
                        f"{r['cvss_maximo']} | {r['horas_totales']}h | S/. {float(r['ale_p50_total']):,.2f} | "
                        f"S/. {float(r['costo_remediacion_total']):,.2f} | {r['rosi_promedio_pct']}% |"
                    )
            parts.append(f"**Agrupación SQL por {grp['label']} (`GROUP BY`):**\n" + "\n".join(g_lines))

        sql_payload = {
            "dimension": grp["dimension"] if grp else "resumen",
            "label": grp["label"] if grp else "Resumen SQL",
            "table": grp["table"] if grp else "apk_scans",
            "sql": grp["sql"] if grp else stats["sql"],
            "rows": grp["rows"] if grp else [],
            "resumen": resumen,
            "top_cwes": stats.get("top_cwes", []),
        }
        return (
            "\n\n".join(parts),
            {
                "total_apks_sql": total_apks,
                "total_hallazgos_sql": total_h,
                "score_promedio_sql": resumen.get("score_promedio", 0),
                "cwe_mas_frecuente": stats["top_cwes"][0]["cwe_id"] if stats.get("top_cwes") else None,
                "masvs_ok_pero_sbs_bloqueado": masvs_ok_sbs_blk,
            },
            sql_payload,
        )

    def _render_optimizacion_presupuesto_section(
        self,
        filtros: Dict[str, Any],
        periodo_desc: str,
    ) -> Tuple[str, Dict[str, Any], Dict[str, Any]]:
        """Resuelve consultas What-If de presupuesto (S/.) y/o horas máximas de ingeniería."""
        budget_pen = filtros.get("presupuesto_pen")
        max_hours = filtros.get("max_horas")
        plan = self.db_engine.query_budget_optimization(
            budget_pen=budget_pen,
            max_hours=max_hours,
            filtros=filtros,
        )
        sel = plan["seleccionados"]
        lim_desc_parts = []
        if budget_pen is not None:
            lim_desc_parts.append(f"Presupuesto máximo **S/. {budget_pen:,.2f}**")
        if max_hours is not None:
            lim_desc_parts.append(f"Capacidad máxima **{max_hours:.1f} horas**")
        lim_desc = " y ".join(lim_desc_parts) or "Optimización de retorno DevSecOps"

        rows = [
            "| # | Aplicación APK | Vulnerabilidad | Sev. | CWE | CVSS | Horas | Costo (PEN) | Pérdida Evitada (PEN) | ROSI (%) |",
            "|---:|---|---|---|---|---:|---:|---:|---:|---:|",
        ]
        for idx, item in enumerate(sel, start=1):
            rows.append(
                f"| {idx} | `{item['file_name']}` | {item['titulo_hallazgo']} | {item['severidad']} | "
                f"`{item['cwe_id']}` | {item['cvss_score']} | {item['horas_remediacion']}h | "
                f"S/. {float(item['costo_remediacion_pen']):,.2f} | **S/. {float(item['perdida_evitada_pen']):,.2f}** | "
                f"{float(item['rosi_porcentaje']):,.1f}% |"
            )

        restante_txt = (
            f" | Remanente: `S/. {plan['presupuesto_restante_pen']:,.2f}`"
            if plan["presupuesto_restante_pen"] is not None
            else ""
        )
        hrs_rest_txt = (
            f" | Horas libres: `{plan['horas_restantes']:.1f}h`"
            if plan["horas_restantes"] is not None
            else ""
        )
        txt = (
            f"### 🎯 Optimización de Presupuesto y Capacidad DevSecOps ({periodo_desc})\n"
            f"- **Restricción aplicada:** {lim_desc}\n"
            f"- **Resultado Óptimo:** Se priorizan **{len(sel)} de {plan['total_candidatos']} vulnerabilidades** "
            f"(pendientes: `{len(plan['pendientes'])}`)\n"
            f"- **Inversión ejecutada:** `S/. {plan['costo_invertido_pen']:,.2f}`{restante_txt} | "
            f"**Esfuerzo:** `{plan['horas_usadas']:.1f} horas`{hrs_rest_txt}\n"
            f"- **Impacto Económico Logrado:** Pérdida Evitada **S/. {plan['perdida_evitada_pen']:,.2f}** "
            f"(`{plan['pct_riesgo_mitigado']:.1f}%` del riesgo ALE del alcance) | **ROSI del Plan:** `{plan['rosi_plan_pct']:,.1f}%`\n\n"
            + ("\n".join(rows) if sel else "Ningún hallazgo cabe dentro del presupuesto/horas indicados (el parche mínimo requiere más recursos).")
        )
        return (
            txt,
            {
                "hallazgos_seleccionados": len(sel),
                "costo_invertido_pen": plan["costo_invertido_pen"],
                "perdida_evitada_plan_pen": plan["perdida_evitada_pen"],
                "rosi_plan_pct": plan["rosi_plan_pct"],
                "pct_riesgo_mitigado": plan["pct_riesgo_mitigado"],
            },
            plan,
        )

    def _render_resumen_dashboard_section(
        self,
        escaneos: List[Dict[str, Any]],
        hallazgos: List[Dict[str, Any]],
        kpis: Dict[str, Any],
        filtros: Dict[str, Any],
        periodo_desc: str,
    ) -> Tuple[str, Dict[str, Any]]:
        """Genera un resumen ejecutivo tipo Dashboard + tabla consolidada listo para visualizar en el chatbot."""
        stats = self.db_engine.query_statistics(filtros)
        res_sql = stats["resumen"]
        top_risk = stats.get("apk_mas_riesgosa")
        safest = stats.get("apk_mas_segura")
        top_cwe = stats["top_cwes"][0] if stats.get("top_cwes") else None

        lines = [
            f"### 📊 Resumen Ejecutivo Dashboard ({periodo_desc})",
            f"- **Cobertura Total:** `{len(escaneos)}` APKs (`{int(res_sql.get('apks_supabase_live') or 0)}` Supabase Live · `{int(res_sql.get('apks_dwh_historico') or 0)}` DWH) y `{len(hallazgos)}` hallazgos",
            f"- **Postura Global:** Security Score **{kpis.get('security_score_periodo', 0)}/100 ({kpis.get('calificacion_periodo', 'N/A')})** | CVSS Promedio `{kpis.get('cvss_promedio_periodo', 0)}` (Máx `{kpis.get('cvss_maximo_periodo', 0)}`)",
            f"- **Riesgo y Retorno:** ALE P50 **S/. {kpis.get('ale_p50_total_pen', 0):,.2f}** (P90 `S/. {kpis.get('ale_p90_total_pen', 0):,.2f}`) | Remediación `S/. {kpis.get('costo_remediacion_total_pen', 0):,.2f}` → Ahorro **S/. {kpis.get('perdida_evitada_total_pen', 0):,.2f}** (ROSI `{kpis.get('rosi_global_pct', 0):,.1f}%`)",
            f"- **Cumplimiento:** Aprobación SBS 504-2021 **{kpis.get('tasa_aprobacion_sbs_pct', 0):.1f}%** | OWASP MASVS L1 **{kpis.get('tasa_masvs_l1_pct', 0):.1f}%**",
        ]
        if top_risk:
            lines.append(f"- **APK con Mayor Riesgo:** `{top_risk['file_name']}` (ALE P50 `S/. {float(top_risk['ale_p50_pen']):,.2f}`, Score `{top_risk['security_score']}/100`)")
        if safest:
            lines.append(f"- **APK Más Segura:** `{safest['file_name']}` (Score `{safest['security_score']}/100`, `{safest['total_hallazgos']}` hallazgos)")
        if top_cwe:
            lines.append(f"- **CWE Más Frecuente:** `{top_cwe['cwe_id']}` (`{top_cwe['finding_type']}` · `{top_cwe['frecuencia']}` ocurrencias)")

        lines.append("\n*Debajo se muestra el **Dashboard interactivo** con KPIs, gráficos Plotly y tablas completas exportables a CSV/PDF.*")
        return "\n".join(lines), {
            "total_escaneos": len(escaneos),
            "total_hallazgos": len(hallazgos),
            "security_score": kpis.get("security_score_periodo", 0),
            "ale_p50_pen": kpis.get("ale_p50_total_pen", 0),
            "rosi_global_pct": kpis.get("rosi_global_pct", 0),
        }

    @staticmethod
    def _render_remediacion_section(
        hallazgos: List[Dict[str, Any]],
        filtros: Dict[str, Any],
        periodo_desc: str,
    ) -> Tuple[str, Dict[str, Any]]:
        """Genera un plan de remediación priorizado DevSecOps con pasos técnicos de KB y reglas Fintech."""
        if not hallazgos:
            return (
                f"### 🛠️ Plan de Remediación Priorizado ({periodo_desc})\n"
                "No se detectaron hallazgos pendientes bajo los filtros actuales.",
                {"hallazgos_plan": 0},
            )

        limite = min(int(filtros.get("limite") or 6), 12)
        ranked = sorted(
            hallazgos,
            key=lambda h: (float(h.get("soles_evitados_por_hora", 0.0)), float(h.get("cvss_score", 0.0))),
            reverse=True,
        )[:limite]

        total_horas = round(sum(float(h.get("horas_remediacion", 0.0)) for h in ranked), 1)
        total_costo = round(sum(float(h.get("costo_remediacion_pen", 0.0)) for h in ranked), 2)
        total_evitado = round(sum(float(h.get("perdida_evitada_pen", 0.0)) for h in ranked), 2)

        items: List[str] = []
        for idx, h in enumerate(ranked, start=1):
            ftype = str(h.get("finding_type", ""))
            kb_rec = (APK_FINDING_KB.get(ftype, {}) or {}).get("recommendation", "")
            reg_code = str(h.get("codigo_regla_sbs", ""))
            reg_rec = (REGLAS_FINTECH_DEF.get(reg_code, {}) or {}).get("mitigacion", "")
            mitigacion = kb_rec or reg_rec or "Aplicar controles OWASP MASVS v2.0 correspondientes."
            items.append(
                f"{idx}. **`[{h['severidad']}]` {h['titulo_hallazgo']}** en `{h['file_name']}` "
                f"(`{h['cwe_id']}` · CVSS `{h['cvss_score']}` · `{h['horas_remediacion']}h` · "
                f"Ahorro **S/. {h['perdida_evitada_pen']:,.2f}** · `S/. {h['soles_evitados_por_hora']:,.2f}/h`)\n"
                f"   - *Acción recomendada:* {mitigacion}"
            )

        txt = (
            f"### 🛠️ Plan de Remediación Priorizado DevSecOps ({periodo_desc})\n"
            f"- **Top {len(ranked)} acciones prioritarias:** `{total_horas} horas` de ingeniería | "
            f"Inversión `S/. {total_costo:,.2f}` → Pérdida Evitada **S/. {total_evitado:,.2f}**\n\n"
            + "\n".join(items)
        )
        return txt, {
            "hallazgos_plan": len(ranked),
            "horas_plan": total_horas,
            "perdida_evitada_plan_pen": total_evitado,
        }

    def _execute_agent_tool(self, name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        """Ejecuta herramientas analíticas de AnzenCore para el bucle agéntico LLM."""
        if name == "consultar_reportes_temporales":
            paquete = ReportesTiempoService.generar_paquete_6_reportes(
                anio=arguments.get("anio", "Todos"),
                mes=arguments.get("mes", "Todos"),
                dia=arguments.get("dia", "Todos"),
                sector=arguments.get("sector", "Todos"),
                aplicacion=arguments.get("aplicacion", "Todas"),
                apk_scans_reales=self.apk_scans or None,
                controller=self.controller,
            )
            return {
                "filtros_aplicados": paquete["filtros_aplicados"],
                "kpis_periodo": paquete["kpis_periodo"],
                "reporte_ale_resumen": paquete["reportes"]["reporte_1_evolucion_riesgo_ale"][-6:],
                "reporte_sbs_resumen": paquete["reportes"]["reporte_4_cumplimiento_sbs"][:6],
            }
        if name == "consultar_reporte_apks":
            paquete = ReportesTiempoService.generar_paquete_6_reportes(
                anio=arguments.get("anio", "Todos"),
                sector=arguments.get("sector", "Todos"),
                apk_scans_reales=self.apk_scans or None,
                controller=self.controller,
            )
            f_local: Dict[str, Any] = {
                "limite": int(arguments.get("limite", 5)),
                "entidad_objetivo": "apks",
                "orden": arguments.get("orden", "recientes"),
            }
            if arguments.get("estado_sbs"):
                f_local["estado_sbs"] = arguments["estado_sbs"]
            scans_f, findings_f = self._filter_and_sort_scans_and_findings(
                paquete["hechos_escaneos_filtrados"],
                paquete["hechos_hallazgos_filtrados"],
                f_local,
            )
            rebuilt = self._rebuild_filtered_package(paquete, scans_f, findings_f)
            return {
                "kpis_subconjunto": rebuilt["kpis_periodo"],
                "apks": [
                    {
                        "file_name": s["file_name"],
                        "fecha": s["fecha_iso"],
                        "sector": s["sector"],
                        "hallazgos": s["total_hallazgos"],
                        "ale_p50_pen": s["ale_p50_pen"],
                        "rosi_pct": s["rosi_promedio_pct"],
                        "score_sbs_pct": s["score_sbs_pct"],
                        "dictamen_sbs": s["dictamen_sbs"],
                        "cumple_masvs_l1": s["cumple_masvs_l1"],
                    }
                    for s in scans_f
                ],
            }
        if name == "consultar_costos_iac":
            amb = str(arguments.get("ambiente", "todos")).lower()
            if amb == "todos":
                return IaCCostService.consolidar_todos_los_ambientes()
            return IaCCostService.calcular_reporte_costos(amb)
        if name == "consultar_cumplimiento_ods":
            sec = str(arguments.get("sector", "Fintech"))
            paquete = ReportesTiempoService.generar_paquete_6_reportes(
                sector=sec,
                apk_scans_reales=self.apk_scans or None,
                controller=self.controller,
            )
            return calcular_indicador_ods_sector(
                current_findings=paquete["hechos_hallazgos_filtrados"],
                sector=sec,
            )
        if name == "comparar_apks":
            app_a = str(arguments.get("apk_base", "")).strip()
            app_b = str(arguments.get("apk_nueva", "")).strip()
            olap = self._get_olap_package()
            scans_all = olap["hechos_escaneos_filtrados"]
            hall_all = olap["hechos_hallazgos_filtrados"]
            find_scan = lambda q: next(
                (s for s in scans_all if q.lower() in str(s.get("file_name", "")).lower()),
                None,
            )
            sa, sb = find_scan(app_a), find_scan(app_b)
            if not sa or not sb:
                return {"error": f"No se encontraron ambas APKs solicitadas ({app_a}, {app_b})."}
            fa = [h for h in hall_all if str(h.get("scan_id")) == str(sa["scan_id"])]
            fb = [h for h in hall_all if str(h.get("scan_id")) == str(sb["scan_id"])]
            return ApkVersionComparator.compare(sa, fa, sb, fb)
        if name == "consultar_estadisticas_sql":
            dim = str(arguments.get("agrupar_por", "sector"))
            f_arg = {k: v for k, v in arguments.items() if k in ("anio", "sector", "origen_datos") and v}
            return {
                "estadisticas": self.db_engine.query_statistics(f_arg),
                "agrupacion": self.db_engine.query_group_by(dim, f_arg),
            }
        if name == "optimizar_presupuesto_remediacion":
            return self.db_engine.query_budget_optimization(
                budget_pen=arguments.get("presupuesto_pen"),
                max_hours=arguments.get("max_horas"),
                filtros={k: v for k, v in arguments.items() if k in ("anio", "sector", "severidad") and v},
            )
        if name == "consultar_artefactos_bd":
            return self.db_engine.query_artifacts_direct(
                search_term=arguments.get("buscar"),
                artifact_type=arguments.get("tipo"),
                limit=int(arguments.get("limite", 50)),
            )
        return {"error": f"Herramienta desconocida: {name}"}

    @staticmethod
    def _openai_tool_specs() -> List[Dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": "consultar_reporte_apks",
                    "description": "Obtiene un reporte individual y comparativo de N APKs (o todas) ordenados por recientes, mayor_riesgo, mas_seguras, mayor_rosi o mas_hallazgos.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "limite": {"type": "integer", "description": "Cantidad exacta de APKs (ej. 5 o 50 para todas)."},
                            "orden": {
                                "type": "string",
                                "enum": ["recientes", "antiguas", "mayor_riesgo", "mas_seguras", "mayor_rosi", "mas_hallazgos"],
                            },
                            "anio": {"type": "string"},
                            "sector": {"type": "string"},
                            "estado_sbs": {"type": "string", "enum": ["bloqueado", "aprobado"]},
                        },
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "comparar_apks",
                    "description": "Compara dos APKs o versiones en profundidad: veredicto, delta Security Score, SBS, MASVS L1, ALE P50, solucionadas, persistentes y regresiones.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "apk_base": {"type": "string", "description": "Nombre o fragmento de la APK base/anterior."},
                            "apk_nueva": {"type": "string", "description": "Nombre o fragmento de la APK nueva/actualizada."},
                        },
                        "required": ["apk_base", "apk_nueva"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "consultar_estadisticas_sql",
                    "description": "Ejecuta consultas SQL directas de agregación (GROUP BY sector, anio, severidad, masvs, cwe, tipo, regla_sbs, dictamen_sbs) y estadísticas globales.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "agrupar_por": {
                                "type": "string",
                                "enum": ["sector", "anio", "severidad", "masvs", "cwe", "tipo", "regla_sbs", "dictamen_sbs", "origen_datos"],
                            },
                            "anio": {"type": "integer"},
                            "sector": {"type": "string"},
                        },
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "optimizar_presupuesto_remediacion",
                    "description": "Calcula el subconjunto óptimo de vulnerabilidades a remediar dado un presupuesto en Soles (PEN) y/o un tope de horas de ingeniería.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "presupuesto_pen": {"type": "number"},
                            "max_horas": {"type": "number"},
                            "sector": {"type": "string"},
                            "severidad": {"type": "string"},
                        },
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "consultar_artefactos_bd",
                    "description": "Consulta directa en BD Relacional (Supabase + espejo SQL) de artefactos APK (URLs, IPs, certificados, permisos).",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "buscar": {"type": "string"},
                            "tipo": {"type": "string"},
                            "limite": {"type": "integer"},
                        },
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "consultar_reportes_temporales",
                    "description": "Consulta KPIs, riesgo FAIR/ALE, ROSI y cumplimiento SBS filtrados por anio, mes, dia, sector o aplicacion APK.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "anio": {"type": "string"},
                            "mes": {"type": "string"},
                            "sector": {"type": "string"},
                            "aplicacion": {"type": "string"},
                        },
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "consultar_costos_iac",
                    "description": "Consulta costos mensuales y anuales Cloud IaC (Azure + Supabase) en USD y PEN.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "ambiente": {"type": "string", "enum": ["dev", "staging", "prod", "todos"]},
                        },
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "consultar_cumplimiento_ods",
                    "description": "Consulta alineacion ODS y % de apps que cumplen OWASP MASVS L1.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "sector": {"type": "string", "enum": ["Fintech", "Salud", "Educacion"]},
                        },
                    },
                },
            },
        ]

    @staticmethod
    def _gemini_tool_specs() -> List[Dict[str, Any]]:
        return [
            {
                "functionDeclarations": [
                    spec["function"] for spec in RagAssistantService._openai_tool_specs()
                ]
            }
        ]

    def _try_llm_synthesis(
        self,
        question: str,
        context_blocks: List[str],
        structured_summary: str,
        history: Optional[List[Dict[str, Any]]] = None,
    ) -> Optional[Tuple[str, str]]:
        """
        Sintetiza la respuesta usando Gemini u OpenAI con historial conversacional,
        citas estrictas [doc_id] y Tool Calling agéntico conectado a AnzenCore.
        """
        gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
        openai_key = os.getenv("OPENAI_API_KEY", "").strip()
        if not gemini_key and not openai_key:
            return None

        system_prompt = (
            "Eres el asistente analitico RAG hibrido de AnzenCore. Trabajas en formato hibrido combinando: "
            "(1) BD Vectorial Qdrant + BM25 (evidencia semantica y documentacion) y "
            "(2) BD Relacional Supabase / Cubo OLAP / DWH Gold (datos estructurados, metricas y artefactos). "
            "Responde en espanol a cualquier pregunta del usuario con rigor, tablas Markdown cuando convenga "
            "y desglose individual por APK cuando pida varias apps. "
            "Incluye citas entre corchetes como [doc_id]. Nunca inventes cifras."
        )
        history_txt = ""
        if history:
            recent = [
                f"{m.get('role', 'user').upper()}: {str(m.get('content', ''))[:350]}"
                for m in history[-4:]
            ]
            history_txt = "Historial reciente:\n" + "\n".join(recent) + "\n\n"

        user_prompt = (
            f"{history_txt}"
            f"Pregunta actual del usuario: {question}\n\n"
            f"Datos exactos calculados por el motor OLAP:\n{structured_summary}\n\n"
            f"Fragmentos recuperados (citar con [doc_id]):\n" + "\n---\n".join(context_blocks[:6])
        )

        if gemini_key:
            try:
                model = os.getenv("GEMINI_MODEL", "gemini-2.0-flash")
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={gemini_key}"
                contents: List[Dict[str, Any]] = [
                    {"role": "user", "parts": [{"text": f"{system_prompt}\n\n{user_prompt}"}]}
                ]
                for _ in range(2):
                    resp = requests.post(
                        url,
                        json={
                            "contents": contents,
                            "tools": self._gemini_tool_specs(),
                            "generationConfig": {"temperature": 0.15, "maxOutputTokens": 1400},
                        },
                        timeout=16,
                    )
                    if not resp.ok:
                        break
                    cand = resp.json().get("candidates", [{}])[0]
                    parts = cand.get("content", {}).get("parts", [])
                    fn_calls = [p["functionCall"] for p in parts if "functionCall" in p]
                    if fn_calls:
                        contents.append({"role": "model", "parts": parts})
                        fn_responses = []
                        for fc in fn_calls:
                            tool_out = self._execute_agent_tool(fc.get("name", ""), fc.get("args", {}) or {})
                            fn_responses.append(
                                {
                                    "functionResponse": {
                                        "name": fc.get("name", ""),
                                        "response": {"result": tool_out},
                                    }
                                }
                            )
                        contents.append({"role": "user", "parts": fn_responses})
                        continue
                    text = "\n".join(p.get("text", "") for p in parts if p.get("text")).strip()
                    if text:
                        return text, "rag_gemini_agentic"
            except Exception:
                pass

        if openai_key:
            try:
                model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
                messages: List[Dict[str, Any]] = [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ]
                for _ in range(2):
                    resp = requests.post(
                        "https://api.openai.com/v1/chat/completions",
                        headers={"Authorization": f"Bearer {openai_key}"},
                        json={
                            "model": model,
                            "temperature": 0.15,
                            "messages": messages,
                            "tools": self._openai_tool_specs(),
                        },
                        timeout=16,
                    )
                    if not resp.ok:
                        break
                    msg = resp.json()["choices"][0]["message"]
                    tool_calls = msg.get("tool_calls") or []
                    if tool_calls:
                        messages.append(msg)
                        for tc in tool_calls:
                            fn = tc.get("function", {})
                            args = json.loads(fn.get("arguments") or "{}")
                            tool_out = self._execute_agent_tool(fn.get("name", ""), args)
                            messages.append(
                                {
                                    "role": "tool",
                                    "tool_call_id": tc.get("id"),
                                    "content": json.dumps(tool_out, ensure_ascii=False),
                                }
                            )
                        continue
                    text = (msg.get("content") or "").strip()
                    if text:
                        return text, "rag_openai_agentic"
            except Exception:
                pass

        return None

    def _resolve_relative_range(
        self, periodo_relativo: Optional[str]
    ) -> Tuple[Optional[datetime.date], Optional[datetime.date], Optional[str]]:
        """Resuelve rangos relativos ('ultimo_mes', 'ultima_semana', 'ultimo_trimestre', 'ultimo_anio') con datos reales."""
        if not periodo_relativo:
            return None, None, None

        olap_all = self._get_olap_package()
        fechas = sorted(
            {
                ReportesTiempoService._parse_fecha(s.get("fecha_iso"))
                for s in olap_all.get("hechos_escaneos_filtrados", [])
            }
        )
        hoy = datetime.date.today()
        fecha_ref = fechas[-1] if fechas else hoy

        if periodo_relativo == "ultimo_mes":
            ini_hoy = hoy - datetime.timedelta(days=30)
            if any(ini_hoy <= f <= hoy for f in fechas):
                return ini_hoy, hoy, f"Último mes ({ini_hoy.isoformat()} a {hoy.isoformat()})"
            ini_ref = fecha_ref - datetime.timedelta(days=30)
            return ini_ref, fecha_ref, f"Último mes con actividad ({ini_ref.isoformat()} a {fecha_ref.isoformat()})"

        if periodo_relativo == "ultima_semana":
            ini_hoy = hoy - datetime.timedelta(days=7)
            if any(ini_hoy <= f <= hoy for f in fechas):
                return ini_hoy, hoy, f"Última semana ({ini_hoy.isoformat()} a {hoy.isoformat()})"
            ini_ref = fecha_ref - datetime.timedelta(days=7)
            return ini_ref, fecha_ref, f"Última semana con actividad ({ini_ref.isoformat()} a {fecha_ref.isoformat()})"

        if periodo_relativo == "ultimo_trimestre":
            ini_hoy = hoy - datetime.timedelta(days=90)
            if any(ini_hoy <= f <= hoy for f in fechas):
                return ini_hoy, hoy, f"Último trimestre ({ini_hoy.isoformat()} a {hoy.isoformat()})"
            ini_ref = fecha_ref - datetime.timedelta(days=90)
            return ini_ref, fecha_ref, f"Último trimestre con actividad ({ini_ref.isoformat()} a {fecha_ref.isoformat()})"

        if periodo_relativo == "ultimo_anio":
            anio_ref = fecha_ref.year
            return datetime.date(anio_ref, 1, 1), datetime.date(anio_ref, 12, 31), f"Último año ({anio_ref})"

        return None, None, None

    def _query_relational_direct(
        self,
        query: str,
        filtros: Dict[str, Any],
        escaneos_filtrados: List[Dict[str, Any]],
        hallazgos_filtrados: List[Dict[str, Any]],
    ) -> Tuple[List[str], int]:
        """
        Consulta estructurada directa sobre los registros de la BD Relacional
        (Supabase apk_scans, apk_findings, apk_artifacts, vulnerabilidades, map_categoria_ods)
        y DWH Gold para complementar la recuperación vectorial de Qdrant.
        """
        q_toks = set(_tokenize(query, expand_synonyms=True))
        if not q_toks:
            return [], 0

        matches: List[Tuple[int, str]] = []

        # 1. Artefactos de Supabase (URLs, IPs, certificados, permisos)
        for art in self._apk_artifacts:
            txt = f"{art.get('artifact_type', '')} {art.get('artifact_value', '')} {art.get('file_name', '')} {art.get('source_file', '')}"
            ov = len(q_toks & set(_tokenize(txt)))
            if ov > 0 or any(k in q_toks for k in ("artefacto", "url", "urls", "ip", "ips", "certificado", "permiso")):
                matches.append(
                    (
                        ov + 2,
                        f"[BD Relacional · apk_artifacts] **{art.get('file_name', 'APK')}** · `{art.get('artifact_type', 'info')}`: `{art.get('artifact_value', '')}`",
                    )
                )

        # 2. Hallazgos en tiempo real filtrados
        for h in hallazgos_filtrados[:25]:
            txt = f"{h.get('titulo_hallazgo', '')} {h.get('finding_type', '')} {h.get('cwe_id', '')} {h.get('file_name', '')} {h.get('masvs_categoria', '')}"
            ov = len(q_toks & set(_tokenize(txt)))
            if ov >= 2 or filtros.get("cwe_id") or filtros.get("tipo_vulnerabilidad"):
                matches.append(
                    (
                        ov + 1,
                        f"[BD Relacional/OLAP · hallazgo] **{h.get('titulo_hallazgo')}** (`{h.get('file_name')}` · {h.get('severidad')} · `{h.get('cwe_id')}` · CVSS `{h.get('cvss_score')}` · ALE P50 `S/. {h.get('ale_p50_pen', 0):,.2f}`)",
                    )
                )

        # 3. Escaneos APK
        for s in escaneos_filtrados[:15]:
            txt = f"{s.get('file_name', '')} {s.get('package_name', '')} {s.get('sector', '')} {s.get('dictamen_sbs', '')}"
            ov = len(q_toks & set(_tokenize(txt)))
            if ov >= 1:
                matches.append(
                    (
                        ov + 1,
                        f"[BD Relacional/OLAP · scan] **{s.get('file_name')}** ({s.get('fecha_iso')} · {s.get('sector')}): `{s.get('total_hallazgos')}` hallazgos, SBS `{s.get('score_sbs_pct')}%`, ALE P50 `S/. {s.get('ale_p50_pen', 0):,.2f}`",
                    )
                )

        # 4. Reportes de Agente Móvil
        for r in self.reports[:20]:
            txt = f"{r.get('vulnerabilidad', '')} {r.get('dispositivo', '')} {r.get('nivel', '')} {r.get('detalle', '')}"
            ov = len(q_toks & set(_tokenize(txt)))
            if ov >= 1:
                matches.append(
                    (
                        ov + 1,
                        f"[BD Relacional · agente] **{r.get('vulnerabilidad', 'Hallazgo')}** ({r.get('nivel', 'Info')}) en `{r.get('dispositivo', 'Dispositivo')}`",
                    )
                )

        # 5. KB Técnica de Remediación
        for kb_k, kb_v in APK_FINDING_KB.items():
            txt = f"{kb_k} {kb_v.get('title', '')} {kb_v.get('cwe', '')} {kb_v.get('recommendation', '')}"
            ov = len(q_toks & set(_tokenize(txt)))
            if ov >= 2:
                matches.append(
                    (
                        ov,
                        f"[KB Técnica · {kb_v.get('cwe', kb_k)}] **{kb_v.get('title', kb_k)}**: {kb_v.get('recommendation', '')[:190]}",
                    )
                )

        matches.sort(key=lambda x: x[0], reverse=True)
        dedup_lines: List[str] = []
        seen_l: set[str] = set()
        for _, line in matches:
            if line not in seen_l:
                seen_l.add(line)
                dedup_lines.append(line)
            if len(dedup_lines) >= 6:
                break
        return dedup_lines, len(matches)

    @staticmethod
    def _synthesize_hybrid_prose(
        query: str,
        retrieved: List[Tuple[RagDocument, float]],
        rel_lines: List[str],
        kpis: Dict[str, Any],
        escaneos_filtrados: List[Dict[str, Any]],
        hallazgos_filtrados: List[Dict[str, Any]],
        periodo_desc: str,
    ) -> str:
        """
        Genera una respuesta abierta en formato híbrido combinando evidencia semántica
        recuperada (BD Vectorial Qdrant + BM25) y hechos de la BD Relacional/OLAP.
        """
        q_tokens = set(_tokenize(query, expand_synonyms=True))
        scored_passages: List[Tuple[float, str]] = []
        seen_keys: set[str] = set()

        for doc, doc_score in retrieved:
            raw_sents = re.split(r"(?<=[.!?])\s+|\n+", doc.content)
            for sent in raw_sents:
                s_clean = re.sub(r"\s+", " ", sent).strip(" -*#|")
                if len(s_clean) < 25:
                    continue
                key = _normalize_text(s_clean)[:90]
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                s_toks = set(_tokenize(s_clean, expand_synonyms=True))
                overlap = len(q_tokens & s_toks)
                p_score = overlap * 2.0 + doc_score * 0.35
                if doc.category in ("documentacion", "kb_tecnica", "etl_dwh", "artefactos"):
                    p_score += 0.4
                scored_passages.append(
                    (p_score, f"[{doc.doc_id}] **{doc.title}**: {s_clean[:360]}")
                )

        scored_passages.sort(key=lambda x: x[0], reverse=True)
        top_passages = [txt for _, txt in scored_passages[:5]]

        parts: List[str] = [f"### 🧩 Respuesta Híbrida Contextual — {periodo_desc}"]
        if top_passages:
            parts.append(
                "**1. Respuesta Semántica y Documental (BD Vectorial Qdrant + BM25 · RRF/MMR):**\n"
                + "\n".join(f"- {p}" for p in top_passages)
            )
        if rel_lines:
            parts.append(
                "**2. Registros Estructurados (BD Relacional Supabase / Cubo OLAP / DWH):**\n"
                + "\n".join(f"- {rl}" for rl in rel_lines[:5])
            )
        parts.append(
            f"**3. Contexto Analítico Relacional Activo:** `{len(escaneos_filtrados)}` APKs y `{len(hallazgos_filtrados)}` hallazgos "
            f"| Security Score **{kpis.get('security_score_periodo', 0)}/100 ({kpis.get('calificacion_periodo', 'N/A')})** "
            f"| ALE P50 `S/. {kpis.get('ale_p50_total_pen', 0):,.2f}` | ROSI `{kpis.get('rosi_global_pct', 0):,.1f}%`."
        )
        return "\n\n".join(parts)

    def _compute_answer_and_package(
        self,
        question: str,
        top_k: int = 5,
        history: Optional[List[Dict[str, Any]]] = None,
    ) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
        """Responde en lenguaje natural en formato híbrido (BD Vectorial Qdrant + BD Relacional/OLAP) y genera Dashboard acorde al prompt."""
        clean_q = (question or "").strip()
        if not clean_q:
            return (
                {
                    "respuesta": (
                        "Escribe una consulta en lenguaje natural sobre tus auditorías APK, reportes individuales de N APKs, "
                        "comparativas, planes de remediación, métricas de seguridad, riesgo FAIR/ROSI, cumplimiento SBS/ODS, "
                        "artefactos Supabase, ETL Lakehouse, Qdrant Local o costos IaC — y recibirás respuesta híbrida + dashboard."
                    ),
                    "intencion": "vacia",
                    "intenciones": ["vacia"],
                    "modo_generacion": "rag_local",
                    "filtros_detectados": {},
                    "consulta_reescrita": None,
                    "fuentes": [],
                    "metricas_clave": {},
                    "pdf_disponible": False,
                    "pdf_filename": None,
                    "periodo_etiqueta": "",
                    "hibrido_meta": {},
                    "dashboard": None,
                },
                None,
            )

        retrieval_q, filtros, rewritten_q = self._contextualize_with_history(clean_q, history)
        intents = self._detect_intents(retrieval_q, filtros=filtros)
        primary_intent = intents[0]
        retrieved = self.retrieve(retrieval_q, top_k=top_k, filtros=filtros)

        fecha_ini, fecha_fin, rel_label = self._resolve_relative_range(filtros.get("periodo_relativo"))
        if fecha_ini and fecha_fin:
            filtros["fecha_inicio"] = fecha_ini.isoformat()
            filtros["fecha_fin"] = fecha_fin.isoformat()

        # Consulta OLAP base (si hay múltiples apps/años/sectores, filtramos después para conservarlos todos)
        single_app_filter = (
            filtros.get("aplicacion", "Todas")
            if len(filtros.get("aplicaciones") or []) <= 1
            else "Todas"
        )
        paquete_base = ReportesTiempoService.generar_paquete_6_reportes(
            anio=filtros.get("anio", "Todos"),
            mes=filtros.get("mes", "Todos"),
            dia=filtros.get("dia", "Todos"),
            fecha_inicio=fecha_ini,
            fecha_fin=fecha_fin,
            sector=filtros.get("sector", "Todos"),
            aplicacion=single_app_filter,
            apk_scans_reales=self.apk_scans or None,
            controller=self.controller,
        )

        # Aplicar filtros flexibles avanzados (N APKs, orden, múltiples apps, estado SBS/MASVS, severidad, CWE, umbrales, negaciones)
        escaneos_filtrados, hallazgos_filtrados = self._filter_and_sort_scans_and_findings(
            paquete_base["hechos_escaneos_filtrados"],
            paquete_base["hechos_hallazgos_filtrados"],
            filtros,
        )
        needs_rebuild = any(
            k in filtros
            for k in (
                "limite", "aplicaciones", "anios_comparar", "sectores_comparar",
                "estado_sbs", "estado_masvs", "severidad", "cwe_id",
                "tipo_vulnerabilidad", "orden", "origen_datos",
                "min_score", "max_score", "min_cvss", "max_cvss",
                "min_hallazgos", "max_hallazgos", "min_ale", "min_rosi",
                "sin_criticos", "excluir_severidad", "excluir_tipo_vulnerabilidad",
            )
        )
        paquete = (
            self._rebuild_filtered_package(paquete_base, escaneos_filtrados, hallazgos_filtrados)
            if needs_rebuild
            else paquete_base
        )
        # Sincronizar listas filtradas recalculadas para que KPIs y tablas coincidan 100%
        escaneos_filtrados = paquete["hechos_escaneos_filtrados"]
        hallazgos_filtrados = paquete["hechos_hallazgos_filtrados"]

        kpis = paquete["kpis_periodo"]
        periodo_desc = rel_label or self._format_filter_desc(filtros)

        # Búsqueda estructurada directa en BD Relacional / SQL / Supabase / OLAP
        rel_lines, rel_match_count = self._query_relational_direct(
            retrieval_q, filtros, escaneos_filtrados, hallazgos_filtrados
        )
        sql_queries_executed: List[str] = []
        live_supabase_queried = bool(self._relational_db_status.get("supabase_connected"))

        # Si consulta artefactos/URLs/IPs/certificados, consultar también en vivo vía HybridDatabaseEngine
        if any(k in _normalize_text(clean_q) for k in ("artefacto", "url", "urls", "ip", "ips", "certificado", "permiso", "endpoint", "dominio")):
            art_res = self.db_engine.query_artifacts_direct(filtros=filtros, limit=50)
            if art_res.get("sql"):
                sql_queries_executed.append(art_res["sql"])
            if art_res.get("live_supabase_queried"):
                live_supabase_queried = True
            for a_row in art_res.get("rows", [])[:6]:
                line_a = f"[BD SQL Directa · apk_artifacts] **{a_row.get('file_name', 'APK')}** · `{a_row.get('artifact_type', 'info')}`: `{a_row.get('artifact_value', '')}`"
                if line_a not in rel_lines:
                    rel_lines.insert(0, line_a)
                    rel_match_count += 1

        # Detección de consulta fuera de dominio (verifica AMBAS ramas: BD Vectorial + BD Relacional)
        has_domain_tokens = any(_tokenize(clean_q, expand_synonyms=True))
        ret_stats = self._last_retrieval_stats
        weak_signal = (
            ret_stats.get("max_overlap_ratio", 0.0) < 0.34
            and ret_stats.get("max_cos", 0.0) < 0.18
            and ret_stats.get("max_qdrant_score", 0.0) < 0.32
            and rel_match_count == 0
        )
        if (
            primary_intent == "consulta_general"
            and not filtros
            and (not has_domain_tokens or weak_signal)
        ):
            out_of_scope_msg = (
                "No encontré evidencia directa en la BD Vectorial (Qdrant) ni en la BD Relacional/DWH de **AnzenCore** para responder con certeza esa consulta.\n\n"
                "Puedo ayudarte con datos verificados y dashboards dinámicos sobre:\n"
                "- **Reportes flexibles de APKs** (ej. *\"Hazme un reporte de 5 APKs\"*, *\"Top 3 apps más riesgosas\"*, *\"Apps bloqueadas por SBS\"*)\n"
                "- **Comparativas** (entre APKs, versiones, años 2024–2026, sectores o ambientes cloud)\n"
                "- **Planes de Remediación DevSecOps** y detalle de vulnerabilidades (`CVSS`, `CWE`, `OWASP MASVS`)\n"
                "- **Riesgo Financiero FAIR / Monte Carlo** (`ALE P10/P50/P90`) y **ROSI**\n"
                "- **Cumplimiento Regulatorio** (`SBS N° 504-2021`, `PCI-DSS v4.0`, `ODS`)\n"
                "- **Costos Cloud FinOps IaC** (`dev`, `staging`, `prod`), **Artefactos APK / Supabase**, **ETL Lakehouse**, **Qdrant Local** y **MCP**"
            )
            return (
                {
                    "respuesta": out_of_scope_msg,
                    "intencion": "fuera_de_dominio",
                    "intenciones": ["fuera_de_dominio"],
                    "modo_generacion": "rag_local",
                    "filtros_detectados": filtros,
                    "consulta_reescrita": rewritten_q,
                    "fuentes": self._format_sources(retrieved, self._last_doc_channels),
                    "metricas_clave": {},
                    "pdf_disponible": False,
                    "pdf_filename": None,
                    "periodo_etiqueta": "",
                    "hibrido_meta": {
                        "formato": "hibrido_vectorial_relacional",
                        "qdrant_hits": int(ret_stats.get("qdrant_hits", 0)),
                        "bm25_hits": int(ret_stats.get("bm25_hits", 0)),
                        "registros_relacionales": 0,
                    },
                    "dashboard": None,
                },
                None,
            )

        sections: List[str] = []
        metricas_clave: Dict[str, Any] = {}
        comparison_detail: Optional[Dict[str, Any]] = None
        sql_analytics_payload: Optional[Dict[str, Any]] = None
        budget_plan_payload: Optional[Dict[str, Any]] = None

        for intent in intents:
            if intent == "reporte_apks":
                sec_txt, m_apks = self._render_reporte_apks_section(
                    escaneos_filtrados, hallazgos_filtrados, kpis, filtros, periodo_desc
                )
                sections.append(sec_txt)
                metricas_clave.update(m_apks)
                if filtros.get("todos") or filtros.get("solicita_tabla_completa"):
                    master_sql = self.db_engine.query_master_apk_table(filtros)
                    sql_queries_executed.append(master_sql["sql"])

            elif intent == "comparativa":
                sec_txt, m_cmp, comp_obj = self._render_comparativa_section(
                    escaneos_filtrados, hallazgos_filtrados, filtros, periodo_desc
                )
                sections.append(sec_txt)
                metricas_clave.update(m_cmp)
                if comp_obj is not None:
                    comparison_detail = comp_obj

            elif intent == "analitica_agregada":
                sec_txt, m_sql, sql_p = self._render_analitica_agregada_section(
                    filtros, periodo_desc
                )
                sections.append(sec_txt)
                metricas_clave.update(m_sql)
                sql_analytics_payload = sql_p
                if sql_p.get("sql"):
                    sql_queries_executed.append(sql_p["sql"])

            elif intent == "optimizacion_presupuesto":
                sec_txt, m_bud, bud_p = self._render_optimizacion_presupuesto_section(
                    filtros, periodo_desc
                )
                sections.append(sec_txt)
                metricas_clave.update(m_bud)
                budget_plan_payload = bud_p
                if bud_p.get("sql"):
                    sql_queries_executed.append(bud_p["sql"])

            elif intent == "resumen_dashboard" and not any(s.startswith("### 📱") for s in sections):
                sec_txt, m_dash = self._render_resumen_dashboard_section(
                    escaneos_filtrados, hallazgos_filtrados, kpis, filtros, periodo_desc
                )
                sections.append(sec_txt)
                metricas_clave.update(m_dash)

            elif intent == "remediacion_priorizada" and not any(s.startswith("### 🎯") for s in sections):
                sec_txt, m_rem = self._render_remediacion_section(
                    hallazgos_filtrados, filtros, periodo_desc
                )
                sections.append(sec_txt)
                metricas_clave.update(m_rem)

            elif intent == "vector_qdrant":
                q_stat = self.get_vector_store_status()
                sections.append(
                    "### 🧠 Base de Datos Vectorial — Qdrant Local\n"
                    f"- **Estado:** {'✅ Activo y sincronizado' if q_stat['connected'] else '⚠️ Sin conexión (respaldo local activo)'}\n"
                    f"- **Modo:** `{q_stat['mode']}` (`{q_stat['storage_engine']}`)\n"
                    f"- **Ubicación / Host:** `{q_stat.get('local_path') or q_stat.get('host')}`\n"
                    f"- **Motor de recuperación activo:** `{q_stat['motor_recuperacion']}`\n"
                    f"- **Colección:** `{q_stat['collection']}` | **Dimensión:** `{q_stat['vector_size']}D` | "
                    f"**Embedder:** `{q_stat['embedding_backend']}`\n"
                    f"- **Puntos persistidos:** `{q_stat['points_count']}` (docs indexados: `{len(self.documents)}`)\n"
                    + (f"- **Detalle:** `{q_stat['last_error']}`\n" if q_stat.get("last_error") else "")
                    + "- **Uso:** Funciona 100% en local sin credenciales (`QDRANT_PATH=data/qdrant_local`) o apuntando a Docker local (`QDRANT_URL=http://localhost:6333`)."
                )
                metricas_clave.update({"qdrant_connected": q_stat["connected"], "qdrant_points": q_stat["points_count"]})

            elif intent == "agente_dispositivos":
                if self.reports:
                    lim_a = min(int(filtros.get("limite") or 8), len(self.reports))
                    rep_lines = "\n".join(
                        f"- **[{r.get('nivel', 'Info')}] {r.get('vulnerabilidad', 'Hallazgo')}** "
                        f"en `{r.get('dispositivo', 'Dispositivo')}` — {str(r.get('detalle', r.get('descripcion', '')))[:140]}"
                        for r in self.reports[:lim_a]
                    )
                    sections.append(
                        f"### 📡 Reportes del Agente Móvil / Escaneo de Dispositivos ({len(self.reports)} registros)\n"
                        f"{rep_lines}"
                    )
                    metricas_clave.update({"reportes_agente": len(self.reports)})
                else:
                    sections.append(
                        "### 📡 Reportes del Agente Móvil / Dispositivos\n"
                        "No hay reportes del agente cargados en esta sesión. Puedes ejecutar un escaneo manual "
                        "desde la vista **Escáner** o conectar el agente móvil Android para registrar dispositivos."
                    )

            elif intent == "finops_costos":
                env = filtros.get("ambiente")
                consolidado = IaCCostService.consolidar_todos_los_ambientes()
                if env and env in consolidado:
                    rep = consolidado[env]
                    top_res = sorted(rep["recursos"], key=lambda x: x["costo_mensual_usd"], reverse=True)[:3]
                    res_lines = "\n".join(
                        f"- **{r['servicio_cloud']}**: `${r['costo_mensual_usd']:,.2f} USD/mes` (`S/. {r['costo_mensual_pen']:,.2f}`)"
                        for r in top_res
                    )
                    sections.append(
                        f"### ☁️ Costos Cloud IaC — Ambiente `{env.upper()}`\n"
                        f"- **Costo mensual total:** `${rep['total_mensual_usd']:,.2f} USD` (**S/. {rep['total_mensual_pen']:,.2f} PEN**)\n"
                        f"- **Costo anual proyectado:** `${rep['total_anual_usd']:,.2f} USD` (**S/. {rep['total_anual_pen']:,.2f} PEN**)\n"
                        f"- **Desglose:** Azure `${rep['subtotal_azure_mensual_usd']:,.2f} USD` + Supabase DWH `${rep['subtotal_dwh_mensual_usd']:,.2f} USD`\n"
                        f"- **Ahorro Serverless vs AKS:** `{rep['comparativa_finops'][0]['ahorro_vs_aks_pct']:.1f}%`\n\n"
                        f"**Principales componentes:**\n{res_lines}"
                    )
                    metricas_clave.update({
                        "ambiente": env,
                        "costo_mensual_usd": rep["total_mensual_usd"],
                        "costo_mensual_pen": rep["total_mensual_pen"],
                    })
                else:
                    sections.append(
                        "### ☁️ Resumen FinOps Multi-Ambiente (Terraform / Infracost)\n"
                        f"- **Desarrollo (`dev`):** `${consolidado['dev']['total_mensual_usd']:,.2f} USD/mes` (`S/. {consolidado['dev']['total_mensual_pen']:,.2f}`)\n"
                        f"- **Pre-Producción (`staging`):** `${consolidado['staging']['total_mensual_usd']:,.2f} USD/mes` (`S/. {consolidado['staging']['total_mensual_pen']:,.2f}`)\n"
                        f"- **Producción (`prod`):** `${consolidado['prod']['total_mensual_usd']:,.2f} USD/mes` (`S/. {consolidado['prod']['total_mensual_pen']:,.2f}`)\n"
                        f"- **Portafolio total (3 ambientes):** `${consolidado['total_portafolio_mensual_usd']:,.2f} USD/mes` "
                        f"(**S/. {consolidado['total_portafolio_mensual_pen']:,.2f} PEN/mes** | Ahorro serverless `{consolidado['prod']['comparativa_finops'][0]['ahorro_vs_aks_pct']:.1f}%` vs AKS)."
                    )
                    metricas_clave.update({
                        "prod_mensual_usd": consolidado["prod"]["total_mensual_usd"],
                        "portafolio_mensual_pen": consolidado["total_portafolio_mensual_pen"],
                    })

            elif intent == "sostenibilidad_ods":
                sec = filtros.get("sector", "Fintech")
                cfg = CONFIG_ODS_SECTOR[sec]
                sections.append(
                    f"### 🌍 Alineación Sostenibilidad ODS — Sector {sec} ({periodo_desc})\n"
                    f"- **ODS Transversales:** ODS 9 (Infraestructura Resiliente) y ODS 16 (Instituciones Sólidas)\n"
                    f"- **ODS Sectorial Dinámico:** **{cfg['ods_nombre']}** — {cfg['enfoque']}\n"
                    f"- **Indicador `% Apps que cumplen OWASP MASVS L1`:** **{kpis['tasa_masvs_l1_pct']:.1f}%** "
                    f"sobre `{kpis['total_escaneos']}` auditorías analizadas.\n"
                    f"- **Meta ONU:** {cfg['meta_onu']}"
                )
                metricas_clave.update({
                    "sector": sec,
                    "ods_sectorial": cfg["ods_codigo"],
                    "tasa_masvs_l1_pct": kpis["tasa_masvs_l1_pct"],
                })

            elif intent == "cumplimiento_sbs":
                rpt_sbs = paquete["reportes"]["reporte_4_cumplimiento_sbs"]
                bloqueadas = [r for r in rpt_sbs if "BLOQUEADO" in r["Apto Producción"]]
                aprobadas = len(rpt_sbs) - len(bloqueadas)
                lim_sbs = min(int(filtros.get("limite") or 6), len(rpt_sbs))
                ejemplos = "\n".join(
                    f"- **{r['Aplicación APK']}** ({r['Fecha Evaluación']}): Score `{r['Score Cumplimiento SBS (%)']}%` — {r['Dictamen Pase a Producción']}"
                    for r in rpt_sbs[:lim_sbs]
                )
                sections.append(
                    f"### 🏦 Auditoría Regulatoria Res. SBS N° 504-2021 y PCI-DSS v4.0 ({periodo_desc})\n"
                    f"- **Tasa de aprobación a producción:** **{kpis['tasa_aprobacion_sbs_pct']:.1f}%** (`{aprobadas}` aptas / `{len(bloqueadas)}` bloqueadas)\n"
                    f"- **Reglas evaluadas:** `FINTECH-01` a `FINTECH-05` (4 bloqueantes críticas + 1 alta)\n\n"
                    f"**Evaluaciones ({lim_sbs} mostradas):**\n{ejemplos or '- Sin evaluaciones en el rango seleccionado.'}"
                )
                metricas_clave.update({
                    "tasa_aprobacion_sbs_pct": kpis["tasa_aprobacion_sbs_pct"],
                    "apps_bloqueadas": len(bloqueadas),
                })

            elif intent in ("financiero_rosi", "riesgo_fair") and not any(
                s.startswith("### 💰") for s in sections
            ):
                lim_top = min(int(filtros.get("limite") or 4), 10)
                top_rosi = sorted(
                    hallazgos_filtrados,
                    key=lambda x: x["perdida_evitada_pen"],
                    reverse=True,
                )[:lim_top]
                top_lines = "\n".join(
                    f"- **{h['titulo_hallazgo']}** (`{h['file_name']}`): Costo `S/. {h['costo_remediacion_pen']:,.2f}` → "
                    f"Pérdida Evitada **S/. {h['perdida_evitada_pen']:,.2f}** (ROSI `{h['rosi_porcentaje']:,.1f}%`)"
                    for h in top_rosi
                )
                sections.append(
                    f"### 💰 Análisis Financiero FAIR / Monte Carlo y ROSI ({periodo_desc})\n"
                    f"- **Mejor Escenario (ALE P10):** `S/. {kpis['ale_p10_total_pen']:,.2f}`\n"
                    f"- **Riesgo Esperado (ALE P50):** **S/. {kpis['ale_p50_total_pen']:,.2f}**\n"
                    f"- **Peor Escenario (ALE P90):** `S/. {kpis['ale_p90_total_pen']:,.2f}`\n"
                    f"- **Inversión Total de Remediación:** `S/. {kpis['costo_remediacion_total_pen']:,.2f}` ({kpis['horas_ingenieria_total']} h de ingeniería)\n"
                    f"- **Pérdida Anual Evitada (ΔALE):** **S/. {kpis['perdida_evitada_total_pen']:,.2f}** | **ROSI Global:** `{kpis['rosi_global_pct']:,.1f}%`\n\n"
                    f"**Top {len(top_rosi)} remediaciones por impacto económico:**\n{top_lines or '- Sin hallazgos en el período.'}"
                )
                metricas_clave.update({
                    "ale_p50_pen": kpis["ale_p50_total_pen"],
                    "perdida_evitada_pen": kpis["perdida_evitada_total_pen"],
                    "rosi_global_pct": kpis["rosi_global_pct"],
                })

            elif intent == "etl_lakehouse":
                dwh_kpis = DWHClient().get_executive_kpis()
                sections.append(
                    "### 🏛️ Pipeline ETL & Data Lakehouse Medallion (ADLS Gen2 + DWH)\n"
                    "- **Capas Medallion:** `Bronze` (raw JSON) → `Silver` (normalización OWASP/CVSS) → `Gold` (Esquema Estrella).\n"
                    "- **Orquestación:** Azure Data Factory (`adf-anzencore-prod`), Event Grid y cron diario `02:00 UTC` (`.github/workflows/etl-cron.yml`) con upsert idempotente SHA-256.\n"
                    f"- **Último lote Gold:** `{kpis['total_escaneos']}` apps consolidadas en cubo OLAP (`{dwh_kpis.get('total_aplicaciones_analizadas', 0)}` en snapshot Gold local)."
                )
                metricas_clave.update({"total_escaneos_olap": kpis["total_escaneos"]})

            elif intent == "reportes_temporales" and not any(s.startswith("### 📱") for s in sections):
                r1 = paquete["reportes"]["reporte_1_evolucion_riesgo_ale"]
                periodos_txt = "\n".join(
                    f"- **{row['Periodo (Año-Mes)']}** ({row['Trimestre']}): `{row['Hallazgos Detectados']}` hallazgos | "
                    f"ALE P50: **S/. {row['ALE P50 Esperado (PEN)']:,.2f}** | P90: `S/. {row['ALE P90 Catastrófico (PEN)']:,.2f}`"
                    for row in r1[-5:]
                )
                apps_resumen = "\n".join(
                    f"- `{s['file_name']}` ({s['fecha_iso']} · {s['sector']}): `{s['total_hallazgos']}` hallazgos | "
                    f"ALE P50 `S/. {s['ale_p50_pen']:,.2f}` | SBS `{s['score_sbs_pct']}%`"
                    for s in escaneos_filtrados[:5]
                )
                sections.append(
                    f"### 📅 Reporte Analítico Temporal ({periodo_desc})\n"
                    f"- **Auditorías evaluadas:** `{kpis['total_escaneos']}` | **Hallazgos:** `{len(hallazgos_filtrados)}` "
                    f"(Densidad: `{kpis.get('densidad_hallazgos_por_app', 0):.2f}` hallazgos/app)\n"
                    f"- **Security Score del período:** **{kpis.get('security_score_periodo', 0)}/100** "
                    f"(Calificación `{kpis.get('calificacion_periodo', 'N/A')}`) | CVSS Promedio: `{kpis.get('cvss_promedio_periodo', 0)}`\n"
                    f"- **Riesgo Esperado (ALE P50):** **S/. {kpis['ale_p50_total_pen']:,.2f}** | ROSI: `{kpis['rosi_global_pct']:,.1f}%`\n\n"
                    f"**Evolución por período (últimos cortes):**\n{periodos_txt or '- No existen registros para esa fecha exacta.'}\n\n"
                    f"**APKs recientes incluidos:**\n{apps_resumen or '- Sin aplicaciones en el rango.'}"
                )
                metricas_clave.update({
                    "total_escaneos": kpis["total_escaneos"],
                    "total_hallazgos": len(hallazgos_filtrados),
                    "ale_p50_pen": kpis["ale_p50_total_pen"],
                })

            elif intent in ("documentacion_tecnica", "consulta_general") and not sections:
                sections.append(
                    self._synthesize_hybrid_prose(
                        clean_q,
                        retrieved,
                        rel_lines,
                        kpis,
                        escaneos_filtrados,
                        hallazgos_filtrados,
                        periodo_desc,
                    )
                )
                metricas_clave.update({
                    "security_score": kpis.get("security_score_periodo", 0),
                    "total_escaneos": len(escaneos_filtrados),
                    "total_hallazgos": len(hallazgos_filtrados),
                    "coincidencias_bd_relacional": rel_match_count,
                })

            elif intent == "metricas_seguridad" and not any(s.startswith("### 📱") for s in sections):
                if any(s.startswith("### 🛡️") for s in sections):
                    continue
                portfolio_user = (
                    SecurityMetricsService.calculate_portfolio_metrics(self.apk_scans, self.reports)
                    if self.apk_scans
                    else None
                )
                user_block = ""
                if portfolio_user:
                    user_block = (
                        f"\n**Tu portafolio activo en sesión:** `{portfolio_user['total_escaneos']}` escaneos, "
                        f"Security Score promedio **{portfolio_user['security_score_promedio']}/100 ({portfolio_user['calificacion_portafolio']})**, "
                        f"estado **{portfolio_user['estado_postura']}**.\n"
                    )
                lim_h = min(int(filtros.get("limite") or 6), 12)
                filtered_list = "\n".join(
                    f"- **{h['titulo_hallazgo']}** (`{h['file_name']}` · {h['severidad']} · `{h['cwe_id']}` · "
                    f"CVSS `{h['cvss_score']}` · ALE P50 `S/. {h['ale_p50_pen']:,.2f}`)"
                    for h in hallazgos_filtrados[:lim_h]
                )
                sections.append(
                    f"### 🛡️ Consulta RAG — Postura y Hallazgos de AnzenCore ({periodo_desc})\n"
                    f"- **Postura del subconjunto:** Security Score **{kpis.get('security_score_periodo', 0)}/100 ({kpis.get('calificacion_periodo', 'N/A')})**, "
                    f"CVSS promedio `{kpis.get('cvss_promedio_periodo', 0)}` (máx. `{kpis.get('cvss_maximo_periodo', 0)}`), "
                    f"Índice de Riesgo Ponderado (WRI): `{kpis.get('indice_riesgo_ponderado', 0)}`, "
                    f"Ratio Crítico/Alto: `{kpis.get('ratio_critico_alto_pct', 0)}%`.\n"
                    f"- **Hallazgos coincidentes:** `{len(hallazgos_filtrados)}` en `{len(escaneos_filtrados)}` APKs | "
                    f"**ALE P50:** `S/. {kpis['ale_p50_total_pen']:,.2f}` (ROSI `{kpis['rosi_global_pct']:,.1f}%`)."
                    f"{user_block}\n"
                    f"**Detalle filtrado ({min(lim_h, len(hallazgos_filtrados))} de {len(hallazgos_filtrados)}):**\n"
                    f"{filtered_list or '- Sin hallazgos específicos con esos filtros.'}"
                )
                metricas_clave.update({
                    "security_score": kpis.get("security_score_periodo", 0),
                    "cvss_promedio": kpis.get("cvss_promedio_periodo", 0),
                    "total_hallazgos": len(hallazgos_filtrados),
                })

        # Anexar extractos relevantes y trazabilidad en Formato Híbrido (BD Vectorial Qdrant + BD Relacional)
        v_status = self.get_vector_store_status()
        motor_evidencia = (
            f"Formato Híbrido: BD Vectorial Qdrant Local ({v_status['storage_engine']}) + BM25 + "
            f"BD Relacional ({self._relational_db_status['source_mode']})"
            if v_status["connected"]
            else f"Formato Híbrido: BM25 + Similitud Vectorial + BD Relacional ({self._relational_db_status['source_mode']})"
        )
        if primary_intent not in ("documentacion_tecnica", "consulta_general"):
            evidence_sents = self._extract_relevant_sentences(retrieval_q, retrieved, max_sentences=3)
            if evidence_sents:
                sections.append(
                    f"**Evidencia recuperada ({motor_evidencia}):**\n"
                    + "\n".join(f"- {line}" for line in evidence_sents)
                )

        structured = "\n\n".join(sections)
        context_blocks = [
            f"[{doc.doc_id} | {doc.source} | origin={(doc.metadata or {}).get('db_origin', 'olap')}] {doc.title}: {doc.content}"
            for doc, _ in retrieved
        ]
        if rel_lines:
            context_blocks.append("[bd_relacional_directa] " + " | ".join(rel_lines[:4]))

        llm_res = self._try_llm_synthesis(
            clean_q,
            context_blocks,
            structured,
            history=history,
        )
        if llm_res:
            respuesta_final, modo = llm_res
        else:
            respuesta_final, modo = structured, "rag_local"

        formatted_sources = self._format_sources(retrieved, self._last_doc_channels)
        count_live_f = sum(1 for s in escaneos_filtrados if s.get("origen_datos") == "supabase_live")
        count_dwh_f = len(escaneos_filtrados) - count_live_f
        hybrid_meta = {
            "formato": "hibrido_vectorial_relacional",
            "bd_vectorial": v_status.get("storage_engine", "local"),
            "qdrant_connected": bool(v_status.get("connected")),
            "qdrant_points": int(v_status.get("points_count", 0)),
            "bd_relacional": self._relational_db_status.get("source_mode", "olap_dwh_local"),
            "supabase_connected": bool(self._relational_db_status.get("supabase_connected")),
            "live_supabase_queried": live_supabase_queried,
            "sql_engine": "sqlite_analytical_mirror+supabase_postgrest" if live_supabase_queried else "sqlite_analytical_mirror_olap",
            "sql_queries_executed": sql_queries_executed[:3],
            "sql_tables_available": self.db_engine.get_table_counts(),
            "apks_supabase_live": count_live_f,
            "apks_dwh_historico": count_dwh_f,
            "registros_relacionales": int(self._relational_db_status.get("total_records", 0)),
            "qdrant_hits": int(ret_stats.get("qdrant_hits", 0)),
            "bm25_hits": int(ret_stats.get("bm25_hits", 0)),
            "coincidencias_relacionales_prompt": rel_match_count,
        }
        dashboard_spec = build_prompt_dashboard(
            question=clean_q,
            intents=intents,
            filtros=filtros,
            periodo_desc=periodo_desc,
            paquete=paquete,
            escaneos_filtrados=escaneos_filtrados,
            hallazgos_filtrados=hallazgos_filtrados,
            retrieved_sources=formatted_sources,
            hybrid_meta=hybrid_meta,
            vector_status=v_status,
            reports_agente=self.reports,
            all_docs=self.documents,
            comparison_detail=comparison_detail,
            sql_analytics=sql_analytics_payload,
            budget_plan=budget_plan_payload,
        )

        slug_periodo = re.sub(
            r"[^a-z0-9]+", "_", _normalize_text(filtros.get("periodo_relativo") or periodo_desc)
        ).strip("_")[:36]
        pdf_filename = f"anzencore_reporte_{slug_periodo or 'estadisticas'}.pdf"

        if filtros.get("solicita_pdf"):
            respuesta_final = (
                f"{respuesta_final}\n\n"
                f"📄 **Reporte PDF generado y listo para descargar:** `{pdf_filename}`"
            )

        return (
            {
                "respuesta": respuesta_final,
                "intencion": primary_intent,
                "intenciones": intents,
                "modo_generacion": modo,
                "filtros_detectados": filtros,
                "consulta_reescrita": rewritten_q,
                "fuentes": formatted_sources,
                "metricas_clave": metricas_clave,
                "pdf_disponible": True,
                "pdf_filename": pdf_filename,
                "periodo_etiqueta": periodo_desc,
                "hibrido_meta": hybrid_meta,
                "dashboard": dashboard_spec,
            },
            paquete,
        )

    def answer(
        self,
        question: str,
        top_k: int = 5,
        history: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Responde en lenguaje natural (salida 100% serializable a JSON)."""
        result, _ = self._compute_answer_and_package(question, top_k=top_k, history=history)
        return result

    def answer_with_pdf(
        self,
        question: str,
        top_k: int = 5,
        history: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Responde en lenguaje natural y adjunta el reporte PDF ejecutivo en bytes (con desglose por APK)."""
        result, paquete = self._compute_answer_and_package(question, top_k=top_k, history=history)
        if paquete is None or not result.get("pdf_disponible"):
            result["pdf_bytes"] = None
            return result

        filtros = result.get("filtros_detectados") or {}
        n_apks = len(paquete.get("hechos_escaneos_filtrados") or [])
        titulo_mapa = {
            "reporte_apks": (
                f"Informe Completo y Tabla Maestra de {n_apks} APKs"
                if filtros.get("todos")
                else f"Reporte Individual y Comparativo de {n_apks} APKs"
            ),
            "comparativa": "Reporte Comparativo Profundo de Seguridad AnzenCore",
            "analitica_agregada": "Reporte Analítico SQL y Estadísticas Consolidadas",
            "optimizacion_presupuesto": "Plan Óptimo de Presupuesto DevSecOps",
            "resumen_dashboard": "Resumen Ejecutivo Dashboard AnzenCore",
            "remediacion_priorizada": "Plan de Remediación Priorizado DevSecOps",
            "finops_costos": "Reporte FinOps Cloud IaC",
            "sostenibilidad_ods": "Reporte de Sostenibilidad Digital (ODS)",
            "cumplimiento_sbs": "Auditoría Regulatoria SBS 504-2021",
            "financiero_rosi": "Reporte Financiero FAIR y ROSI",
            "riesgo_fair": "Análisis de Riesgo Financiero FAIR",
            "reportes_temporales": "Estadísticas y Reporte Ejecutivo",
            "metricas_seguridad": "Reporte de Postura y Métricas de Seguridad",
            "etl_lakehouse": "Reporte de Pipeline ETL y Lakehouse",
            "consulta_general": "Reporte Analítico AnzenCore",
        }
        pdf_title = titulo_mapa.get(result["intencion"], "Reporte Estadístico AnzenCore")
        incluir_detalle_apks = bool(
            filtros.get("detalle_individual")
            or result["intencion"] in ("reporte_apks", "comparativa")
            or 0 < n_apks <= 8
        )
        result["pdf_bytes"] = ReportExportService().build_analytics_pdf(
            title=pdf_title,
            period_label=result.get("periodo_etiqueta", "Portafolio Consolidado"),
            question=question,
            paquete=paquete,
            resumen_texto=result["respuesta"],
            incluir_detalle_individual=incluir_detalle_apks,
        )
        return result

    def stream_answer(
        self,
        question: str,
        top_k: int = 5,
        history: Optional[List[Dict[str, Any]]] = None,
        result_out: Optional[Dict[str, Any]] = None,
        include_pdf: bool = False,
    ) -> Iterator[str]:
        """
        Generador compatible con `st.write_stream` que emite progresivamente la respuesta
        y rellena `result_out` con los metadatos finales (fuentes, intenciones, modo y PDF opcional).
        """
        res = (
            self.answer_with_pdf(question, top_k=top_k, history=history)
            if include_pdf
            else self.answer(question, top_k=top_k, history=history)
        )
        if result_out is not None:
            result_out.update(res)
        words = res["respuesta"].split(" ")
        chunk_size = 6
        for i in range(0, len(words), chunk_size):
            piece = " ".join(words[i : i + chunk_size])
            if i + chunk_size < len(words):
                piece += " "
            yield piece

    def evaluate_benchmark(self, cases: List[Dict[str, Any]], top_k: int = 5) -> Dict[str, Any]:
        """
        Evalúa calidad del RAG (Recall@K, MRR y exactitud de intención/filtros)
        sobre un conjunto de casos etiquetados.
        """
        if not cases:
            return {"total_cases": 0, "recall_at_k": 0.0, "mrr": 0.0, "intent_accuracy": 0.0, "results": []}

        hits = 0
        mrr_sum = 0.0
        intent_hits = 0
        details: List[Dict[str, Any]] = []

        for case in cases:
            q = case["pregunta"]
            expected_intents = set(case.get("expected_intents") or [])
            expected_prefixes = case.get("expected_doc_prefixes") or []
            history = case.get("history")

            res = self.answer(q, top_k=top_k, history=history)
            actual_intents = set(res.get("intenciones") or [res.get("intencion")])
            intent_ok = bool(expected_intents & actual_intents) if expected_intents else True
            if intent_ok:
                intent_hits += 1

            doc_ids = [s["doc_id"] for s in res.get("fuentes", [])]
            rank_hit = None
            if expected_prefixes:
                for rank, did in enumerate(doc_ids, start=1):
                    if any(did.startswith(pref) or pref in did for pref in expected_prefixes):
                        rank_hit = rank
                        break
                if rank_hit is not None:
                    hits += 1
                    mrr_sum += 1.0 / rank_hit
            else:
                hits += 1
                mrr_sum += 1.0

            details.append({
                "id": case.get("id"),
                "pregunta": q,
                "intent_ok": intent_ok,
                "rank_hit": rank_hit,
                "intenciones": list(actual_intents),
            })

        total = len(cases)
        return {
            "total_cases": total,
            "recall_at_k": round(hits / total, 4),
            "mrr": round(mrr_sum / total, 4),
            "intent_accuracy": round(intent_hits / total, 4),
            "results": details,
        }

    @staticmethod
    def _format_sources(
        retrieved: Iterable[Tuple[RagDocument, float]],
        doc_channels: Optional[Dict[str, str]] = None,
    ) -> List[Dict[str, Any]]:
        channels = doc_channels or {}
        return [
            {
                "doc_id": doc.doc_id,
                "source": doc.source,
                "category": doc.category,
                "title": doc.title,
                "score": score,
                "extracto": doc.content[:220] + ("..." if len(doc.content) > 220 else ""),
                "db_origin": str((doc.metadata or {}).get("db_origin", "bd_analitica_olap_dwh")),
                "retrieval_channel": channels.get(doc.doc_id, "qdrant+bm25"),
            }
            for doc, score in retrieved
        ]

    @staticmethod
    def _format_filter_desc(filtros: Dict[str, Any]) -> str:
        parts = []
        if filtros.get("todos"):
            parts.append("Todas las APKs")
        elif filtros.get("limite") and filtros.get("entidad_objetivo") != "hallazgos":
            ord_lbl = _ORDEN_LABELS.get(filtros.get("orden", "recientes"), "recientes")
            parts.append(f"Top {filtros['limite']} APKs ({ord_lbl})")
        elif filtros.get("limite") and filtros.get("entidad_objetivo") == "hallazgos":
            parts.append(f"Top {filtros['limite']} Hallazgos")

        if filtros.get("origen_datos") == "supabase_live":
            parts.append("Solo BD Supabase Live")
        elif filtros.get("origen_datos") == "dwh_historico":
            parts.append("Solo DWH Histórico")

        apps_multi = filtros.get("aplicaciones") or []
        if len(apps_multi) > 1:
            parts.append(f"{len(apps_multi)} APKs seleccionadas")
        elif "aplicacion" in filtros:
            parts.append(f"App {filtros['aplicacion']}")

        if "anios_comparar" in filtros:
            parts.append("Años " + " vs ".join(map(str, filtros["anios_comparar"])))
        elif "anio" in filtros:
            parts.append(f"Año {filtros['anio']}")
        if "mes" in filtros:
            parts.append(f"Mes {NOMBRES_MESES_ES.get(filtros['mes'], filtros['mes'])}")
        if "dia" in filtros:
            parts.append(f"Día {filtros['dia']}")
        if "sectores_comparar" in filtros:
            parts.append("Sectores " + " vs ".join(filtros["sectores_comparar"]))
        elif "sector" in filtros:
            parts.append(f"Sector {filtros['sector']}")
        if "estado_sbs" in filtros:
            parts.append(f"SBS: {filtros['estado_sbs']}")
        if "estado_masvs" in filtros:
            parts.append(f"MASVS L1: {filtros['estado_masvs']}")
        if "severidad" in filtros:
            parts.append(f"Severidad {filtros['severidad']}")
        if "excluir_severidad" in filtros:
            parts.append(f"Sin {filtros['excluir_severidad']}")
        if "cwe_id" in filtros:
            parts.append(f"{filtros['cwe_id']}")
        if "tipo_vulnerabilidad" in filtros:
            parts.append(f"Tipo {filtros['tipo_vulnerabilidad']}")
        if "min_score" in filtros:
            parts.append(f"Score >= {filtros['min_score']}")
        if "max_score" in filtros:
            parts.append(f"Score <= {filtros['max_score']}")
        if "min_cvss" in filtros:
            parts.append(f"CVSS >= {filtros['min_cvss']}")
        if "presupuesto_pen" in filtros:
            parts.append(f"Presupuesto S/. {filtros['presupuesto_pen']:,.0f}")
        if "max_horas" in filtros:
            parts.append(f"Máx {filtros['max_horas']:.0f}h")
        if "agrupar_por" in filtros:
            parts.append(f"Agrupado por {filtros['agrupar_por']}")
        return ", ".join(parts) if parts else "Portafolio Consolidado 2024–2026"
