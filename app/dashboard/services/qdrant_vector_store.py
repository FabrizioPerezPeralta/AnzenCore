"""
Servicio de Base de Datos Vectorial Qdrant Local para el motor RAG de AnzenCore.

Funciona 100% en local sin cuentas en la nube ni API keys externas, en dos modos:
1. **Qdrant Local Embebido en Disco (`local_disk`, modo por defecto)**:
   - Persiste la colección vectorial en `QDRANT_PATH` (por defecto `data/qdrant_local`).
   - Si `qdrant-client` está instalado, utiliza el motor embebido oficial `QdrantClient(path=...)`.
   - Si `qdrant-client` aún no está instalado en el entorno, utiliza un almacén vectorial
     persistente en SQLite dentro de `data/qdrant_local/anzencore_vectors.sqlite3` con
     búsqueda Cosine 384D y filtros de payload, garantizando funcionamiento inmediato.
2. **Servidor Qdrant Local vía HTTP / Docker (`local_http`)**:
   - Si se define `QDRANT_URL` (por ejemplo `http://localhost:6333` levantado con Docker),
     se conecta vía API REST oficial de Qdrant (sin requerir API key).

Generación de embeddings densos:
- Por defecto usa un embedder denso local determinístico de 384 dimensiones (L2-normalizado
  mediante signed feature hashing sobre tokens, bigramas, sinónimos del dominio y n-gramas 3-4).
- Opcionalmente soporta embeddings remotos si `RAG_USE_CLOUD_EMBEDDINGS=true`.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import math
import os
import re
import sqlite3
import threading
import unicodedata
import uuid
from typing import Any, Dict, Iterable, List, Optional, Tuple

import requests


_QDRANT_UUID_NAMESPACE = uuid.UUID("7f3b6a90-2b5c-4c8d-9e4f-1a2b3c4d5e6f")
_DEFAULT_LOCAL_DIM = 384
_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
_DEFAULT_LOCAL_PATH = os.path.join(_PROJECT_ROOT, "data", "qdrant_local")
_EMBEDDED_CLIENTS_LOCK = threading.Lock()
_EMBEDDED_CLIENTS: Dict[str, Any] = {}

_DOMAIN_CONCEPT_SYNONYMS: Dict[str, Tuple[str, ...]] = {
    "costo": ("precio", "gasto", "finops", "infracost", "terraform", "opentofu", "azure", "cloud", "tco", "presupuesto"),
    "riesgo": ("ale", "sle", "fair", "perdida", "financiero", "montecarlo", "impacto", "soles"),
    "rosi": ("roi", "retorno", "inversion", "ahorro", "eficiencia", "prioridad", "rentabilidad"),
    "sbs": ("fintech", "regulacion", "normativa", "pci", "produccion", "bloqueante", "cumplimiento", "dictamen"),
    "ods": ("sostenibilidad", "onu", "agenda", "masvs", "salud", "educacion", "sostenible"),
    "metrica": ("score", "puntaje", "calificacion", "cvss", "kpi", "postura", "wri", "densidad"),
    "secreto": ("hardcoded", "credencial", "llave", "token", "clave", "password", "api_key", "aws", "strings"),
    "cifrado": ("criptografico", "tls", "ssl", "pinning", "certificado", "https", "http", "trustmanager"),
    "almacenamiento": ("storage", "sqlite", "sd", "cache", "texto", "plano", "sharedpreferences"),
    "etl": ("lakehouse", "medallion", "bronze", "silver", "gold", "dwh", "estrella", "snapshot", "adf"),
    "apk": ("aplicacion", "app", "movil", "android", "paquete", "auditoria", "escaneo"),
    "remediacion": ("mitigacion", "parche", "corregir", "arreglar", "solucion", "recomendacion", "devsecops"),
}


_STOPWORDS_ES_EMB = {
    "el", "la", "los", "las", "un", "una", "unos", "unas", "de", "del", "al", "a",
    "en", "con", "por", "para", "sobre", "entre", "que", "cual", "cuales", "como",
    "cuando", "donde", "cuanto", "cuantos", "cuanta", "cuantas", "es", "son", "fue",
    "fueron", "hay", "tiene", "tienen", "se", "su", "sus", "mi", "mis", "tu", "tus",
    "y", "o", "u", "pero", "si", "no", "mas", "muy", "este", "esta", "estos", "estas",
    "ese", "esa", "me", "dime", "muestrame", "mostrar", "ver", "quiero", "saber",
    "podrias", "puedes", "favor", "hola", "hazme", "dame",
}


def _normalize_for_embedding(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", str(text or "").lower())
    without_accents = "".join(ch for ch in nfkd if not unicodedata.combining(ch))
    return re.sub(r"[^a-z0-9_.\-/\s]", " ", without_accents)


def _read_config_value(key: str, default: str = "") -> str:
    val = os.getenv(key)
    if val is not None and str(val).strip() != "":
        return str(val).strip()
    try:
        import streamlit as st  # pragma: no cover

        secret_val = st.secrets.get(key, "")
        if secret_val:
            return str(secret_val).strip()
    except Exception:
        pass
    return default


def deterministic_point_id(doc_id: str) -> str:
    """Genera un UUIDv5 determinístico válido para Qdrant a partir de un doc_id textual."""
    return str(uuid.uuid5(_QDRANT_UUID_NAMESPACE, f"anzencore:{doc_id}"))


class DenseEmbeddingProvider:
    """Generador de embeddings densos L2-normalizados (384D local determinístico u opcional remoto)."""

    def __init__(self, local_dim: int = _DEFAULT_LOCAL_DIM, timeout: int = 8):
        self.local_dim = max(64, int(local_dim))
        self.timeout = timeout
        self._cache: Dict[str, List[float]] = {}
        self.backend_name: str = f"local_hashed_subword_{self.local_dim}"
        self.vector_size: int = self.local_dim

    def _try_cloud_embedding(self, text: str) -> Optional[Tuple[List[float], str]]:
        if _read_config_value("RAG_USE_CLOUD_EMBEDDINGS", "").lower() not in ("1", "true", "yes"):
            return None

        gemini_key = _read_config_value("GEMINI_API_KEY", "")
        if gemini_key:
            try:
                model = _read_config_value("GEMINI_EMBEDDING_MODEL", "text-embedding-004")
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:embedContent?key={gemini_key}"
                resp = requests.post(
                    url,
                    json={"content": {"parts": [{"text": text[:2000]}]}},
                    timeout=self.timeout,
                )
                if resp.ok:
                    emb = resp.json().get("embedding", {}).get("values")
                    if isinstance(emb, list) and len(emb) >= 64:
                        return [float(x) for x in emb], f"gemini:{model}"
            except Exception:
                pass

        openai_key = _read_config_value("OPENAI_API_KEY", "")
        if openai_key:
            try:
                model = _read_config_value("OPENAI_EMBEDDING_MODEL", "text-embedding-3-small")
                resp = requests.post(
                    "https://api.openai.com/v1/embeddings",
                    headers={"Authorization": f"Bearer {openai_key}"},
                    json={"model": model, "input": text[:2000]},
                    timeout=self.timeout,
                )
                if resp.ok:
                    emb = resp.json()["data"][0]["embedding"]
                    if isinstance(emb, list) and len(emb) >= 64:
                        return [float(x) for x in emb], f"openai:{model}"
            except Exception:
                pass

        return None

    def _embed_local_dense(self, text: str) -> List[float]:
        """Signed feature hashing L2-normalizado (tokens filtrados + bigramas + conceptos + n-gramas 3-4)."""
        dim = self.local_dim
        vec = [0.0] * dim
        norm = _normalize_for_embedding(text[:2500])
        tokens = [t for t in re.split(r"\s+", norm) if len(t) >= 2 and t not in _STOPWORDS_ES_EMB]

        def _add_feature(feat: str, weight: float) -> None:
            digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
            raw_int = int.from_bytes(digest, "little")
            idx = raw_int % dim
            sign = 1.0 if ((raw_int >> 16) & 1) == 0 else -1.0
            vec[idx] += sign * weight

        for tok in tokens:
            _add_feature(f"w:{tok}", 2.6)
            for concept, syns in _DOMAIN_CONCEPT_SYNONYMS.items():
                if tok == concept or tok in syns:
                    _add_feature(f"c:{concept}", 1.4)

        for i in range(len(tokens) - 1):
            _add_feature(f"b:{tokens[i]}_{tokens[i + 1]}", 1.6)

        # N-gramas solo sobre tokens significativos (evita ruido de conectores/artículos)
        compact = " ".join(tokens)[:1000]
        if compact:
            padded = f" {compact} "
            plen = len(padded)
            for n in (3, 4):
                if plen < n:
                    continue
                for i in range(plen - n + 1):
                    gram = padded[i : i + n]
                    if gram.strip():
                        _add_feature(f"g{n}:{gram}", 0.55)

        sq_norm = math.sqrt(sum(v * v for v in vec))
        if sq_norm <= 1e-12:
            vec[0] = 1.0
            return vec
        inv = 1.0 / sq_norm
        return [round(v * inv, 6) for v in vec]

    def embed(self, text: str) -> List[float]:
        key = hashlib.sha256(f"{self.local_dim}:{text}".encode("utf-8")).hexdigest()
        cached = self._cache.get(key)
        if cached is not None:
            return cached

        cloud = self._try_cloud_embedding(text)
        if cloud is not None:
            vec, backend = cloud
            self.backend_name = backend
            self.vector_size = len(vec)
            self._cache[key] = vec
            return vec

        vec = self._embed_local_dense(text)
        self.backend_name = f"local_hashed_subword_{self.local_dim}"
        self.vector_size = len(vec)
        self._cache[key] = vec
        return vec


class QdrantVectorStore:
    """
    Base de datos vectorial Qdrant Local (embebida en disco o servidor HTTP local en localhost:6333).
    No requiere cuentas en la nube ni credenciales externas.
    """

    PAYLOAD_INDEX_SCHEMA: Dict[str, str] = {
        "doc_id": "keyword",
        "category": "keyword",
        "sector": "keyword",
        "ambiente": "keyword",
        "aplicacion": "keyword",
        "severidad": "keyword",
        "cwe_id": "keyword",
        "anio": "integer",
    }

    def __init__(
        self,
        local_path: Optional[str] = None,
        url: Optional[str] = None,
        api_key: Optional[str] = None,
        collection_name: Optional[str] = None,
        timeout: Optional[int] = None,
        auto_sync: Optional[bool] = None,
        embedder: Optional[DenseEmbeddingProvider] = None,
        prefer_embedded: Optional[bool] = None,
    ):
        raw_url = url if url is not None else _read_config_value("QDRANT_URL", "")
        self.url = raw_url.rstrip("/")
        self.api_key = api_key if api_key is not None else _read_config_value("QDRANT_API_KEY", "")

        raw_path = local_path if local_path is not None else _read_config_value("QDRANT_PATH", _DEFAULT_LOCAL_PATH)
        self.local_path = os.path.abspath(raw_path) if raw_path else _DEFAULT_LOCAL_PATH

        self.collection_name = (
            collection_name
            if collection_name is not None
            else _read_config_value("QDRANT_COLLECTION", "anzencore_rag_docs")
        )
        self.timeout = int(timeout if timeout is not None else _read_config_value("QDRANT_TIMEOUT", "10"))
        if auto_sync is None:
            self.auto_sync = _read_config_value("QDRANT_AUTO_SYNC", "true").lower() in ("1", "true", "yes")
        else:
            self.auto_sync = bool(auto_sync)

        env_dim = _read_config_value("QDRANT_VECTOR_SIZE", str(_DEFAULT_LOCAL_DIM))
        try:
            local_dim = int(env_dim)
        except ValueError:
            local_dim = _DEFAULT_LOCAL_DIM

        self.embedder = embedder or DenseEmbeddingProvider(local_dim=local_dim, timeout=min(self.timeout, 10))

        # Determinar modo: HTTP local (ej. Docker http://localhost:6333) si hay URL explícita; si no, Qdrant Local en disco
        if prefer_embedded is True:
            self.mode = "local_disk"
        elif self.url and self.url.startswith(("http://", "https://")):
            self.mode = "local_http"
        else:
            self.mode = "local_disk"

        self._qdrant_client: Any = None
        self._storage_engine: str = "pending"
        self._sqlite_cache: Dict[str, Tuple[List[float], Dict[str, Any]]] = {}

        self.connected: bool = False
        self.last_error: Optional[str] = None
        self.synced_docs: int = 0
        self.points_count: int = 0
        self.last_sync_utc: Optional[str] = None

    @property
    def is_configured(self) -> bool:
        # En modo local siempre está listo para operar sin requerir credenciales externas
        if self.mode == "local_disk":
            return bool(self.local_path)
        return bool(self.url and self.url.startswith(("http://", "https://")))

    # ── Helpers HTTP (para servidor Qdrant local en Docker, ej. http://localhost:6333) ──

    def _headers(self) -> Dict[str, str]:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.api_key:
            headers["api-key"] = self.api_key
        return headers

    def _request(self, method: str, path: str, json_body: Optional[Dict[str, Any]] = None) -> requests.Response:
        endpoint = f"{self.url}{path}"
        return requests.request(
            method=method.upper(),
            url=endpoint,
            headers=self._headers(),
            json=json_body,
            timeout=self.timeout,
        )

    # ── Helpers Qdrant Embebido en Disco (QdrantClient(path=...) o respaldo SQLite persistente) ──

    def _sqlite_db_path(self) -> str:
        os.makedirs(self.local_path, exist_ok=True)
        return os.path.join(self.local_path, f"{self.collection_name}.sqlite3")

    def _init_sqlite_store(self) -> None:
        db_path = self._sqlite_db_path()
        with sqlite3.connect(db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS qdrant_points (
                    point_id TEXT PRIMARY KEY,
                    doc_id TEXT NOT NULL,
                    vector_json TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    vector_size INTEGER NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.commit()
        self._load_sqlite_cache()
        self._storage_engine = "local_sqlite_cosine"
        self.connected = True
        self.last_error = None

    def _load_sqlite_cache(self) -> None:
        db_path = self._sqlite_db_path()
        cache: Dict[str, Tuple[List[float], Dict[str, Any]]] = {}
        if os.path.exists(db_path):
            with sqlite3.connect(db_path) as conn:
                rows = conn.execute("SELECT point_id, vector_json, payload_json FROM qdrant_points").fetchall()
            for pid, v_json, p_json in rows:
                try:
                    cache[pid] = (json.loads(v_json), json.loads(p_json))
                except json.JSONDecodeError:
                    continue
        self._sqlite_cache = cache
        self.points_count = len(cache)

    def _init_embedded_backend(self, vector_size: int) -> bool:
        """
        Inicializa Qdrant Local en disco:
        1. Intenta usar `qdrant_client.QdrantClient(path=self.local_path)` si el paquete está instalado.
        2. Si no está instalado, usa el almacenamiento vectorial persistente SQLite en `self.local_path`.
        """
        os.makedirs(self.local_path, exist_ok=True)
        if self._qdrant_client is not None:
            return True

        try:
            from qdrant_client import QdrantClient  # type: ignore
            from qdrant_client.models import Distance, VectorParams  # type: ignore

            with _EMBEDDED_CLIENTS_LOCK:
                client = _EMBEDDED_CLIENTS.get(self.local_path)
                if client is None:
                    client = QdrantClient(path=self.local_path)
                    _EMBEDDED_CLIENTS[self.local_path] = client

                existing = {c.name for c in client.get_collections().collections}
                if self.collection_name in existing:
                    info = client.get_collection(self.collection_name)
                    cfg_size = getattr(getattr(info.config.params, "vectors", None), "size", None)
                    if cfg_size and int(cfg_size) != int(vector_size):
                        client.delete_collection(self.collection_name)
                        client.create_collection(
                            collection_name=self.collection_name,
                            vectors_config=VectorParams(size=int(vector_size), distance=Distance.COSINE),
                        )
                else:
                    client.create_collection(
                        collection_name=self.collection_name,
                        vectors_config=VectorParams(size=int(vector_size), distance=Distance.COSINE),
                    )
                info = client.get_collection(self.collection_name)
                self.points_count = int(getattr(info, "points_count", 0) or 0)

            self._qdrant_client = client
            self._storage_engine = "qdrant_client_embedded"
            self.connected = True
            self.last_error = None
            return True
        except ImportError:
            # `qdrant-client` no instalado en este intérprete: usar motor local SQLite persistente
            self._init_sqlite_store()
            return True
        except Exception as exc:
            # Si hay lock de archivo u otro problema con QdrantClient local, caer a SQLite local
            self.last_error = f"qdrant_client embebido no disponible ({exc}); usando respaldo local SQLite."
            self._init_sqlite_store()
            return True

    # ── Ciclo de vida colección & sincronización ──

    def get_collection_info(self) -> Optional[Dict[str, Any]]:
        """Consulta metadatos y conteo de puntos de la colección Qdrant Local."""
        if self.mode == "local_disk":
            if not self.connected:
                self._init_embedded_backend(self.embedder.vector_size)
            return {
                "points_count": self.points_count,
                "storage_engine": self._storage_engine,
                "local_path": self.local_path,
            }

        if not self.is_configured:
            return None
        try:
            resp = self._request("GET", f"/collections/{self.collection_name}")
            if resp.status_code == 404:
                return None
            if not resp.ok:
                self.last_error = f"HTTP {resp.status_code}: {resp.text[:200]}"
                return None
            data = resp.json().get("result", {})
            self.points_count = int(data.get("points_count") or data.get("vectors_count") or 0)
            self.connected = True
            self._storage_engine = "qdrant_http_local"
            self.last_error = None
            return data
        except Exception as exc:
            self.connected = False
            self.last_error = str(exc)
            return None

    def ensure_collection(self, vector_size: int) -> bool:
        if self.mode == "local_disk":
            return self._init_embedded_backend(vector_size)

        if not self.is_configured:
            return False
        try:
            resp = self._request("GET", f"/collections/{self.collection_name}")
            if resp.status_code == 200:
                info = resp.json().get("result", {})
                cfg_vecs = info.get("config", {}).get("params", {}).get("vectors", {})
                existing_size = cfg_vecs.get("size") if isinstance(cfg_vecs, dict) else None
                if existing_size and int(existing_size) != int(vector_size):
                    self._request("DELETE", f"/collections/{self.collection_name}")
                else:
                    self.points_count = int(info.get("points_count") or 0)
                    self.connected = True
                    self._storage_engine = "qdrant_http_local"
                    self.last_error = None
                    self._ensure_payload_indexes()
                    return True
            elif resp.status_code != 404:
                self.connected = False
                self.last_error = f"Error verificando colección ({resp.status_code}): {resp.text[:200]}"
                return False

            create_payload = {
                "vectors": {"size": int(vector_size), "distance": "Cosine"},
                "on_disk_payload": True,
            }
            create_resp = self._request("PUT", f"/collections/{self.collection_name}", json_body=create_payload)
            if not create_resp.ok:
                self.connected = False
                self.last_error = f"Error creando colección ({create_resp.status_code}): {create_resp.text[:200]}"
                return False

            self.connected = True
            self._storage_engine = "qdrant_http_local"
            self.last_error = None
            self._ensure_payload_indexes()
            return True
        except Exception as exc:
            self.connected = False
            self.last_error = str(exc)
            return False

    def _ensure_payload_indexes(self) -> None:
        for field_name, field_schema in self.PAYLOAD_INDEX_SCHEMA.items():
            try:
                self._request(
                    "PUT",
                    f"/collections/{self.collection_name}/index",
                    json_body={"field_name": field_name, "field_schema": field_schema},
                )
            except Exception:
                pass

    @staticmethod
    def _extract_filterable_payload(doc: Any) -> Dict[str, Any]:
        meta = getattr(doc, "metadata", {}) or {}
        content = str(getattr(doc, "content", ""))
        title = str(getattr(doc, "title", ""))
        doc_id = str(getattr(doc, "doc_id", ""))
        category = str(getattr(doc, "category", ""))
        source = str(getattr(doc, "source", ""))

        payload: Dict[str, Any] = {
            "doc_id": doc_id,
            "source": source,
            "category": category,
            "title": title,
            "content_preview": content[:600],
            "content_hash": hashlib.sha256(f"{title}\n{content}".encode("utf-8")).hexdigest()[:16],
        }
        if meta.get("db_origin"):
            payload["db_origin"] = str(meta["db_origin"])
        if meta.get("sector"):
            payload["sector"] = str(meta["sector"])
        if meta.get("ambiente_iac"):
            payload["ambiente"] = str(meta["ambiente_iac"]).lower()
        elif category == "finops" and doc_id.startswith("iac-cost-"):
            payload["ambiente"] = doc_id.replace("iac-cost-", "").lower()
        if meta.get("file_name"):
            payload["aplicacion"] = str(meta["file_name"])
        if meta.get("severidad"):
            payload["severidad"] = str(meta["severidad"])
        if meta.get("cwe_id"):
            payload["cwe_id"] = str(meta["cwe_id"]).upper()
        if meta.get("anio"):
            try:
                payload["anio"] = int(meta["anio"])
            except (TypeError, ValueError):
                pass
        return payload

    def upsert_documents(self, documents: Iterable[Any], batch_size: int = 64) -> Dict[str, Any]:
        """Vectoriza y persiste los documentos RAG en Qdrant Local (disco o HTTP local)."""
        docs_list = list(documents)
        if not self.is_configured:
            return {"ok": False, "reason": "not_configured", "upserted": 0}
        if not docs_list:
            return {"ok": True, "upserted": 0}

        sample_vec = self.embedder.embed(f"{docs_list[0].title}\n{docs_list[0].content}")
        if not self.ensure_collection(len(sample_vec)):
            return {"ok": False, "reason": self.last_error or "collection_error", "upserted": 0}

        points: List[Dict[str, Any]] = []
        for idx, doc in enumerate(docs_list):
            vec = sample_vec if idx == 0 else self.embedder.embed(f"{doc.title}\n{doc.content}")
            points.append(
                {
                    "id": deterministic_point_id(doc.doc_id),
                    "vector": vec,
                    "payload": self._extract_filterable_payload(doc),
                }
            )

        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")

        # Ruta A: Qdrant Local embebido en disco
        if self.mode == "local_disk":
            try:
                if self._qdrant_client is not None:
                    from qdrant_client.models import PointStruct  # type: ignore

                    for start in range(0, len(points), max(1, batch_size)):
                        batch = points[start : start + batch_size]
                        structs = [
                            PointStruct(id=p["id"], vector=p["vector"], payload=p["payload"])
                            for p in batch
                        ]
                        self._qdrant_client.upsert(collection_name=self.collection_name, points=structs)
                    info = self._qdrant_client.get_collection(self.collection_name)
                    self.points_count = int(getattr(info, "points_count", len(points)) or len(points))
                else:
                    db_path = self._sqlite_db_path()
                    with sqlite3.connect(db_path) as conn:
                        conn.executemany(
                            """
                            INSERT INTO qdrant_points (point_id, doc_id, vector_json, payload_json, vector_size, updated_at)
                            VALUES (?, ?, ?, ?, ?, ?)
                            ON CONFLICT(point_id) DO UPDATE SET
                                doc_id=excluded.doc_id,
                                vector_json=excluded.vector_json,
                                payload_json=excluded.payload_json,
                                vector_size=excluded.vector_size,
                                updated_at=excluded.updated_at
                            """,
                            [
                                (
                                    p["id"],
                                    p["payload"]["doc_id"],
                                    json.dumps(p["vector"]),
                                    json.dumps(p["payload"], ensure_ascii=False),
                                    len(p["vector"]),
                                    now_iso,
                                )
                                for p in points
                            ],
                        )
                        conn.commit()
                    self._load_sqlite_cache()

                self.connected = True
                self.synced_docs = len(points)
                self.last_sync_utc = now_iso
                return {
                    "ok": True,
                    "upserted": len(points),
                    "mode": self.mode,
                    "storage_engine": self._storage_engine,
                    "collection": self.collection_name,
                    "local_path": self.local_path,
                    "vector_size": len(sample_vec),
                    "embedding_backend": self.embedder.backend_name,
                    "last_sync_utc": self.last_sync_utc,
                }
            except Exception as exc:
                self.connected = False
                self.last_error = str(exc)
                return {"ok": False, "reason": str(exc), "upserted": 0}

        # Ruta B: Servidor Qdrant local vía HTTP (ej. Docker http://localhost:6333)
        upserted = 0
        try:
            for start in range(0, len(points), max(1, batch_size)):
                batch = points[start : start + batch_size]
                resp = self._request(
                    "PUT",
                    f"/collections/{self.collection_name}/points?wait=true",
                    json_body={"points": batch},
                )
                if not resp.ok:
                    self.connected = False
                    self.last_error = f"Error en upsert ({resp.status_code}): {resp.text[:200]}"
                    return {"ok": False, "reason": self.last_error, "upserted": upserted}
                upserted += len(batch)

            self.connected = True
            self.last_error = None
            self.synced_docs = upserted
            self.points_count = max(self.points_count, upserted)
            self.last_sync_utc = now_iso
            return {
                "ok": True,
                "upserted": upserted,
                "mode": self.mode,
                "storage_engine": self._storage_engine,
                "collection": self.collection_name,
                "vector_size": len(sample_vec),
                "embedding_backend": self.embedder.backend_name,
                "last_sync_utc": self.last_sync_utc,
            }
        except Exception as exc:
            self.connected = False
            self.last_error = str(exc)
            return {"ok": False, "reason": str(exc), "upserted": upserted}

    @staticmethod
    def _build_filter_conditions(filters: Optional[Dict[str, Any]]) -> List[Tuple[str, Any]]:
        if not filters:
            return []
        conds: List[Tuple[str, Any]] = []
        if filters.get("category"):
            conds.append(("category", str(filters["category"])))
        if filters.get("cwe_id"):
            conds.append(("cwe_id", str(filters["cwe_id"]).upper()))
        if filters.get("aplicacion") and not filters.get("aplicaciones_multiples"):
            conds.append(("aplicacion", str(filters["aplicacion"])))
        return conds

    def _search_local_disk(
        self,
        q_vec: List[float],
        limit: int,
        conds: List[Tuple[str, Any]],
        score_threshold: Optional[float],
    ) -> List[Tuple[str, float]]:
        # Motor oficial qdrant-client embebido
        if self._qdrant_client is not None:
            try:
                from qdrant_client.models import FieldCondition, Filter, MatchValue  # type: ignore

                q_filter = (
                    Filter(must=[FieldCondition(key=k, match=MatchValue(value=v)) for k, v in conds])
                    if conds
                    else None
                )
                if hasattr(self._qdrant_client, "query_points"):
                    res = self._qdrant_client.query_points(
                        collection_name=self.collection_name,
                        query=q_vec,
                        query_filter=q_filter,
                        limit=int(limit),
                        score_threshold=score_threshold,
                        with_payload=True,
                    )
                    hits = getattr(res, "points", []) or []
                else:
                    hits = self._qdrant_client.search(
                        collection_name=self.collection_name,
                        query_vector=q_vec,
                        query_filter=q_filter,
                        limit=int(limit),
                        score_threshold=score_threshold,
                        with_payload=True,
                    )
                results = [
                    (str((h.payload or {}).get("doc_id")), float(h.score))
                    for h in hits
                    if (h.payload or {}).get("doc_id")
                ]
                if conds and len(results) < min(5, limit):
                    broad = self._search_local_disk(q_vec, limit, [], score_threshold)
                    seen = {d for d, _ in results}
                    for d_id, sc in broad:
                        if d_id not in seen:
                            seen.add(d_id)
                            results.append((d_id, sc * 0.92))
                            if len(results) >= limit:
                                break
                return results
            except Exception as exc:
                self.last_error = str(exc)
                return []

        # Motor local SQLite persistente (Cosine sobre vectores L2-normalizados)
        if not self._sqlite_cache:
            self._load_sqlite_cache()

        def _score_pool(active_conds: List[Tuple[str, Any]]) -> List[Tuple[str, float]]:
            scored: List[Tuple[str, float]] = []
            for vec, payload in self._sqlite_cache.values():
                if active_conds and any(payload.get(k) != v for k, v in active_conds):
                    continue
                if len(vec) != len(q_vec):
                    continue
                sim = sum(a * b for a, b in zip(q_vec, vec))
                if score_threshold is not None and sim < score_threshold:
                    continue
                doc_id = payload.get("doc_id")
                if doc_id:
                    scored.append((str(doc_id), round(sim, 6)))
            scored.sort(key=lambda item: item[1], reverse=True)
            return scored[:limit]

        results = _score_pool(conds)
        if conds and len(results) < min(5, limit):
            seen = {d for d, _ in results}
            for d_id, sc in _score_pool([]):
                if d_id not in seen:
                    seen.add(d_id)
                    results.append((d_id, round(sc * 0.92, 6)))
                    if len(results) >= limit:
                        break
        return results

    def search(
        self,
        query: str,
        limit: int = 30,
        filters: Optional[Dict[str, Any]] = None,
        score_threshold: Optional[float] = None,
    ) -> List[Tuple[str, float]]:
        """
        Ejecuta búsqueda vectorial Cosine en Qdrant Local (disco o HTTP local).
        Retorna lista ordenada de tuplas `(doc_id, score)`.
        """
        if not self.is_configured or not self.connected:
            return []

        q_vec = self.embedder.embed(query)
        conds = self._build_filter_conditions(filters)

        if self.mode == "local_disk":
            return self._search_local_disk(q_vec, int(limit), conds, score_threshold)

        body: Dict[str, Any] = {
            "vector": q_vec,
            "limit": int(limit),
            "with_payload": ["doc_id", "category", "title"],
            "with_vector": False,
        }
        if conds:
            body["filter"] = {"must": [{"key": k, "match": {"value": v}} for k, v in conds]}
        if score_threshold is not None:
            body["score_threshold"] = float(score_threshold)

        try:
            resp = self._request("POST", f"/collections/{self.collection_name}/points/search", json_body=body)
            if not resp.ok:
                self.last_error = f"Error en búsqueda Qdrant ({resp.status_code}): {resp.text[:200]}"
                return []
            results: List[Tuple[str, float]] = []
            for hit in resp.json().get("result") or []:
                doc_id = (hit.get("payload") or {}).get("doc_id")
                if doc_id:
                    results.append((str(doc_id), float(hit.get("score") or 0.0)))

            if conds and len(results) < min(5, limit):
                body_broad = {
                    "vector": q_vec,
                    "limit": int(limit),
                    "with_payload": ["doc_id"],
                    "with_vector": False,
                }
                resp_broad = self._request(
                    "POST",
                    f"/collections/{self.collection_name}/points/search",
                    json_body=body_broad,
                )
                if resp_broad.ok:
                    seen_ids = {d_id for d_id, _ in results}
                    for hit in resp_broad.json().get("result") or []:
                        doc_id = (hit.get("payload") or {}).get("doc_id")
                        if doc_id and doc_id not in seen_ids:
                            seen_ids.add(doc_id)
                            results.append((str(doc_id), float(hit.get("score") or 0.0) * 0.92))
                            if len(results) >= limit:
                                break
            return results
        except Exception as exc:
            self.last_error = str(exc)
            return []

    def get_status(self) -> Dict[str, Any]:
        """Devuelve el estado operativo de Qdrant Local para UI, API y diagnóstico."""
        safe_host = re.sub(r"^https?://", "", self.url).split("/")[0] if self.url else None
        return {
            "provider": "qdrant_local",
            "mode": self.mode,
            "storage_engine": self._storage_engine,
            "configured": self.is_configured,
            "connected": self.connected,
            "local_path": self.local_path if self.mode == "local_disk" else None,
            "host": safe_host if self.mode == "local_http" else "local_disk",
            "collection": self.collection_name,
            "vector_size": self.embedder.vector_size,
            "embedding_backend": self.embedder.backend_name,
            "synced_docs": self.synced_docs,
            "points_count": self.points_count,
            "auto_sync": self.auto_sync,
            "last_sync_utc": self.last_sync_utc,
            "last_error": self.last_error,
        }
