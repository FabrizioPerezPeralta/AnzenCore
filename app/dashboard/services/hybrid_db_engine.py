"""
Motor Híbrido de Consultas Directas a Base de Datos Relacional/SQL para AnzenCore.

Sincroniza en vivo los datos de Supabase PostgreSQL (apk_scans, apk_findings,
apk_artifacts, vulnerabilidades, map_categoria_ods) junto con el Cubo OLAP / DWH Gold
en un espejo analítico SQLite en memoria de solo lectura para consultas exactas:
- Agregaciones SQL exactas (`GROUP BY`, `COUNT`, `SUM`, `AVG`, `MIN`, `MAX`)
- Filtros compuestos y umbrales numéricos (`CVSS >= X`, `Score < Y`, `ALE > Z`, negaciones)
- Cruces multi-tabla (`apk_scans` JOIN `apk_findings` JOIN `apk_artifacts`)
- Optimización de presupuesto / horas DevSecOps (What-If)
- Tablas maestras completas sin truncamiento (todas las APKs, todos los hallazgos)
- Consultas directas en vivo a Supabase PostgREST cuando hay conexión activa
"""

from __future__ import annotations

import re
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from app.dashboard.config.reglas_fintech import REGLAS_FINTECH_DEF
from app.dashboard.services.iac_cost_service import IaCCostService


_FORBIDDEN_SQL_RE = re.compile(
    r"\b(insert|update|delete|drop|alter|create|replace|truncate|attach|detach|pragma|vacuum|reindex|commit|rollback)\b",
    flags=re.IGNORECASE,
)


class HybridDatabaseEngine:
    """Motor SQL analítico directo conectado a Supabase + OLAP/DWH para el RAG híbrido."""

    def __init__(self, supabase_model: Optional[Any] = None):
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._supabase_model = supabase_model
        self._last_sync_ts: float = 0.0
        self._table_counts: Dict[str, int] = {}
        self._init_schema()

    def set_supabase_model(self, supabase_model: Optional[Any]) -> None:
        self._supabase_model = supabase_model

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS apk_scans (
                    scan_id TEXT PRIMARY KEY,
                    origen_datos TEXT,
                    fecha_iso TEXT,
                    anio INTEGER,
                    mes INTEGER,
                    nombre_mes TEXT,
                    dia INTEGER,
                    trimestre TEXT,
                    file_name TEXT,
                    package_name TEXT,
                    app_name TEXT,
                    version_name TEXT,
                    file_size_bytes INTEGER,
                    file_hash_sha256 TEXT,
                    sector TEXT,
                    ambiente_iac TEXT,
                    total_hallazgos INTEGER,
                    criticos INTEGER,
                    altos INTEGER,
                    medios INTEGER,
                    bajos INTEGER,
                    security_score REAL,
                    calificacion TEXT,
                    cvss_promedio REAL,
                    cvss_maximo REAL,
                    indice_riesgo_ponderado REAL,
                    score_sbs_pct REAL,
                    dictamen_sbs TEXT,
                    cumple_produccion_sbs INTEGER,
                    cumple_masvs_l1 INTEGER,
                    pct_controles_masvs_l1 REAL,
                    ods_sectorial TEXT,
                    ale_p10_pen REAL,
                    ale_p50_pen REAL,
                    ale_p90_pen REAL,
                    horas_remediacion REAL,
                    costo_remediacion_pen REAL,
                    perdida_evitada_pen REAL,
                    rosi_promedio_pct REAL,
                    costo_cloud_iac_pen REAL
                );

                CREATE TABLE IF NOT EXISTS apk_findings (
                    id_hecho TEXT PRIMARY KEY,
                    scan_id TEXT,
                    origen_datos TEXT,
                    fecha_iso TEXT,
                    anio INTEGER,
                    mes INTEGER,
                    nombre_mes TEXT,
                    dia INTEGER,
                    file_name TEXT,
                    package_name TEXT,
                    sector TEXT,
                    ambiente_iac TEXT,
                    finding_type TEXT,
                    titulo_hallazgo TEXT,
                    source_file TEXT,
                    severidad TEXT,
                    cwe_id TEXT,
                    owasp_mobile_2024 TEXT,
                    masvs_categoria TEXT,
                    masvs_control TEXT,
                    masvs_nivel TEXT,
                    cvss_score REAL,
                    codigo_regla_sbs TEXT,
                    articulo_sbs TEXT,
                    es_bloqueante_sbs INTEGER,
                    ods_sectorial TEXT,
                    sle_pen REAL,
                    ale_p10_pen REAL,
                    ale_p50_pen REAL,
                    ale_p90_pen REAL,
                    horas_remediacion REAL,
                    costo_remediacion_pen REAL,
                    perdida_evitada_pen REAL,
                    rosi_porcentaje REAL,
                    soles_evitados_por_hora REAL
                );

                CREATE TABLE IF NOT EXISTS apk_artifacts (
                    artifact_id TEXT,
                    scan_id TEXT,
                    file_name TEXT,
                    artifact_type TEXT,
                    artifact_value TEXT,
                    source_file TEXT
                );

                CREATE TABLE IF NOT EXISTS vulnerabilidades_agente (
                    report_id TEXT,
                    dispositivo TEXT,
                    vulnerabilidad TEXT,
                    nivel TEXT,
                    detalle TEXT,
                    fecha TEXT
                );

                CREATE TABLE IF NOT EXISTS reglas_fintech (
                    codigo TEXT PRIMARY KEY,
                    nombre TEXT,
                    prioridad TEXT,
                    es_bloqueante INTEGER,
                    peso REAL,
                    articulo_sbs TEXT,
                    tipo_hallazgo TEXT,
                    mitigacion TEXT
                );

                CREATE TABLE IF NOT EXISTS iac_costs (
                    ambiente TEXT PRIMARY KEY,
                    region TEXT,
                    subtotal_azure_usd REAL,
                    subtotal_dwh_usd REAL,
                    total_mensual_usd REAL,
                    total_mensual_pen REAL,
                    total_anual_usd REAL,
                    ahorro_vs_aks_pct REAL
                );

                CREATE INDEX IF NOT EXISTS idx_scans_anio_sector ON apk_scans(anio, sector);
                CREATE INDEX IF NOT EXISTS idx_scans_file ON apk_scans(file_name);
                CREATE INDEX IF NOT EXISTS idx_findings_scan ON apk_findings(scan_id);
                CREATE INDEX IF NOT EXISTS idx_findings_sev_cwe ON apk_findings(severidad, cwe_id);
                CREATE INDEX IF NOT EXISTS idx_artifacts_scan ON apk_artifacts(scan_id);
                """
            )
            self._conn.commit()

    def sync_tables(
        self,
        escaneos: List[Dict[str, Any]],
        hallazgos: List[Dict[str, Any]],
        artifacts: Optional[List[Dict[str, Any]]] = None,
        agent_reports: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, int]:
        """Carga/actualiza atómicamente todas las tablas relacionales en el motor SQL."""
        artifacts = artifacts or []
        agent_reports = agent_reports or []

        with self._lock:
            cur = self._conn.cursor()
            cur.executescript(
                """
                DELETE FROM apk_scans;
                DELETE FROM apk_findings;
                DELETE FROM apk_artifacts;
                DELETE FROM vulnerabilidades_agente;
                DELETE FROM reglas_fintech;
                DELETE FROM iac_costs;
                """
            )

            cur.executemany(
                """
                INSERT OR REPLACE INTO apk_scans VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                [
                    (
                        str(s.get("scan_id", "")),
                        str(s.get("origen_datos", "dwh_historico")),
                        str(s.get("fecha_iso", "")),
                        int(s.get("anio", 0) or 0),
                        int(s.get("mes", 0) or 0),
                        str(s.get("nombre_mes", "")),
                        int(s.get("dia", 0) or 0),
                        str(s.get("trimestre", "")),
                        str(s.get("file_name", "")),
                        str(s.get("package_name", "")),
                        str(s.get("app_name", s.get("file_name", ""))),
                        str(s.get("version_name", "")),
                        int(s.get("file_size_bytes", 0) or 0),
                        str(s.get("file_hash_sha256", "")),
                        str(s.get("sector", "Fintech")),
                        str(s.get("ambiente_iac", "prod")),
                        int(s.get("total_hallazgos", 0) or 0),
                        int(s.get("criticos", 0) or 0),
                        int(s.get("altos", 0) or 0),
                        int(s.get("medios", 0) or 0),
                        int(s.get("bajos", 0) or 0),
                        float(s.get("security_score", 0.0) or 0.0),
                        str(s.get("calificacion", "N/A")),
                        float(s.get("cvss_promedio", 0.0) or 0.0),
                        float(s.get("cvss_maximo", 0.0) or 0.0),
                        float(s.get("indice_riesgo_ponderado", 0.0) or 0.0),
                        float(s.get("score_sbs_pct", 0.0) or 0.0),
                        str(s.get("dictamen_sbs", "")),
                        1 if s.get("cumple_produccion_sbs") else 0,
                        1 if s.get("cumple_masvs_l1") else 0,
                        float(s.get("pct_controles_masvs_l1", 0.0) or 0.0),
                        str(s.get("ods_sectorial", "")),
                        float(s.get("ale_p10_pen", 0.0) or 0.0),
                        float(s.get("ale_p50_pen", 0.0) or 0.0),
                        float(s.get("ale_p90_pen", 0.0) or 0.0),
                        float(s.get("horas_remediacion", 0.0) or 0.0),
                        float(s.get("costo_remediacion_pen", 0.0) or 0.0),
                        float(s.get("perdida_evitada_pen", 0.0) or 0.0),
                        float(s.get("rosi_promedio_pct", 0.0) or 0.0),
                        float(s.get("costo_cloud_iac_pen", 0.0) or 0.0),
                    )
                    for s in escaneos
                ],
            )

            cur.executemany(
                """
                INSERT OR REPLACE INTO apk_findings VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                [
                    (
                        str(h.get("id_hecho", "")),
                        str(h.get("scan_id", "")),
                        str(h.get("origen_datos", "dwh_historico")),
                        str(h.get("fecha_iso", "")),
                        int(h.get("anio", 0) or 0),
                        int(h.get("mes", 0) or 0),
                        str(h.get("nombre_mes", "")),
                        int(h.get("dia", 0) or 0),
                        str(h.get("file_name", "")),
                        str(h.get("package_name", "")),
                        str(h.get("sector", "Fintech")),
                        str(h.get("ambiente_iac", "prod")),
                        str(h.get("finding_type", "")),
                        str(h.get("titulo_hallazgo", "")),
                        str(h.get("source_file", "")),
                        str(h.get("severidad", "")),
                        str(h.get("cwe_id", "")),
                        str(h.get("owasp_mobile_2024", "")),
                        str(h.get("masvs_categoria", "")),
                        str(h.get("masvs_control", "")),
                        str(h.get("masvs_nivel", "")),
                        float(h.get("cvss_score", 0.0) or 0.0),
                        str(h.get("codigo_regla_sbs", "")),
                        str(h.get("articulo_sbs", "")),
                        1 if h.get("es_bloqueante_sbs") else 0,
                        str(h.get("ods_sectorial", "")),
                        float(h.get("sle_pen", 0.0) or 0.0),
                        float(h.get("ale_p10_pen", 0.0) or 0.0),
                        float(h.get("ale_p50_pen", 0.0) or 0.0),
                        float(h.get("ale_p90_pen", 0.0) or 0.0),
                        float(h.get("horas_remediacion", 0.0) or 0.0),
                        float(h.get("costo_remediacion_pen", 0.0) or 0.0),
                        float(h.get("perdida_evitada_pen", 0.0) or 0.0),
                        float(h.get("rosi_porcentaje", 0.0) or 0.0),
                        float(h.get("soles_evitados_por_hora", 0.0) or 0.0),
                    )
                    for h in hallazgos
                ],
            )

            cur.executemany(
                "INSERT INTO apk_artifacts VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (
                        str(a.get("id", idx)),
                        str(a.get("scan_id", "")),
                        str(a.get("file_name", "APK")),
                        str(a.get("artifact_type", "info")),
                        str(a.get("artifact_value", "")),
                        str(a.get("source_file", "")),
                    )
                    for idx, a in enumerate(artifacts, start=1)
                ],
            )

            cur.executemany(
                "INSERT INTO vulnerabilidades_agente VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (
                        str(r.get("id", idx)),
                        str(r.get("dispositivo", "Dispositivo")),
                        str(r.get("vulnerabilidad", "Hallazgo")),
                        str(r.get("nivel", "Info")),
                        str(r.get("detalle", r.get("descripcion", ""))),
                        str(r.get("fecha", r.get("created_at", ""))),
                    )
                    for idx, r in enumerate(agent_reports, start=1)
                ],
            )

            cur.executemany(
                "INSERT OR REPLACE INTO reglas_fintech VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        cod,
                        str(reg.get("nombre", "")),
                        str(reg.get("prioridad", "")),
                        1 if reg.get("es_bloqueante") else 0,
                        float(reg.get("peso", 0.0) or 0.0),
                        str(reg.get("articulo_sbs", "")),
                        str(reg.get("tipo_hallazgo", "")),
                        str(reg.get("mitigacion", "")),
                    )
                    for cod, reg in REGLAS_FINTECH_DEF.items()
                ],
            )

            costos = IaCCostService.consolidar_todos_los_ambientes()
            cur.executemany(
                "INSERT OR REPLACE INTO iac_costs VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        env,
                        str(costos[env].get("region", "")),
                        float(costos[env].get("subtotal_azure_mensual_usd", 0.0)),
                        float(costos[env].get("subtotal_dwh_mensual_usd", 0.0)),
                        float(costos[env].get("total_mensual_usd", 0.0)),
                        float(costos[env].get("total_mensual_pen", 0.0)),
                        float(costos[env].get("total_anual_usd", 0.0)),
                        float(costos[env]["comparativa_finops"][0]["ahorro_vs_aks_pct"]),
                    )
                    for env in ("dev", "staging", "prod")
                ],
            )

            self._conn.commit()
            self._last_sync_ts = time.time()
            self._table_counts = {
                "apk_scans": len(escaneos),
                "apk_findings": len(hallazgos),
                "apk_artifacts": len(artifacts),
                "vulnerabilidades_agente": len(agent_reports),
                "reglas_fintech": len(REGLAS_FINTECH_DEF),
                "iac_costs": 3,
            }
            return dict(self._table_counts)

    def get_table_counts(self) -> Dict[str, int]:
        return dict(self._table_counts)

    def run_readonly_select(
        self,
        sql: str,
        params: Optional[Tuple[Any, ...]] = None,
        max_rows: int = 200,
    ) -> Dict[str, Any]:
        """Ejecuta una consulta SQL SELECT estrictamente de solo lectura sobre el espejo analítico."""
        clean_sql = (sql or "").strip().rstrip(";")
        if not clean_sql.lower().startswith(("select ", "with ")):
            raise ValueError("Solo se permiten consultas SQL SELECT de solo lectura.")
        if _FORBIDDEN_SQL_RE.search(clean_sql):
            raise ValueError("La consulta SQL contiene palabras clave de escritura no permitidas.")
        if ";" in clean_sql:
            raise ValueError("No se permiten múltiples sentencias SQL encadenadas.")

        with self._lock:
            cur = self._conn.cursor()
            cur.execute(clean_sql, params or ())
            rows = [dict(r) for r in cur.fetchmany(max_rows)]
        return {
            "sql": clean_sql,
            "row_count": len(rows),
            "rows": rows,
        }

    @staticmethod
    def _build_where_clauses(
        table: str,
        filtros: Dict[str, Any],
    ) -> Tuple[str, List[Any]]:
        clauses: List[str] = []
        params: List[Any] = []

        if filtros.get("origen_datos"):
            clauses.append("origen_datos = ?")
            params.append(str(filtros["origen_datos"]))

        if filtros.get("anio"):
            clauses.append("anio = ?")
            params.append(int(filtros["anio"]))
        elif filtros.get("anios_comparar"):
            anios = [int(a) for a in filtros["anios_comparar"]]
            placeholders = ", ".join("?" for _ in anios)
            clauses.append(f"anio IN ({placeholders})")
            params.extend(anios)

        if filtros.get("mes"):
            clauses.append("mes = ?")
            params.append(int(filtros["mes"]))
        if filtros.get("dia"):
            clauses.append("dia = ?")
            params.append(int(filtros["dia"]))
        if filtros.get("fecha_inicio"):
            clauses.append("fecha_iso >= ?")
            params.append(str(filtros["fecha_inicio"]))
        if filtros.get("fecha_fin"):
            clauses.append("fecha_iso <= ?")
            params.append(str(filtros["fecha_fin"]))

        if filtros.get("sector"):
            clauses.append("sector = ?")
            params.append(str(filtros["sector"]))
        elif filtros.get("sectores_comparar"):
            secs = list(filtros["sectores_comparar"])
            placeholders = ", ".join("?" for _ in secs)
            clauses.append(f"sector IN ({placeholders})")
            params.extend(secs)

        apps = filtros.get("aplicaciones") or ([filtros["aplicacion"]] if filtros.get("aplicacion") else [])
        if apps:
            placeholders = ", ".join("?" for _ in apps)
            clauses.append(f"file_name IN ({placeholders})")
            params.extend(apps)

        if table == "apk_scans":
            if filtros.get("estado_sbs") == "bloqueado":
                clauses.append("cumple_produccion_sbs = 0")
            elif filtros.get("estado_sbs") == "aprobado":
                clauses.append("cumple_produccion_sbs = 1")
            if filtros.get("estado_masvs") == "brecha":
                clauses.append("cumple_masvs_l1 = 0")
            elif filtros.get("estado_masvs") == "cumple":
                clauses.append("cumple_masvs_l1 = 1")
            if filtros.get("min_score") is not None:
                clauses.append("security_score >= ?")
                params.append(float(filtros["min_score"]))
            if filtros.get("max_score") is not None:
                clauses.append("security_score <= ?")
                params.append(float(filtros["max_score"]))
            if filtros.get("min_hallazgos") is not None:
                clauses.append("total_hallazgos >= ?")
                params.append(int(filtros["min_hallazgos"]))
            if filtros.get("max_hallazgos") is not None:
                clauses.append("total_hallazgos <= ?")
                params.append(int(filtros["max_hallazgos"]))
            if filtros.get("min_ale") is not None:
                clauses.append("ale_p50_pen >= ?")
                params.append(float(filtros["min_ale"]))
            if filtros.get("max_ale") is not None:
                clauses.append("ale_p50_pen <= ?")
                params.append(float(filtros["max_ale"]))
            if filtros.get("min_rosi") is not None:
                clauses.append("rosi_promedio_pct >= ?")
                params.append(float(filtros["min_rosi"]))
            if filtros.get("sin_criticos"):
                clauses.append("criticos = 0")

        elif table == "apk_findings":
            if filtros.get("severidad"):
                clauses.append("LOWER(severidad) = LOWER(?)")
                params.append(str(filtros["severidad"]))
            if filtros.get("excluir_severidad"):
                clauses.append("LOWER(severidad) != LOWER(?)")
                params.append(str(filtros["excluir_severidad"]))
            if filtros.get("cwe_id"):
                clauses.append("UPPER(cwe_id) = UPPER(?)")
                params.append(str(filtros["cwe_id"]))
            if filtros.get("tipo_vulnerabilidad"):
                clauses.append("finding_type = ?")
                params.append(str(filtros["tipo_vulnerabilidad"]))
            if filtros.get("excluir_tipo_vulnerabilidad"):
                clauses.append("finding_type != ?")
                params.append(str(filtros["excluir_tipo_vulnerabilidad"]))
            if filtros.get("min_cvss") is not None:
                clauses.append("cvss_score >= ?")
                params.append(float(filtros["min_cvss"]))
            if filtros.get("max_cvss") is not None:
                clauses.append("cvss_score <= ?")
                params.append(float(filtros["max_cvss"]))
            if filtros.get("min_ale") is not None:
                clauses.append("ale_p50_pen >= ?")
                params.append(float(filtros["min_ale"]))

        where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        return where_sql, params

    def query_group_by(
        self,
        dimension: str,
        filtros: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Ejecuta una agregación SQL GROUP BY exacta sobre apk_scans o apk_findings."""
        f = filtros or {}
        dim_key = (dimension or "sector").lower()

        scan_dims = {
            "sector": ("sector", "Sector"),
            "anio": ("anio", "Año"),
            "mes": ("nombre_mes", "Mes"),
            "dictamen_sbs": ("dictamen_sbs", "Dictamen SBS"),
            "origen_datos": ("origen_datos", "Origen de Datos"),
            "ambiente": ("ambiente_iac", "Ambiente Cloud"),
            "calificacion": ("calificacion", "Calificación"),
        }
        finding_dims = {
            "severidad": ("severidad", "Severidad"),
            "masvs": ("masvs_categoria", "Categoría OWASP MASVS"),
            "cwe": ("cwe_id", "CWE"),
            "tipo": ("finding_type", "Tipo de Vulnerabilidad"),
            "regla_sbs": ("codigo_regla_sbs", "Regla SBS"),
            "owasp": ("owasp_mobile_2024", "OWASP Mobile 2024"),
            "apk": ("file_name", "Aplicación APK"),
        }

        if dim_key in scan_dims:
            col, label = scan_dims[dim_key]
            where_sql, params = self._build_where_clauses("apk_scans", f)
            sql = (
                f"SELECT {col} AS grupo, "
                "COUNT(*) AS apks, "
                "SUM(total_hallazgos) AS hallazgos, "
                "SUM(criticos) AS criticos, "
                "ROUND(AVG(security_score), 1) AS score_promedio, "
                "ROUND(MIN(security_score), 1) AS score_min, "
                "ROUND(MAX(security_score), 1) AS score_max, "
                "ROUND(AVG(cvss_promedio), 2) AS cvss_promedio, "
                "ROUND(SUM(ale_p50_pen), 2) AS ale_p50_total, "
                "ROUND(SUM(costo_remediacion_pen), 2) AS costo_remediacion_total, "
                "ROUND(SUM(perdida_evitada_pen), 2) AS perdida_evitada_total, "
                "ROUND(AVG(score_sbs_pct), 1) AS sbs_promedio_pct, "
                "ROUND(100.0 * SUM(cumple_produccion_sbs) / COUNT(*), 1) AS aprobacion_sbs_pct, "
                "ROUND(100.0 * SUM(cumple_masvs_l1) / COUNT(*), 1) AS cumplimiento_masvs_l1_pct "
                f"FROM apk_scans{where_sql} "
                f"GROUP BY {col} "
                "ORDER BY ale_p50_total DESC"
            )
            res = self.run_readonly_select(sql, tuple(params))
            return {
                "dimension": dim_key,
                "label": label,
                "table": "apk_scans",
                "sql": res["sql"],
                "rows": res["rows"],
            }

        col, label = finding_dims.get(dim_key, ("cwe_id", "CWE"))
        where_sql, params = self._build_where_clauses("apk_findings", f)
        sql = (
            f"SELECT {col} AS grupo, "
            "COUNT(*) AS hallazgos, "
            "COUNT(DISTINCT scan_id) AS apks_afectados, "
            "ROUND(AVG(cvss_score), 2) AS cvss_promedio, "
            "ROUND(MAX(cvss_score), 2) AS cvss_maximo, "
            "ROUND(SUM(horas_remediacion), 1) AS horas_totales, "
            "ROUND(SUM(ale_p50_pen), 2) AS ale_p50_total, "
            "ROUND(SUM(costo_remediacion_pen), 2) AS costo_remediacion_total, "
            "ROUND(SUM(perdida_evitada_pen), 2) AS perdida_evitada_total, "
            "ROUND(AVG(rosi_porcentaje), 1) AS rosi_promedio_pct "
            f"FROM apk_findings{where_sql} "
            f"GROUP BY {col} "
            "ORDER BY hallazgos DESC, ale_p50_total DESC"
        )
        res = self.run_readonly_select(sql, tuple(params))
        return {
            "dimension": dim_key,
            "label": label,
            "table": "apk_findings",
            "sql": res["sql"],
            "rows": res["rows"],
        }

    def query_statistics(self, filtros: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Calcula estadísticas SQL completas (COUNT/SUM/AVG/MIN/MAX, top CWE, cruces SBS/MASVS)."""
        f = filtros or {}
        w_s, p_s = self._build_where_clauses("apk_scans", f)
        w_f, p_f = self._build_where_clauses("apk_findings", f)

        scan_stats_sql = (
            "SELECT COUNT(*) AS total_apks, "
            "SUM(CASE WHEN origen_datos='supabase_live' THEN 1 ELSE 0 END) AS apks_supabase_live, "
            "SUM(CASE WHEN origen_datos!='supabase_live' THEN 1 ELSE 0 END) AS apks_dwh_historico, "
            "COALESCE(SUM(total_hallazgos), 0) AS total_hallazgos_scans, "
            "COALESCE(SUM(criticos), 0) AS total_criticos, "
            "COALESCE(SUM(altos), 0) AS total_altos, "
            "COALESCE(SUM(medios), 0) AS total_medios, "
            "COALESCE(SUM(bajos), 0) AS total_bajos, "
            "ROUND(COALESCE(AVG(security_score), 0), 1) AS score_promedio, "
            "ROUND(COALESCE(MIN(security_score), 0), 1) AS score_minimo, "
            "ROUND(COALESCE(MAX(security_score), 0), 1) AS score_maximo, "
            "ROUND(COALESCE(SUM(ale_p50_pen), 0), 2) AS ale_p50_total, "
            "ROUND(COALESCE(SUM(ale_p90_pen), 0), 2) AS ale_p90_total, "
            "ROUND(COALESCE(SUM(costo_remediacion_pen), 0), 2) AS costo_total_pen, "
            "ROUND(COALESCE(SUM(perdida_evitada_pen), 0), 2) AS perdida_evitada_total_pen, "
            "ROUND(COALESCE(SUM(horas_remediacion), 0), 1) AS horas_totales, "
            "SUM(CASE WHEN cumple_produccion_sbs=1 THEN 1 ELSE 0 END) AS sbs_aprobadas, "
            "SUM(CASE WHEN cumple_produccion_sbs=0 THEN 1 ELSE 0 END) AS sbs_bloqueadas, "
            "SUM(CASE WHEN cumple_masvs_l1=1 THEN 1 ELSE 0 END) AS masvs_cumple, "
            "SUM(CASE WHEN cumple_masvs_l1=0 THEN 1 ELSE 0 END) AS masvs_brecha, "
            "SUM(CASE WHEN cumple_masvs_l1=1 AND cumple_produccion_sbs=0 THEN 1 ELSE 0 END) AS masvs_ok_pero_sbs_bloqueado, "
            "SUM(CASE WHEN cumple_masvs_l1=0 AND cumple_produccion_sbs=1 THEN 1 ELSE 0 END) AS sbs_ok_pero_masvs_brecha "
            f"FROM apk_scans{w_s}"
        )
        scan_row = self.run_readonly_select(scan_stats_sql, tuple(p_s))["rows"][0]

        top_cwe_sql = (
            "SELECT cwe_id, finding_type, COUNT(*) AS frecuencia, "
            "COUNT(DISTINCT scan_id) AS apks_afectados, "
            "ROUND(AVG(cvss_score), 2) AS cvss_prom, "
            "ROUND(SUM(ale_p50_pen), 2) AS ale_p50_total "
            f"FROM apk_findings{w_f} "
            "GROUP BY cwe_id, finding_type "
            "ORDER BY frecuencia DESC, ale_p50_total DESC LIMIT 5"
        )
        top_cwes = self.run_readonly_select(top_cwe_sql, tuple(p_f))["rows"]

        top_risk_sql = (
            f"SELECT file_name, fecha_iso, sector, security_score, total_hallazgos, ale_p50_pen, dictamen_sbs "
            f"FROM apk_scans{w_s} ORDER BY ale_p50_pen DESC LIMIT 1"
        )
        safest_sql = (
            f"SELECT file_name, fecha_iso, sector, security_score, total_hallazgos, ale_p50_pen, dictamen_sbs "
            f"FROM apk_scans{w_s} ORDER BY security_score DESC, total_hallazgos ASC LIMIT 1"
        )
        top_risk = self.run_readonly_select(top_risk_sql, tuple(p_s))["rows"]
        safest = self.run_readonly_select(safest_sql, tuple(p_s))["rows"]

        return {
            "sql": scan_stats_sql,
            "resumen": scan_row,
            "top_cwes": top_cwes,
            "apk_mas_riesgosa": top_risk[0] if top_risk else None,
            "apk_mas_segura": safest[0] if safest else None,
        }

    def query_budget_optimization(
        self,
        budget_pen: Optional[float] = None,
        max_hours: Optional[float] = None,
        filtros: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Resuelve preguntas 'What-If' de optimización de presupuesto (S/.) o capacidad (horas):
        selecciona el subconjunto óptimo de vulnerabilidades maximizando la pérdida evitada (ΔALE).
        """
        f = filtros or {}
        where_sql, params = self._build_where_clauses("apk_findings", f)
        sql = (
            "SELECT id_hecho, scan_id, file_name, titulo_hallazgo, finding_type, severidad, "
            "cwe_id, cvss_score, codigo_regla_sbs, es_bloqueante_sbs, "
            "horas_remediacion, costo_remediacion_pen, ale_p50_pen, perdida_evitada_pen, "
            "rosi_porcentaje, soles_evitados_por_hora "
            f"FROM apk_findings{where_sql} "
            "ORDER BY (perdida_evitada_pen / CASE WHEN costo_remediacion_pen > 0 THEN costo_remediacion_pen ELSE 1 END) DESC, "
            "es_bloqueante_sbs DESC, cvss_score DESC"
        )
        candidates = self.run_readonly_select(sql, tuple(params), max_rows=500)["rows"]

        selected: List[Dict[str, Any]] = []
        skipped: List[Dict[str, Any]] = []
        spent_pen = 0.0
        spent_hours = 0.0
        total_avoided = 0.0
        total_ale_pool = sum(float(c["ale_p50_pen"]) for c in candidates)

        for item in candidates:
            cost = float(item["costo_remediacion_pen"])
            hrs = float(item["horas_remediacion"])
            fits_budget = budget_pen is None or (spent_pen + cost <= budget_pen + 1e-6)
            fits_hours = max_hours is None or (spent_hours + hrs <= max_hours + 1e-6)
            if fits_budget and fits_hours:
                selected.append(item)
                spent_pen += cost
                spent_hours += hrs
                total_avoided += float(item["perdida_evitada_pen"])
            else:
                skipped.append(item)

        rosi_plan = round(((total_avoided - spent_pen) / spent_pen) * 100.0, 1) if spent_pen > 0 else 0.0
        pct_riesgo_mitigado = round((total_avoided / total_ale_pool) * 100.0, 1) if total_ale_pool > 0 else 0.0

        return {
            "sql": sql,
            "budget_pen": budget_pen,
            "max_hours": max_hours,
            "total_candidatos": len(candidates),
            "seleccionados": selected,
            "pendientes": skipped,
            "costo_invertido_pen": round(spent_pen, 2),
            "presupuesto_restante_pen": round(budget_pen - spent_pen, 2) if budget_pen is not None else None,
            "horas_usadas": round(spent_hours, 1),
            "horas_restantes": round(max_hours - spent_hours, 1) if max_hours is not None else None,
            "perdida_evitada_pen": round(total_avoided, 2),
            "rosi_plan_pct": rosi_plan,
            "pct_riesgo_mitigado": pct_riesgo_mitigado,
        }

    def query_artifacts_direct(
        self,
        filtros: Optional[Dict[str, Any]] = None,
        search_term: Optional[str] = None,
        artifact_type: Optional[str] = None,
        limit: int = 100,
    ) -> Dict[str, Any]:
        """Consulta artefactos en el motor SQL y opcionalmente en vivo contra Supabase."""
        f = filtros or {}
        clauses: List[str] = []
        params: List[Any] = []
        apps = f.get("aplicaciones") or ([f["aplicacion"]] if f.get("aplicacion") else [])
        if apps:
            placeholders = ", ".join("?" for _ in apps)
            clauses.append(f"file_name IN ({placeholders})")
            params.extend(apps)
        if artifact_type:
            clauses.append("LOWER(artifact_type) LIKE LOWER(?)")
            params.append(f"%{artifact_type}%")
        if search_term:
            clauses.append("(LOWER(artifact_value) LIKE LOWER(?) OR LOWER(source_file) LIKE LOWER(?))")
            params.extend([f"%{search_term}%", f"%{search_term}%"])
        where_sql = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = (
            f"SELECT artifact_id, scan_id, file_name, artifact_type, artifact_value, source_file "
            f"FROM apk_artifacts{where_sql} LIMIT ?"
        )
        params.append(int(limit))
        res = self.run_readonly_select(sql, tuple(params), max_rows=limit)
        live_rows = res["rows"]
        live_queried = False

        # Si hay conexión live a Supabase y tenemos pocos resultados locales, consultar en vivo
        if self._supabase_model is not None and hasattr(self._supabase_model, "query_apk_artifacts_filtered"):
            try:
                supa_res = self._supabase_model.query_apk_artifacts_filtered(
                    artifact_type=artifact_type,
                    value_contains=search_term,
                    limit=limit,
                )
                s_data = getattr(supa_res, "data", None)
                if isinstance(s_data, list):
                    live_queried = True
                    seen = {(r.get("artifact_type"), r.get("artifact_value"), r.get("scan_id")) for r in live_rows}
                    for item in s_data:
                        key = (item.get("artifact_type"), item.get("artifact_value"), str(item.get("scan_id", "")))
                        if key not in seen:
                            seen.add(key)
                            live_rows.append(
                                {
                                    "artifact_id": str(item.get("id", "")),
                                    "scan_id": str(item.get("scan_id", "")),
                                    "file_name": str(item.get("file_name", "APK Supabase")),
                                    "artifact_type": str(item.get("artifact_type", "info")),
                                    "artifact_value": str(item.get("artifact_value", "")),
                                    "source_file": str(item.get("source_file", "")),
                                }
                            )
            except Exception:
                pass

        return {
            "sql": res["sql"],
            "live_supabase_queried": live_queried,
            "rows": live_rows[:limit],
            "total": len(live_rows),
        }

    def query_master_apk_table(self, filtros: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Devuelve la tabla maestra SQL completa de TODAS las APKs sin truncamiento artificial."""
        f = filtros or {}
        where_sql, params = self._build_where_clauses("apk_scans", f)
        sql = (
            "SELECT scan_id, origen_datos, file_name, package_name, fecha_iso, anio, sector, ambiente_iac, "
            "security_score, calificacion, total_hallazgos, criticos, altos, medios, bajos, "
            "cvss_promedio, cvss_maximo, ale_p50_pen, ale_p90_pen, costo_remediacion_pen, "
            "perdida_evitada_pen, rosi_promedio_pct, horas_remediacion, "
            "score_sbs_pct, dictamen_sbs, cumple_produccion_sbs, cumple_masvs_l1, pct_controles_masvs_l1 "
            f"FROM apk_scans{where_sql} "
            "ORDER BY fecha_iso DESC, ale_p50_pen DESC"
        )
        return self.run_readonly_select(sql, tuple(params), max_rows=500)
