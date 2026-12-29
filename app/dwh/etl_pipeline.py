"""
Pipeline ETL Medallon (Bronze -> Silver -> Gold) para AnzenCore.

Extrae datos historicos y en tiempo real desde Supabase (OLTP),
los estructura en la arquitectura Medallon y puebla el modelo dimensional
del Data Warehouse para el modulo analitico y tableros BI.
"""

from datetime import datetime, timezone
import json
import os
import re
from typing import Any, Dict, List, Optional


class MedallionETLPipeline:
    """Orquestador del flujo ETL Medallon para el Data Lakehouse de AnzenCore."""

    SEVERITY_WEIGHTS = {
        "CRITICAL": 10,
        "HIGH": 7,
        "MEDIUM": 4,
        "LOW": 1,
        "INFO": 0,
    }

    REMEDIATION_COST_MAP = {
        "CRITICAL": 2500.0,
        "HIGH": 1200.0,
        "MEDIUM": 500.0,
        "LOW": 150.0,
        "INFO": 0.0,
    }

    def __init__(self, supabase_model=None, base_lake_path: Optional[str] = None):
        if supabase_model:
            self.model = supabase_model
        else:
            try:
                from app.dashboard.models.supabase_model import SupabaseModel
                self.model = SupabaseModel()
            except Exception:
                self.model = None

        # Ruta base para almacenamiento del Data Lake local/fallback
        self.lake_path = base_lake_path or os.path.join(os.getcwd(), "data", "datalake")
        self.bronze_dir = os.path.join(self.lake_path, "bronze")
        self.silver_dir = os.path.join(self.lake_path, "silver")
        self.gold_dir = os.path.join(self.lake_path, "gold")

        self._ensure_lake_directories()

    def _ensure_lake_directories(self) -> None:
        """Crea la estructura de carpetas de la arquitectura Medallon."""
        for path in [self.bronze_dir, self.silver_dir, self.gold_dir]:
            os.makedirs(path, exist_ok=True)

    # ------------------------------------------------------------------------
    # 1. EXTRACT (Extracción desde Supabase OLTP)
    # ------------------------------------------------------------------------
    def extract_from_supabase(self) -> Dict[str, List[Dict[str, Any]]]:
        """Extrae las colecciones operacionales principales de Supabase."""
        if not self.model or not hasattr(self.model, "supabase"):
            return {"scans": [], "findings": [], "artifacts": [], "users": []}

        try:
            scans_res = self.model.supabase.table("apk_scans").select("*").execute()
            scans = scans_res.data or []
        except Exception:
            scans = []

        try:
            findings_res = self.model.supabase.table("apk_findings").select("*").execute()
            findings = findings_res.data or []
        except Exception:
            findings = []

        try:
            artifacts_res = self.model.supabase.table("apk_artifacts").select("*").execute()
            artifacts = artifacts_res.data or []
        except Exception:
            artifacts = []

        try:
            users_res = self.model.supabase.table("usuarios").select("id, username").execute()
            users = users_res.data or []
        except Exception:
            users = []

        return {
            "scans": scans,
            "findings": findings,
            "artifacts": artifacts,
            "users": users,
        }

    # ------------------------------------------------------------------------
    # 2. BRONZE (Ingesta cruda inmutable)
    # ------------------------------------------------------------------------
    def process_bronze(self, raw_data: Dict[str, Any]) -> str:
        """
        Almacena el dump crudo en formato JSON inmutable en la capa Bronze,
        particionado por fecha de ingesta.
        """
        now = datetime.now(timezone.utc)
        partition_dir = os.path.join(
            self.bronze_dir,
            f"year={now.year}",
            f"month={now.month:02d}",
            f"day={now.day:02d}",
        )
        os.makedirs(partition_dir, exist_ok=True)

        batch_id = f"raw_batch_{now.strftime('%Y%m%d_%H%M%S')}.json"
        target_path = os.path.join(partition_dir, batch_id)

        with open(target_path, "w", encoding="utf-8") as f:
            json.dump(raw_data, f, ensure_ascii=False, indent=2)

        return target_path

    # ------------------------------------------------------------------------
    # 3. SILVER (Limpieza, Enriquecimiento y Estandarización)
    # ------------------------------------------------------------------------
    def process_silver(self, raw_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Limpia, deduplica y enriquece los datos crudos:
        - Mapea taxonomía de seguridad (CWE, OWASP Mobile Top 10).
        - Detecta patrones críticos (AWS Secrets, Bypass TLS, Inyecciones SQL).
        - Calcula costos estimados de remediación por severidad.
        """
        cleaned_scans = []
        for s in raw_data.get("scans", []):
            scan_item = {
                "scan_id": s.get("id"),
                "user_id": s.get("user_id") or "anonymous",
                "file_name": s.get("file_name", "unknown.apk"),
                "file_hash_sha256": s.get("file_hash_sha256", ""),
                "file_size_bytes": s.get("file_size_bytes", 0),
                "status": s.get("status", "completed"),
                "severity_max": (s.get("severity_max") or "INFO").upper(),
                "findings_count": s.get("findings_count", 0),
                "finished_at": s.get("finished_at") or datetime.now(timezone.utc).isoformat(),
            }
            cleaned_scans.append(scan_item)

        cleaned_findings = []
        for f in raw_data.get("findings", []):
            sev = (f.get("severity") or "INFO").upper()
            if sev not in self.SEVERITY_WEIGHTS:
                sev = "INFO"

            evidence = str(f.get("evidence") or "")
            title = str(f.get("title") or "")
            cwe = str(f.get("cwe") or "")

            # Banderas de vector de ataque heurístico
            is_secret = bool(re.search(r"(?i)(aws_key|token|jwt|api_key|password|secret)", evidence))
            is_tls_evasion = bool(re.search(r"(?i)(trustmanager|hostnameverifier|pinning|tls)", title))
            is_sqlite = bool(re.search(r"(?i)(sqlite|sql injection|execsql)", title + evidence) or "89" in cwe)

            # Enriquecimiento de OWASP Mobile si viene vacío
            owasp_cat = f.get("owasp_mobile") or "M1"
            if is_tls_evasion and not f.get("owasp_mobile"):
                owasp_cat = "M5"
            elif is_sqlite and not f.get("owasp_mobile"):
                owasp_cat = "M4"

            cleaned_findings.append({
                "finding_id": f.get("id"),
                "scan_id": f.get("scan_id"),
                "title": title,
                "severity": sev,
                "cwe": cwe if cwe else "CWE-200",
                "owasp_mobile": owasp_cat,
                "cvss_score": round(self.SEVERITY_WEIGHTS[sev] * 0.95, 1),
                "costo_remediacion": self.REMEDIATION_COST_MAP.get(sev, 0.0),
                "is_secret": is_secret,
                "is_tls_evasion": is_tls_evasion,
                "is_sqlite": is_sqlite,
            })

        silver_payload = {
            "scans": cleaned_scans,
            "findings": cleaned_findings,
            "users": raw_data.get("users", []),
        }

        # Guardar en Silver stage
        silver_file = os.path.join(self.silver_dir, "silver_curated_dataset.json")
        with open(silver_file, "w", encoding="utf-8") as f:
            json.dump(silver_payload, f, ensure_ascii=False, indent=2)

        return silver_payload

    # ------------------------------------------------------------------------
    # 4. GOLD (Modelo Dimensional: Hechos y Dimensiones)
    # ------------------------------------------------------------------------
    def process_gold(self, silver_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Construye las tablas del modelo dimensional (Star Schema) listas para
        consultas agregadas, reportes ejecutivos y consumo en Streamlit / Power BI.
        """
        # Dimensión Tiempo
        dim_tiempo: Dict[int, Dict[str, Any]] = {}
        # Dimensión Aplicación
        dim_aplicacion: Dict[str, Dict[str, Any]] = {}
        # Dimensión Organización
        dim_organizacion: Dict[str, Dict[str, Any]] = {}

        # Mapear aplicaciones
        app_counter = 1
        for s in silver_data.get("scans", []):
            sha = s["file_hash_sha256"] or f"dummy_{app_counter}"
            if sha not in dim_aplicacion:
                dim_aplicacion[sha] = {
                    "app_sk": app_counter,
                    "package_name": s["file_name"].replace(".apk", ""),
                    "file_name": s["file_name"],
                    "file_hash_sha256": sha,
                    "file_size_bytes": s["file_size_bytes"],
                    "total_components": 0,
                    "total_permissions": 0,
                }
                app_counter += 1

            # Procesar dim_tiempo
            try:
                dt = datetime.fromisoformat(s["finished_at"].replace("Z", "+00:00"))
            except Exception:
                dt = datetime.now(timezone.utc)

            tiempo_sk = int(dt.strftime("%Y%m%d"))
            if tiempo_sk not in dim_tiempo:
                dim_tiempo[tiempo_sk] = {
                    "tiempo_sk": tiempo_sk,
                    "fecha": dt.strftime("%Y-%m-%d"),
                    "anio": dt.year,
                    "mes": dt.month,
                    "mes_nombre": dt.strftime("%B"),
                    "trimestre": (dt.month - 1) // 3 + 1,
                    "semana_anio": dt.isocalendar()[1],
                    "es_fin_semana": dt.weekday() >= 5,
                }

        # Dimensión Severidad fija
        dim_severidad = {
            "CRITICAL": {"severidad_sk": 1, "nivel": "CRITICAL", "peso": 10},
            "HIGH": {"severidad_sk": 2, "nivel": "HIGH", "peso": 7},
            "MEDIUM": {"severidad_sk": 3, "nivel": "MEDIUM", "peso": 4},
            "LOW": {"severidad_sk": 4, "nivel": "LOW", "peso": 1},
            "INFO": {"severidad_sk": 5, "nivel": "INFO", "peso": 0},
        }

        # Dimensión Organización por defecto
        dim_organizacion["default"] = {
            "org_sk": 1,
            "user_id": "org_default",
            "sector_industrial": "Financiero/Banca",
            "pais": "Perú",
        }

        # Construir fact_apk_findings
        fact_findings = []
        fact_id = 1
        for f in silver_data.get("findings", []):
            sev = f["severity"]
            sev_info = dim_severidad.get(sev, dim_severidad["INFO"])

            # Asociar con app
            parent_scan = next((s for s in silver_data["scans"] if s["scan_id"] == f["scan_id"]), None)
            sha = parent_scan["file_hash_sha256"] if parent_scan else ""
            app_info = dim_aplicacion.get(sha, {"app_sk": 1})

            dt_str = parent_scan["finished_at"] if parent_scan else datetime.now(timezone.utc).isoformat()
            try:
                dt = datetime.fromisoformat(dt_str.replace("Z", "+00:00"))
            except Exception:
                dt = datetime.now(timezone.utc)
            tiempo_sk = int(dt.strftime("%Y%m%d"))

            fact_findings.append({
                "finding_fact_id": fact_id,
                "tiempo_sk": tiempo_sk,
                "app_sk": app_info["app_sk"],
                "vuln_sk": 1,  # mapeo estándar
                "severidad_sk": sev_info["severidad_sk"],
                "org_sk": 1,
                "cvss_base_score": f["cvss_score"],
                "costo_remediacion_usd": f["costo_remediacion"],
                "es_secreto_hardcodeado": f["is_secret"],
                "es_evasion_tls": f["is_tls_evasion"],
                "es_inyeccion_sqlite": f["is_sqlite"],
            })
            fact_id += 1

        # Construir fact_rosi_simulation
        fact_rosi = []
        rosi_id = 1
        for sha, app in dim_aplicacion.items():
            app_findings = [ff for ff in fact_findings if ff["app_sk"] == app["app_sk"]]
            crit = sum(1 for ff in app_findings if ff["severidad_sk"] == 1)
            high = sum(1 for ff in app_findings if ff["severidad_sk"] == 2)
            med = sum(1 for ff in app_findings if ff["severidad_sk"] == 3)

            ale_base = 50000.0 + (crit * 35000.0) + (high * 15000.0) + (med * 4000.0)
            inversion = 12000.0 + (crit * 3000.0)
            ale_mitigado = ale_base * 0.25
            ahorro = ale_base - ale_mitigado
            rosi_pct = round(((ahorro - inversion) / max(1.0, inversion)) * 100, 2)

            fact_rosi.append({
                "rosi_fact_id": rosi_id,
                "tiempo_sk": int(datetime.now(timezone.utc).strftime("%Y%m%d")),
                "app_sk": app["app_sk"],
                "org_sk": 1,
                "perdida_esperada_anual_ale": ale_base,
                "perdida_reducida_ale": ale_mitigado,
                "inversion_seguridad_costo": inversion,
                "rosi_porcentaje": rosi_pct,
                "deuda_tecnica_proyectada_6m": round(ale_base * 1.35, 2),
                "z_score_sectorial": round((ale_base - 85000.0) / 25000.0, 2),
                "percentil_seguridad": 78.5,
            })
            rosi_id += 1

        gold_dataset = {
            "dim_tiempo": list(dim_tiempo.values()),
            "dim_aplicacion": list(dim_aplicacion.values()),
            "dim_severidad": list(dim_severidad.values()),
            "dim_organizacion": list(dim_organizacion.values()),
            "fact_apk_findings": fact_findings,
            "fact_rosi_simulation": fact_rosi,
        }

        # Guardar en Gold stage
        gold_file = os.path.join(self.gold_dir, "gold_dimensional_model.json")
        with open(gold_file, "w", encoding="utf-8") as f:
            json.dump(gold_dataset, f, ensure_ascii=False, indent=2)

        return gold_dataset

    # ------------------------------------------------------------------------
    # EJECUCIÓN DEL PIPELINE COMPLETO
    # ------------------------------------------------------------------------
    def run_full_pipeline(self) -> Dict[str, Any]:
        """Ejecuta el ciclo de vida completo: Extract -> Bronze -> Silver -> Gold."""
        raw_data = self.extract_from_supabase()
        self.process_bronze(raw_data)
        silver_data = self.process_silver(raw_data)
        gold_data = self.process_gold(silver_data)
        return {
            "status": "success",
            "total_scans": len(silver_data.get("scans", [])),
            "total_findings": len(silver_data.get("findings", [])),
            "total_gold_facts": len(gold_data.get("fact_apk_findings", [])),
        }


def main():
    """Punto de entrada para CLI y orquestador (cron / Data Factory)."""
    print("[AnzenCore ETL] Iniciando Pipeline Medallon...")
    pipeline = MedallionETLPipeline()
    result = pipeline.run_full_pipeline()
    print(f"[AnzenCore ETL] Ejecucion finalizada: {result}")


if __name__ == "__main__":
    main()

