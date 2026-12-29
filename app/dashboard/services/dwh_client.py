"""
Cliente de Servicio para el Data Warehouse (DWH) y Capa Gold de AnzenCore.

Proporciona acceso a las metricas analiticas precalculadas y vistas Gold
desacoplando las consultas complejas de la base de datos operacional (Supabase).
"""

import json
import os
from typing import Any, Dict, List, Optional


class DWHClient:
    """Cliente para la capa analitica Gold del Data Warehouse / Data Lakehouse."""

    def __init__(self, lake_path: Optional[str] = None):
        base_dir = lake_path or os.path.join(os.getcwd(), "data", "datalake")
        self.gold_path = os.path.join(base_dir, "gold", "gold_dimensional_model.json")

    def _load_gold_dataset(self) -> Dict[str, Any]:
        """Carga el modelo dimensional precalculado en la capa Gold."""
        if os.path.exists(self.gold_path):
            try:
                with open(self.gold_path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
        # Retorno de estructura vacia si aun no ha corrido el pipeline ETL
        return {
            "dim_tiempo": [],
            "dim_aplicacion": [],
            "dim_severidad": [],
            "dim_organizacion": [],
            "fact_apk_findings": [],
            "fact_rosi_simulation": [],
        }

    def get_executive_kpis(self) -> Dict[str, Any]:
        """
        Obtiene los Indicadores Clave de Desempeño (KPIs) ejecutivos
        provenientes de la vista Gold 'vw_gold_executive_kpis'.
        """
        gold = self._load_gold_dataset()
        findings = gold.get("fact_apk_findings", [])
        apps = gold.get("dim_aplicacion", [])
        rosi = gold.get("fact_rosi_simulation", [])

        total_apps = len(apps)
        total_vulns = len(findings)
        total_criticas = sum(1 for f in findings if f.get("severidad_sk") == 1)
        total_altas = sum(1 for f in findings if f.get("severidad_sk") == 2)
        
        cvss_list = [f.get("cvss_base_score", 0.0) for f in findings]
        avg_cvss = round(sum(cvss_list) / len(cvss_list), 2) if cvss_list else 0.0

        costo_total = sum(f.get("costo_remediacion_usd", 0.0) for f in findings)
        
        rosi_list = [r.get("rosi_porcentaje", 0.0) for r in rosi]
        avg_rosi = round(sum(rosi_list) / len(rosi_list), 2) if rosi_list else 0.0

        return {
            "total_aplicaciones_analizadas": total_apps,
            "total_vulnerabilidades_detectadas": total_vulns,
            "total_criticas": total_criticas,
            "total_altas": total_altas,
            "promedio_cvss_global": avg_cvss,
            "costo_total_remediacion_usd": costo_total,
            "promedio_retorno_inversion_rosi": avg_rosi,
        }

    def get_monthly_trends(self) -> List[Dict[str, Any]]:
        """
        Obtiene la evolucion historica mensual de hallazgos
        proveniente de la vista Gold 'vw_gold_monthly_trends'.
        """
        gold = self._load_gold_dataset()
        findings = gold.get("fact_apk_findings", [])
        tiempo_map = {t["tiempo_sk"]: t for t in gold.get("dim_tiempo", [])}
        severidad_map = {s["severidad_sk"]: s["nivel"] for s in gold.get("dim_severidad", [])}

        trends: Dict[str, Dict[str, Any]] = {}
        for f in findings:
            t = tiempo_map.get(f.get("tiempo_sk"), {})
            mes_nombre = t.get("mes_nombre", "Reciente")
            sev = severidad_map.get(f.get("severidad_sk"), "INFO")
            key = f"{mes_nombre}_{sev}"

            if key not in trends:
                trends[key] = {
                    "mes": mes_nombre,
                    "severidad": sev,
                    "cantidad_hallazgos": 0,
                    "costo_estimado_usd": 0.0,
                }
            trends[key]["cantidad_hallazgos"] += 1
            trends[key]["costo_estimado_usd"] += f.get("costo_remediacion_usd", 0.0)

        return list(trends.values())

    def get_top_attack_vectors(self) -> Dict[str, int]:
        """Obtiene la distribucion de vectores criticos detectados."""
        gold = self._load_gold_dataset()
        findings = gold.get("fact_apk_findings", [])
        return {
            "secretos_hardcodeados": sum(1 for f in findings if f.get("es_secreto_hardcodeado")),
            "evasion_tls": sum(1 for f in findings if f.get("es_evasion_tls")),
            "inyeccion_sqlite": sum(1 for f in findings if f.get("es_inyeccion_sqlite")),
        }

    def get_rosi_simulations(self) -> List[Dict[str, Any]]:
        """Obtiene el historico de simulaciones financieras y retorno de inversion."""
        gold = self._load_gold_dataset()
        return gold.get("fact_rosi_simulation", [])

