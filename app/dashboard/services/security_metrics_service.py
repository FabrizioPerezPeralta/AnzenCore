"""
Motor de Métricas Avanzadas de Postura de Seguridad para AnzenCore.

Calcula indicadores cuantitativos estandarizados por aplicación y por portafolio:
- Security Score (0 a 100) y calificación de postura (A+, A, B, C, D, F)
- Índice de Riesgo Ponderado (WRI)
- CVSS v3.1 Promedio y Máximo
- Densidad de hallazgos (hallazgos por aplicación / por MB)
- Ratio de exposición crítica/alta (%) y esfuerzo estimado de remediación (SLA en horas)
- Distribución por categoría OWASP Mobile y severidad normalizada
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from app.common.severity import normalize_severity
from app.dashboard.services.clasificador_owasp_cvss import clasificar_hallazgo


SEVERITY_PENALTY = {
    "Critico": 22.0,
    "Alto": 12.0,
    "Medio": 5.0,
    "Bajo": 2.0,
    "Info": 0.5,
}

SEVERITY_WEIGHT = {
    "Critico": 10.0,
    "Alto": 7.0,
    "Medio": 4.0,
    "Bajo": 1.0,
    "Info": 0.2,
}

SEVERITY_SLA_HOURS = {
    "Critico": 24.0,
    "Alto": 16.0,
    "Medio": 8.0,
    "Bajo": 4.0,
    "Info": 1.0,
}


def _normalize_sev_any(raw: Any) -> str:
    val = str(raw or "Info").strip().lower()
    if any(k in val for k in ("crit", "crít")):
        return "Critico"
    if any(k in val for k in ("alt", "high")):
        return "Alto"
    if "med" in val:
        return "Medio"
    if any(k in val for k in ("baj", "low")):
        return "Bajo"
    return normalize_severity(str(raw or "Info")) if raw else "Info"


def _grade_from_score(score: float) -> str:
    if score >= 95.0:
        return "A+"
    if score >= 85.0:
        return "A"
    if score >= 70.0:
        return "B"
    if score >= 55.0:
        return "C"
    if score >= 40.0:
        return "D"
    return "F"


def _posture_status(score: float, critical_count: int) -> str:
    if critical_count > 0 or score < 55.0:
        return "Crítico"
    if score < 75.0:
        return "Moderado"
    if score < 90.0:
        return "Saludable"
    return "Óptimo"


class SecurityMetricsService:
    """Calcula métricas avanzadas de seguridad a nivel de aplicación y portafolio."""

    @classmethod
    def calculate_findings_metrics(
        cls,
        findings: List[Dict[str, Any]],
        file_size_bytes: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Calcula Security Score, WRI, CVSS, densidad, SLA y distribución OWASP de una lista de hallazgos."""
        counts = {"Critico": 0, "Alto": 0, "Medio": 0, "Bajo": 0, "Info": 0}
        cvss_scores: List[float] = []
        owasp_dist: Dict[str, int] = {}
        masvs_dist: Dict[str, int] = {}

        total_penalty = 0.0
        weighted_risk = 0.0
        estimated_hours = 0.0

        for f in findings or []:
            sev = _normalize_sev_any(f.get("severity") or f.get("severidad") or f.get("nivel"))
            counts[sev] = counts.get(sev, 0) + 1
            total_penalty += SEVERITY_PENALTY.get(sev, 1.0)
            weighted_risk += SEVERITY_WEIGHT.get(sev, 1.0)
            estimated_hours += SEVERITY_SLA_HOURS.get(sev, 2.0)

            f_type = str(f.get("finding_type") or f.get("tipo") or "general")
            clasif = clasificar_hallazgo(f_type)
            cvss_val = float(f.get("cvss_score") or f.get("cvss_base_score") or clasif.cvss_base_score)
            cvss_scores.append(cvss_val)

            owasp_key = str(f.get("owasp_mobile_2024") or clasif.owasp_mobile_2024)
            owasp_dist[owasp_key] = owasp_dist.get(owasp_key, 0) + 1

            masvs_key = str(f.get("masvs_categoria") or clasif.masvs_v2_category)
            masvs_dist[masvs_key] = masvs_dist.get(masvs_key, 0) + 1

        total = len(findings or [])
        security_score = round(max(0.0, min(100.0, 100.0 - total_penalty)), 1)
        grade = _grade_from_score(security_score)
        posture = _posture_status(security_score, counts["Critico"])

        cvss_avg = round(sum(cvss_scores) / len(cvss_scores), 2) if cvss_scores else 0.0
        cvss_max = round(max(cvss_scores), 2) if cvss_scores else 0.0

        crit_high = counts["Critico"] + counts["Alto"]
        crit_high_ratio = round((crit_high / total) * 100.0, 1) if total > 0 else 0.0

        size_mb = (file_size_bytes / (1024.0 * 1024.0)) if file_size_bytes and file_size_bytes > 0 else None
        density_per_mb = round(total / size_mb, 2) if size_mb else None

        return {
            "total_hallazgos": total,
            "conteo_severidad": counts,
            "security_score": security_score,
            "calificacion": grade,
            "estado_postura": posture,
            "indice_riesgo_ponderado": round(weighted_risk, 1),
            "cvss_promedio": cvss_avg,
            "cvss_maximo": cvss_max,
            "ratio_critico_alto_pct": crit_high_ratio,
            "esfuerzo_sla_horas": round(estimated_hours, 1),
            "densidad_por_mb": density_per_mb,
            "distribucion_owasp": owasp_dist,
            "distribucion_masvs": masvs_dist,
        }

    @classmethod
    def calculate_portfolio_metrics(
        cls,
        scans: List[Dict[str, Any]],
        reports: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Calcula métricas agregadas de postura a nivel de portafolio desde la lista de escaneos."""
        scans = scans or []
        reports = reports or []

        if not scans:
            return {
                "total_escaneos": 0,
                "total_hallazgos": 0,
                "security_score_promedio": 100.0,
                "calificacion_portafolio": "A+",
                "estado_postura": "Óptimo",
                "escaneos_criticos": 0,
                "escaneos_limpios_pct": 100.0,
                "promedio_hallazgos_por_escaneo": 0.0,
                "total_reportes_agente": len(reports),
                "severidad_dominante": "Info",
            }

        scores: List[float] = []
        total_findings = 0
        critical_scans = 0
        clean_scans = 0
        sev_dist = {"Critico": 0, "Alto": 0, "Medio": 0, "Bajo": 0, "Info": 0}

        for s in scans:
            f_count = int(s.get("findings_count") or s.get("total_hallazgos") or 0)
            total_findings += f_count
            sev = _normalize_sev_any(s.get("severity_max") or "Info")
            sev_dist[sev] = sev_dist.get(sev, 0) + 1

            if sev == "Critico":
                critical_scans += 1
            if f_count == 0:
                clean_scans += 1

            # Estimación consistente del Security Score a partir del resumen del escaneo
            base_penalty = SEVERITY_PENALTY.get(sev, 1.0)
            extra_penalty = max(0, f_count - 1) * 4.5
            scan_score = max(0.0, min(100.0, 100.0 - (base_penalty + extra_penalty if f_count > 0 else 0.0)))
            scores.append(scan_score)

        avg_score = round(sum(scores) / len(scores), 1)
        dominant_sev = max(sev_dist.items(), key=lambda kv: kv[1])[0]
        clean_pct = round((clean_scans / len(scans)) * 100.0, 1)

        return {
            "total_escaneos": len(scans),
            "total_hallazgos": total_findings,
            "security_score_promedio": avg_score,
            "calificacion_portafolio": _grade_from_score(avg_score),
            "estado_postura": _posture_status(avg_score, critical_scans),
            "escaneos_criticos": critical_scans,
            "escaneos_limpios_pct": clean_pct,
            "promedio_hallazgos_por_escaneo": round(total_findings / len(scans), 2),
            "total_reportes_agente": len(reports),
            "severidad_dominante": dominant_sev,
            "distribucion_severidad_max": sev_dist,
        }
