"""
Comparador Avanzado de Versiones y Portafolio de APK para AnzenCore.

Permite:
1. Comparar una versión anterior (base) frente a una versión actualizada (nueva)
   de una aplicación Android (.apk) para verificar:
   - Integridad binaria (SHA-256, tamaño)
   - Hallazgos solucionados, persistentes y nuevos/regresiones (exactos + por clase/CWE)
   - Evolución de Security Score, CVSS v3.1, WRI, SBS N° 504-2021 y OWASP MASVS L1
   - Impacto financiero comparativo FAIR/Monte Carlo (ALE P10 / P50 / P90)
   - Diferencias de artefactos (URLs, IPs, certificados, permisos)
   - Tabla comparativa ejecutiva lado a lado e informes en Markdown / PDF
2. Comparar múltiples APKs (2 a N aplicaciones) en una matriz comparativa consolidada.
"""

from __future__ import annotations

from dataclasses import asdict
from hashlib import sha256
from typing import Any, Dict, List, Optional, Tuple

from app.common.severity import SEVERITY_RANK_DESC
from app.dashboard.config.reglas_fintech import EvaluadorReglasFintech
from app.dashboard.services.apk_analyzer import ApkAnalyzer
from app.dashboard.services.clasificador_owasp_cvss import clasificar_hallazgo
from app.dashboard.services.mapeador_ods import evaluar_cumplimiento_masvs_l1_apk
from app.dashboard.services.security_metrics_service import (
    SecurityMetricsService,
    _normalize_sev_any,
)
from app.dashboard.services.simulacion_escenarios import simular_escenarios_apk


def _finding_signature(finding: Dict[str, Any], occurrence_idx: int = 0) -> Tuple[str, str, str]:
    """Genera una clave normalizada estable para emparejar hallazgos entre versiones."""
    f_type = str(finding.get("finding_type") or finding.get("tipo") or "general").strip().lower()
    title = str(finding.get("title") or finding.get("titulo_hallazgo") or finding.get("titulo") or f_type).strip().lower()
    src = str(finding.get("source_file") or "").strip().lower()
    if occurrence_idx > 0:
        return (f_type, title, f"{src}#{occurrence_idx}")
    return (f_type, title, "")


def _normalize_finding_dict(finding: Any) -> Dict[str, Any]:
    if hasattr(finding, "__dataclass_fields__"):
        raw = asdict(finding)
    else:
        raw = dict(finding)
    f_type = str(raw.get("finding_type") or raw.get("tipo") or "general")
    clasif = clasificar_hallazgo(f_type)
    raw["severity"] = _normalize_sev_any(raw.get("severity") or raw.get("severidad") or clasif.severidad_cualitativa)
    raw["finding_type"] = f_type
    raw["title"] = str(raw.get("title") or raw.get("titulo_hallazgo") or raw.get("titulo") or f_type)
    raw["cwe_id"] = str(raw.get("cwe_id") or raw.get("cwe") or clasif.cwe_id)
    raw["cvss_score"] = float(raw.get("cvss_score") or raw.get("cvss_base_score") or clasif.cvss_base_score)
    raw["owasp_mobile_2024"] = str(raw.get("owasp_mobile_2024") or clasif.owasp_mobile_2024)
    raw["masvs_categoria"] = str(raw.get("masvs_categoria") or clasif.masvs_v2_category)
    return raw


def _normalize_artifact_dict(artifact: Any) -> Dict[str, Any]:
    if hasattr(artifact, "__dataclass_fields__"):
        return asdict(artifact)
    return dict(artifact)


def _index_findings_preserving_duplicates(findings: List[Dict[str, Any]]) -> Dict[Tuple[str, str, str], Dict[str, Any]]:
    indexed: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    counts: Dict[Tuple[str, str], int] = {}
    for f in findings:
        base_pair = (
            str(f.get("finding_type") or "general").strip().lower(),
            str(f.get("title") or "general").strip().lower(),
        )
        occ = counts.get(base_pair, 0)
        counts[base_pair] = occ + 1
        sig = _finding_signature(f, occurrence_idx=occ)
        indexed[sig] = f
    return indexed


def _evaluate_sbs_and_masvs(file_name: str, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    tipos = [str(f.get("finding_type", "general")) for f in findings]
    eval_sbs = EvaluadorReglasFintech.evaluar_aplicacion(file_name, tipos)
    eval_ods = evaluar_cumplimiento_masvs_l1_apk(findings)
    dictamen = (
        "RECHAZADO (Bloqueante)"
        if not eval_sbs.cumple_criterio_produccion
        else ("APROBADO CONDICIONADO" if eval_sbs.reglas_infringidas_altas else "APROBADO PRODUCCIÓN")
    )
    return {
        "score_sbs_pct": float(eval_sbs.score_cumplimiento_pct),
        "dictamen_sbs": dictamen,
        "cumple_produccion_sbs": bool(eval_sbs.cumple_criterio_produccion),
        "reglas_bloqueantes": list(eval_sbs.reglas_infringidas_criticas),
        "cumple_masvs_l1": bool(eval_ods["cumple_masvs_l1"]),
        "pct_controles_masvs_l1": float(eval_ods["pct_controles_l1"]),
    }


def _status_trend(delta: float, higher_is_better: bool = True) -> str:
    if abs(delta) < 1e-6:
        return "➖ Sin cambio"
    improved = (delta > 0) if higher_is_better else (delta < 0)
    return "✅ Mejora" if improved else "🚨 Regresión"


class ApkVersionComparator:
    """Motor comparativo de seguridad, cumplimiento SBS/MASVS, artefactos y riesgo financiero."""

    @classmethod
    def compare(
        cls,
        base_scan: Dict[str, Any],
        base_findings: List[Dict[str, Any]],
        new_scan: Dict[str, Any],
        new_findings: List[Dict[str, Any]],
        base_artifacts: Optional[List[Dict[str, Any]]] = None,
        new_artifacts: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        norm_base = [_normalize_finding_dict(f) for f in (base_findings or [])]
        norm_new = [_normalize_finding_dict(f) for f in (new_findings or [])]

        base_map = _index_findings_preserving_duplicates(norm_base)
        new_map = _index_findings_preserving_duplicates(norm_new)

        base_keys = set(base_map.keys())
        new_keys = set(new_map.keys())

        fixed_keys = base_keys - new_keys
        persisting_keys = base_keys & new_keys
        added_keys = new_keys - base_keys

        solucionados = sorted(
            [base_map[k] for k in fixed_keys],
            key=lambda i: SEVERITY_RANK_DESC.get(i.get("severity"), 99),
        )
        persistentes = sorted(
            [
                {
                    **new_map[k],
                    "severidad_anterior": base_map[k].get("severity"),
                    "cambio_severidad": base_map[k].get("severity") != new_map[k].get("severity"),
                }
                for k in persisting_keys
            ],
            key=lambda i: SEVERITY_RANK_DESC.get(i.get("severity"), 99),
        )
        nuevos = sorted(
            [new_map[k] for k in added_keys],
            key=lambda i: SEVERITY_RANK_DESC.get(i.get("severity"), 99),
        )

        # Comparación a nivel de clase de vulnerabilidad (finding_type / CWE)
        base_types = {f["finding_type"]: f["cwe_id"] for f in norm_base}
        new_types = {f["finding_type"]: f["cwe_id"] for f in norm_new}
        clases_solucionadas = sorted(
            [{"finding_type": ft, "cwe_id": base_types[ft]} for ft in (set(base_types) - set(new_types))],
            key=lambda x: x["finding_type"],
        )
        clases_persistentes = sorted(
            [{"finding_type": ft, "cwe_id": new_types[ft]} for ft in (set(base_types) & set(new_types))],
            key=lambda x: x["finding_type"],
        )
        clases_nuevas = sorted(
            [{"finding_type": ft, "cwe_id": new_types[ft]} for ft in (set(new_types) - set(base_types))],
            key=lambda x: x["finding_type"],
        )

        # Métricas avanzadas por versión
        m_base = SecurityMetricsService.calculate_findings_metrics(
            norm_base, file_size_bytes=base_scan.get("file_size_bytes")
        )
        m_new = SecurityMetricsService.calculate_findings_metrics(
            norm_new, file_size_bytes=new_scan.get("file_size_bytes")
        )

        base_name = str(base_scan.get("file_name") or "version_anterior.apk")
        new_name = str(new_scan.get("file_name") or "version_nueva.apk")
        sbs_base = _evaluate_sbs_and_masvs(base_name, norm_base)
        sbs_new = _evaluate_sbs_and_masvs(new_name, norm_new)

        delta_score = round(m_new["security_score"] - m_base["security_score"], 1)
        delta_cvss = round(m_new["cvss_promedio"] - m_base["cvss_promedio"], 2)
        delta_wri = round(m_new["indice_riesgo_ponderado"] - m_base["indice_riesgo_ponderado"], 1)
        delta_sbs = round(sbs_new["score_sbs_pct"] - sbs_base["score_sbs_pct"], 1)
        delta_masvs = round(sbs_new["pct_controles_masvs_l1"] - sbs_base["pct_controles_masvs_l1"], 1)

        tasa_remediacion = (
            round((len(solucionados) / len(base_keys)) * 100.0, 1)
            if base_keys
            else (100.0 if not new_keys else 0.0)
        )

        delta_severidad = {
            sev: m_new["conteo_severidad"].get(sev, 0) - m_base["conteo_severidad"].get(sev, 0)
            for sev in ("Critico", "Alto", "Medio", "Bajo", "Info")
        }

        # Impacto financiero comparativo (FAIR / Monte Carlo)
        mc_base = simular_escenarios_apk(norm_base, iteraciones=500)
        mc_new = simular_escenarios_apk(norm_new, iteraciones=500)
        esc_b = mc_base["escenarios_ale_pen"]
        esc_n = mc_new["escenarios_ale_pen"]
        ale_base_p10 = float(esc_b.get("p10_mejor", esc_b.get("p10_optimista", 0.0)))
        ale_base = float(esc_b.get("p50_esperado", 0.0))
        ale_base_p90 = float(esc_b.get("p90_peor", esc_b.get("p90_catastrofico", 0.0)))
        ale_new_p10 = float(esc_n.get("p10_mejor", esc_n.get("p10_optimista", 0.0)))
        ale_new = float(esc_n.get("p50_esperado", 0.0))
        ale_new_p90 = float(esc_n.get("p90_peor", esc_n.get("p90_catastrofico", 0.0)))
        riesgo_reducido = round(ale_base - ale_new, 2)

        # Comparativo de integridad/binario
        hash_base = str(base_scan.get("file_hash_sha256") or "").strip()
        hash_new = str(new_scan.get("file_hash_sha256") or "").strip()
        mismo_binario = bool(hash_base and hash_new and hash_base == hash_new)
        size_base = int(base_scan.get("file_size_bytes") or 0)
        size_new = int(new_scan.get("file_size_bytes") or 0)

        # Comparativo de artefactos
        art_base_norm = [_normalize_artifact_dict(a) for a in (base_artifacts or [])]
        art_new_norm = [_normalize_artifact_dict(a) for a in (new_artifacts or [])]
        art_base_set = {(a.get("artifact_type", ""), a.get("artifact_value", "")) for a in art_base_norm}
        art_new_set = {(a.get("artifact_type", ""), a.get("artifact_value", "")) for a in art_new_norm}
        artefactos_agregados = [
            {"artifact_type": t, "artifact_value": v}
            for t, v in sorted(art_new_set - art_base_set)
        ]
        artefactos_eliminados = [
            {"artifact_type": t, "artifact_value": v}
            for t, v in sorted(art_base_set - art_new_set)
        ]

        # Veredicto automático
        nuevos_crit_altos = sum(
            1 for f in nuevos if f.get("severity") in ("Critico", "Alto")
        )
        if mismo_binario:
            veredicto = "SIN CAMBIOS (MISMO BINARIO)"
            veredicto_color = "#94A3B8"
            resumen = (
                "Ambos archivos poseen exactamente el mismo hash SHA-256. "
                "El APK no ha sido actualizado respecto a la versión base."
            )
        elif delta_score < 0 or nuevos_crit_altos > 0:
            veredicto = "REGRESIÓN DE SEGURIDAD"
            veredicto_color = "#EF4444"
            resumen = (
                f"La nueva versión introdujo {len(nuevos)} hallazgo(s) nuevo(s) "
                f"({nuevos_crit_altos} crítico/alto) o degradó el Security Score ({delta_score:+.1f} pts)."
            )
        elif (delta_score >= 10.0 or tasa_remediacion >= 50.0) and len(solucionados) > 0:
            veredicto = "MEJORA SIGNIFICATIVA"
            veredicto_color = "#10B981"
            resumen = (
                f"Se solucionaron {len(solucionados)} de {len(base_keys)} problemas ({tasa_remediacion:.1f}%), "
                f"elevando el Security Score en {delta_score:+.1f} pts sin regresiones críticas."
            )
        elif len(solucionados) > 0 or delta_score > 0:
            veredicto = "MEJORA PARCIAL"
            veredicto_color = "#0EA5E9"
            resumen = (
                f"Se corrigieron {len(solucionados)} hallazgo(s), aunque aún persisten "
                f"{len(persistentes)} problema(s) por remediar."
            )
        else:
            veredicto = "SIN CAMBIOS DE SEGURIDAD"
            veredicto_color = "#F59E0B"
            resumen = (
                "El binario cambió, pero conserva los mismos hallazgos de seguridad que la versión anterior."
            )

        tabla_metricas = [
            {
                "Métrica": "Security Score (0-100)",
                "Versión Base": f"{m_base['security_score']:.1f} ({m_base['calificacion']})",
                "Versión Nueva": f"{m_new['security_score']:.1f} ({m_new['calificacion']})",
                "Variación (Δ)": f"{delta_score:+.1f} pts",
                "Estado": _status_trend(delta_score, higher_is_better=True),
            },
            {
                "Métrica": "Total Hallazgos",
                "Versión Base": str(len(base_keys)),
                "Versión Nueva": str(len(new_keys)),
                "Variación (Δ)": f"{len(new_keys) - len(base_keys):+d}",
                "Estado": _status_trend(len(new_keys) - len(base_keys), higher_is_better=False),
            },
            {
                "Métrica": "Críticos / Altos",
                "Versión Base": f"{m_base['conteo_severidad']['Critico']}C / {m_base['conteo_severidad']['Alto']}A",
                "Versión Nueva": f"{m_new['conteo_severidad']['Critico']}C / {m_new['conteo_severidad']['Alto']}A",
                "Variación (Δ)": f"{delta_severidad['Critico']:+d}C / {delta_severidad['Alto']:+d}A",
                "Estado": _status_trend(
                    (delta_severidad["Critico"] * 2 + delta_severidad["Alto"]),
                    higher_is_better=False,
                ),
            },
            {
                "Métrica": "CVSS v3.1 Promedio",
                "Versión Base": f"{m_base['cvss_promedio']:.2f}",
                "Versión Nueva": f"{m_new['cvss_promedio']:.2f}",
                "Variación (Δ)": f"{delta_cvss:+.2f}",
                "Estado": _status_trend(delta_cvss, higher_is_better=False),
            },
            {
                "Métrica": "Índice de Riesgo (WRI)",
                "Versión Base": f"{m_base['indice_riesgo_ponderado']:.1f}",
                "Versión Nueva": f"{m_new['indice_riesgo_ponderado']:.1f}",
                "Variación (Δ)": f"{delta_wri:+.1f}",
                "Estado": _status_trend(delta_wri, higher_is_better=False),
            },
            {
                "Métrica": "Cumplimiento SBS 504-2021",
                "Versión Base": f"{sbs_base['score_sbs_pct']:.1f}% ({sbs_base['dictamen_sbs']})",
                "Versión Nueva": f"{sbs_new['score_sbs_pct']:.1f}% ({sbs_new['dictamen_sbs']})",
                "Variación (Δ)": f"{delta_sbs:+.1f}%",
                "Estado": _status_trend(delta_sbs, higher_is_better=True),
            },
            {
                "Métrica": "OWASP MASVS L1 (%)",
                "Versión Base": f"{sbs_base['pct_controles_masvs_l1']:.1f}%",
                "Versión Nueva": f"{sbs_new['pct_controles_masvs_l1']:.1f}%",
                "Variación (Δ)": f"{delta_masvs:+.1f}%",
                "Estado": _status_trend(delta_masvs, higher_is_better=True),
            },
            {
                "Métrica": "Riesgo Esperado ALE P50 (PEN)",
                "Versión Base": f"S/. {ale_base:,.2f}",
                "Versión Nueva": f"S/. {ale_new:,.2f}",
                "Variación (Δ)": f"S/. {ale_new - ale_base:+,.2f}",
                "Estado": _status_trend(ale_new - ale_base, higher_is_better=False),
            },
            {
                "Métrica": "Peor Escenario ALE P90 (PEN)",
                "Versión Base": f"S/. {ale_base_p90:,.2f}",
                "Versión Nueva": f"S/. {ale_new_p90:,.2f}",
                "Variación (Δ)": f"S/. {ale_new_p90 - ale_base_p90:+,.2f}",
                "Estado": _status_trend(ale_new_p90 - ale_base_p90, higher_is_better=False),
            },
            {
                "Métrica": "Esfuerzo Remediación SLA (h)",
                "Versión Base": f"{m_base['esfuerzo_sla_horas']:.1f} h",
                "Versión Nueva": f"{m_new['esfuerzo_sla_horas']:.1f} h",
                "Variación (Δ)": f"{m_new['esfuerzo_sla_horas'] - m_base['esfuerzo_sla_horas']:+.1f} h",
                "Estado": _status_trend(
                    m_new["esfuerzo_sla_horas"] - m_base["esfuerzo_sla_horas"],
                    higher_is_better=False,
                ),
            },
        ]

        return {
            "version_base": {
                "file_name": base_name,
                "created_at": str(base_scan.get("created_at") or base_scan.get("fecha_iso") or "")[:19],
                "file_hash_sha256": hash_base,
                "file_size_bytes": size_base,
                "total_hallazgos": len(base_keys),
                "security_score": m_base["security_score"],
                "calificacion": m_base["calificacion"],
                "cvss_promedio": m_base["cvss_promedio"],
                "cvss_maximo": m_base["cvss_maximo"],
                "indice_riesgo_ponderado": m_base["indice_riesgo_ponderado"],
                "esfuerzo_sla_horas": m_base["esfuerzo_sla_horas"],
                "conteo_severidad": m_base["conteo_severidad"],
                "score_sbs_pct": sbs_base["score_sbs_pct"],
                "dictamen_sbs": sbs_base["dictamen_sbs"],
                "cumple_produccion_sbs": sbs_base["cumple_produccion_sbs"],
                "cumple_masvs_l1": sbs_base["cumple_masvs_l1"],
                "pct_controles_masvs_l1": sbs_base["pct_controles_masvs_l1"],
                "ale_p10_pen": round(ale_base_p10, 2),
                "ale_p50_pen": round(ale_base, 2),
                "ale_p90_pen": round(ale_base_p90, 2),
            },
            "version_nueva": {
                "file_name": new_name,
                "created_at": str(new_scan.get("created_at") or new_scan.get("fecha_iso") or "")[:19],
                "file_hash_sha256": hash_new,
                "file_size_bytes": size_new,
                "total_hallazgos": len(new_keys),
                "security_score": m_new["security_score"],
                "calificacion": m_new["calificacion"],
                "cvss_promedio": m_new["cvss_promedio"],
                "cvss_maximo": m_new["cvss_maximo"],
                "indice_riesgo_ponderado": m_new["indice_riesgo_ponderado"],
                "esfuerzo_sla_horas": m_new["esfuerzo_sla_horas"],
                "conteo_severidad": m_new["conteo_severidad"],
                "score_sbs_pct": sbs_new["score_sbs_pct"],
                "dictamen_sbs": sbs_new["dictamen_sbs"],
                "cumple_produccion_sbs": sbs_new["cumple_produccion_sbs"],
                "cumple_masvs_l1": sbs_new["cumple_masvs_l1"],
                "pct_controles_masvs_l1": sbs_new["pct_controles_masvs_l1"],
                "ale_p10_pen": round(ale_new_p10, 2),
                "ale_p50_pen": round(ale_new, 2),
                "ale_p90_pen": round(ale_new_p90, 2),
            },
            "mismo_binario": mismo_binario,
            "delta_tamano_bytes": size_new - size_base,
            "delta_security_score": delta_score,
            "delta_cvss_promedio": delta_cvss,
            "delta_wri": delta_wri,
            "delta_sbs_pct": delta_sbs,
            "delta_masvs_l1_pct": delta_masvs,
            "tasa_remediacion_pct": tasa_remediacion,
            "delta_severidad": delta_severidad,
            "riesgo_financiero_reducido_pen": riesgo_reducido,
            "veredicto": veredicto,
            "veredicto_color": veredicto_color,
            "resumen_ejecutivo": resumen,
            "solucionados": solucionados,
            "persistentes": persistentes,
            "nuevos": nuevos,
            "clases_solucionadas": clases_solucionadas,
            "clases_persistentes": clases_persistentes,
            "clases_nuevas": clases_nuevas,
            "artefactos_agregados": artefactos_agregados,
            "artefactos_eliminados": artefactos_eliminados,
            "tabla_comparativa_metricas": tabla_metricas,
        }

    @classmethod
    def compare_multiple(
        cls,
        items: List[Tuple[Dict[str, Any], List[Dict[str, Any]]]],
    ) -> Dict[str, Any]:
        """
        Compara N aplicaciones APK (2..N) generando una matriz consolidada de postura,
        SBS, MASVS L1, severidades, ALE P50 y vulnerabilidades comunes vs únicas.
        """
        rows: List[Dict[str, Any]] = []
        type_presence: Dict[str, List[str]] = {}
        cwe_counts: Dict[str, int] = {}

        for scan, findings in items:
            norm_f = [_normalize_finding_dict(f) for f in (findings or [])]
            fname = str(scan.get("file_name") or "app.apk")
            m = SecurityMetricsService.calculate_findings_metrics(
                norm_f, file_size_bytes=scan.get("file_size_bytes")
            )
            sbs = _evaluate_sbs_and_masvs(fname, norm_f)
            if scan.get("ale_p50_pen") is not None:
                ale_p50 = float(scan.get("ale_p50_pen") or 0.0)
            else:
                ale_p50 = float(simular_escenarios_apk(norm_f, iteraciones=300)["escenarios_ale_pen"]["p50_esperado"])

            seen_types = set()
            for f in norm_f:
                ft = f["finding_type"]
                if ft not in seen_types:
                    seen_types.add(ft)
                    type_presence.setdefault(ft, []).append(fname)
                cwe = f["cwe_id"]
                cwe_counts[cwe] = cwe_counts.get(cwe, 0) + 1

            rows.append(
                {
                    "Aplicación APK": fname,
                    "Fecha": str(scan.get("fecha_iso") or scan.get("created_at") or "")[:10],
                    "Sector": str(scan.get("sector") or "Fintech"),
                    "Origen": str(scan.get("origen_datos") or "supabase_live"),
                    "Security Score": m["security_score"],
                    "Calificación": m["calificacion"],
                    "Hallazgos": len(norm_f),
                    "Críticos": m["conteo_severidad"]["Critico"],
                    "Altos": m["conteo_severidad"]["Alto"],
                    "Medios": m["conteo_severidad"]["Medio"],
                    "Bajos": m["conteo_severidad"]["Bajo"],
                    "CVSS Prom.": m["cvss_promedio"],
                    "ALE P50 (PEN)": round(ale_p50, 2),
                    "SBS (%)": sbs["score_sbs_pct"],
                    "Dictamen SBS": sbs["dictamen_sbs"],
                    "MASVS L1 (%)": sbs["pct_controles_masvs_l1"],
                    "Cumple MASVS L1": "✅ Sí" if sbs["cumple_masvs_l1"] else "⚠️ Brecha",
                }
            )

        rows.sort(key=lambda r: (r["Security Score"], -r["ALE P50 (PEN)"]), reverse=True)
        n_apps = len(rows)
        mejor = rows[0] if rows else None
        mas_riesgosa = max(rows, key=lambda r: r["ALE P50 (PEN)"]) if rows else None

        comunes = [
            {"tipo": ft, "apks_afectados": len(apps), "aplicaciones": apps}
            for ft, apps in sorted(type_presence.items(), key=lambda kv: len(kv[1]), reverse=True)
            if len(apps) >= 2
        ]
        unicas = [
            {"tipo": ft, "aplicacion": apps[0]}
            for ft, apps in sorted(type_presence.items())
            if len(apps) == 1
        ]

        return {
            "total_apks": n_apps,
            "tabla_matriz": rows,
            "kpis_grupo": {
                "total_apks": n_apps,
                "total_hallazgos": sum(r["Hallazgos"] for r in rows),
                "score_promedio": round(sum(r["Security Score"] for r in rows) / n_apps, 1) if n_apps else 0.0,
                "ale_p50_total_pen": round(sum(r["ALE P50 (PEN)"] for r in rows), 2),
                "aprobadas_sbs": sum(1 for r in rows if "RECHAZADO" not in r["Dictamen SBS"]),
                "cumplen_masvs_l1": sum(1 for r in rows if "Sí" in r["Cumple MASVS L1"]),
            },
            "mejor_apk": mejor,
            "apk_mas_riesgosa": mas_riesgosa,
            "vulnerabilidades_comunes": comunes,
            "vulnerabilidades_unicas": unicas,
            "top_cwes": sorted(cwe_counts.items(), key=lambda kv: kv[1], reverse=True)[:8],
        }

    @classmethod
    def compare_apk_bytes(
        cls,
        base_name: str,
        base_bytes: bytes,
        new_name: str,
        new_bytes: bytes,
    ) -> Dict[str, Any]:
        """Analiza dos binarios APK al vuelo con ApkAnalyzer y genera su comparativo completo."""
        analyzer = ApkAnalyzer()
        res_base = analyzer.analyze(base_bytes)
        if res_base.status == "failed":
            raise ValueError(f"Error en APK base ({base_name}): {res_base.error_message}")

        res_new = analyzer.analyze(new_bytes)
        if res_new.status == "failed":
            raise ValueError(f"Error en APK nuevo ({new_name}): {res_new.error_message}")

        base_scan = {
            "file_name": base_name,
            "file_size_bytes": len(base_bytes),
            "file_hash_sha256": sha256(base_bytes).hexdigest(),
            "created_at": "Análisis al vuelo (Base)",
        }
        new_scan = {
            "file_name": new_name,
            "file_size_bytes": len(new_bytes),
            "file_hash_sha256": sha256(new_bytes).hexdigest(),
            "created_at": "Análisis al vuelo (Nueva)",
        }
        return cls.compare(
            base_scan=base_scan,
            base_findings=[asdict(f) for f in res_base.findings],
            new_scan=new_scan,
            new_findings=[asdict(f) for f in res_new.findings],
            base_artifacts=[asdict(a) for a in res_base.artifacts],
            new_artifacts=[asdict(a) for a in res_new.artifacts],
        )

    @classmethod
    def compare_scan_with_apk_bytes(
        cls,
        base_scan: Dict[str, Any],
        base_findings: List[Dict[str, Any]],
        base_artifacts: List[Dict[str, Any]],
        new_name: str,
        new_bytes: bytes,
    ) -> Dict[str, Any]:
        """Compara un escaneo previo guardado contra un archivo APK nuevo subido por el usuario."""
        res_new = ApkAnalyzer().analyze(new_bytes)
        if res_new.status == "failed":
            raise ValueError(f"Error en APK nuevo ({new_name}): {res_new.error_message}")

        new_scan = {
            "file_name": new_name,
            "file_size_bytes": len(new_bytes),
            "file_hash_sha256": sha256(new_bytes).hexdigest(),
            "created_at": "Nueva versión analizada",
        }
        return cls.compare(
            base_scan=base_scan,
            base_findings=base_findings,
            new_scan=new_scan,
            new_findings=[asdict(f) for f in res_new.findings],
            base_artifacts=base_artifacts,
            new_artifacts=[asdict(a) for a in res_new.artifacts],
        )

    @classmethod
    def build_markdown_report(cls, comp: Dict[str, Any]) -> str:
        """Genera un informe comparativo detallado en Markdown con tabla de variaciones."""
        vb = comp["version_base"]
        vn = comp["version_nueva"]
        lines = [
            "# Informe Comparativo de Versiones APK — AnzenCore",
            "",
            f"- **Versión Anterior (Base):** `{vb['file_name']}` (Score: `{vb['security_score']}/100 {vb['calificacion']}`, Hallazgos: `{vb['total_hallazgos']}`, SBS: `{vb.get('score_sbs_pct', 0)}%`)",
            f"- **Versión Nueva (Actualizada):** `{vn['file_name']}` (Score: `{vn['security_score']}/100 {vn['calificacion']}`, Hallazgos: `{vn['total_hallazgos']}`, SBS: `{vn.get('score_sbs_pct', 0)}%`)",
            f"- **Veredicto:** **{comp['veredicto']}**",
            f"- **Resumen:** {comp['resumen_ejecutivo']}",
            f"- **Delta Security Score:** `{comp['delta_security_score']:+.1f} pts` | **Tasa de Remediación:** `{comp['tasa_remediacion_pct']:.1f}%`",
            f"- **Riesgo Anual ALE P50 Reducido:** `S/. {comp['riesgo_financiero_reducido_pen']:,.2f}`",
            "",
            "## 📊 Tabla Comparativa de Métricas",
            "| Métrica | Versión Base | Versión Nueva | Variación (Δ) | Estado |",
            "|---|---|---|---|---|",
        ]
        for row in comp.get("tabla_comparativa_metricas", []):
            lines.append(
                f"| {row['Métrica']} | {row['Versión Base']} | {row['Versión Nueva']} | {row['Variación (Δ)']} | {row['Estado']} |"
            )

        lines.extend(["", f"## ✅ Problemas Solucionados ({len(comp['solucionados'])})"])
        if comp["solucionados"]:
            for f in comp["solucionados"]:
                lines.append(
                    f"- **[{f['severity']}] {f['title']}** (`{f['finding_type']}` · `{f.get('cwe_id', '')}` · CVSS `{f.get('cvss_score', 0)}`)"
                )
        else:
            lines.append("- Ningún problema solucionado entre estas versiones.")

        lines.extend(["", f"## ⚠️ Problemas Persistentes ({len(comp['persistentes'])})"])
        if comp["persistentes"]:
            for f in comp["persistentes"]:
                lines.append(
                    f"- **[{f['severity']}] {f['title']}** (`{f['finding_type']}` · `{f.get('cwe_id', '')}` · CVSS `{f.get('cvss_score', 0)}`)"
                )
        else:
            lines.append("- No quedan problemas persistentes de la versión anterior.")

        lines.extend(["", f"## 🚨 Nuevos Hallazgos / Regresiones ({len(comp['nuevos'])})"])
        if comp["nuevos"]:
            for f in comp["nuevos"]:
                lines.append(
                    f"- **[{f['severity']}] {f['title']}** (`{f['finding_type']}` · `{f.get('cwe_id', '')}` · CVSS `{f.get('cvss_score', 0)}`)"
                )
        else:
            lines.append("- Sin regresiones nuevas detectadas.")

        return "\n".join(lines) + "\n"
