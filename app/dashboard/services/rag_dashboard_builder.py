"""
Constructor de Dashboards Dinámicos para el Asistente RAG Híbrido de AnzenCore.

Genera especificaciones JSON-serializables de KPIs, gráficos interactivos (Plotly)
y tablas completas exportables 100% acordes a la intención, entidades y filtros
solicitados en el prompt del usuario, combinando datos de la BD Vectorial (Qdrant)
y de la BD Relacional / Motor SQL Directo / Cubo OLAP / Data Warehouse Gold.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from app.dashboard.services.iac_cost_service import IaCCostService
from app.dashboard.services.mapeador_ods import CONFIG_ODS_SECTOR


def _short_apk_label(file_name: str, fecha_iso: str = "") -> str:
    clean = str(file_name or "APK").replace(".apk", "")
    if len(clean) > 22:
        clean = clean[:19] + "..."
    return f"{clean} ({fecha_iso})" if fecha_iso else clean


def _tone_from_score(score: float, ok_th: float = 80.0, warn_th: float = 55.0) -> str:
    if score >= ok_th:
        return "ok"
    if score >= warn_th:
        return "warn"
    return "crit"


def _build_master_apk_rows(escaneos: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [
        {
            "Origen BD": "Supabase Live" if s.get("origen_datos") == "supabase_live" else "DWH Histórico",
            "Aplicación APK": s.get("file_name", ""),
            "Paquete": s.get("package_name", ""),
            "Fecha": s.get("fecha_iso", ""),
            "Sector": s.get("sector", "Fintech"),
            "Security Score": float(s.get("security_score", 0.0)),
            "Calificación": s.get("calificacion", "N/A"),
            "Hallazgos": int(s.get("total_hallazgos", 0)),
            "Críticos": int(s.get("criticos", 0)),
            "Altos": int(s.get("altos", 0)),
            "Medios": int(s.get("medios", 0)),
            "Bajos": int(s.get("bajos", 0)),
            "CVSS Máx": float(s.get("cvss_maximo", 0.0)),
            "ALE P50 (PEN)": float(s.get("ale_p50_pen", 0.0)),
            "Costo Rem. (PEN)": float(s.get("costo_remediacion_pen", 0.0)),
            "Pérdida Evitada (PEN)": float(s.get("perdida_evitada_pen", 0.0)),
            "ROSI (%)": float(s.get("rosi_promedio_pct", 0.0)),
            "Score SBS (%)": float(s.get("score_sbs_pct", 0.0)),
            "Dictamen SBS": s.get("dictamen_sbs", ""),
            "MASVS L1 (%)": float(s.get("pct_controles_masvs_l1", 0.0)),
            "Cumple MASVS L1": "✅ Sí" if s.get("cumple_masvs_l1") else "⚠️ Brecha",
        }
        for s in escaneos
    ]


def _build_master_findings_rows(hallazgos: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [
        {
            "Aplicación APK": h.get("file_name", ""),
            "Fecha": h.get("fecha_iso", ""),
            "Sector": h.get("sector", "Fintech"),
            "Severidad": h.get("severidad", ""),
            "Vulnerabilidad": h.get("titulo_hallazgo", ""),
            "Tipo": h.get("finding_type", ""),
            "CWE": h.get("cwe_id", ""),
            "CVSS v3.1": float(h.get("cvss_score", 0.0)),
            "OWASP MASVS": h.get("masvs_categoria", ""),
            "Regla SBS": h.get("codigo_regla_sbs", ""),
            "Horas": float(h.get("horas_remediacion", 0.0)),
            "Costo (PEN)": float(h.get("costo_remediacion_pen", 0.0)),
            "ALE P50 (PEN)": float(h.get("ale_p50_pen", 0.0)),
            "Pérdida Evitada (PEN)": float(h.get("perdida_evitada_pen", 0.0)),
            "ROSI (%)": float(h.get("rosi_porcentaje", 0.0)),
        }
        for h in hallazgos
    ]


def _build_deep_comparison_charts(comp: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    vb = comp["version_base"]
    vn = comp["version_nueva"]
    sevs = ["Critico", "Alto", "Medio", "Bajo", "Info"]

    charts = [
        {
            "chart_id": "cmp_deep_severity",
            "chart_type": "grouped_bar",
            "title": f"Severidad Comparativa: {vb['file_name']} vs {vn['file_name']}",
            "x": sevs,
            "y_title": "Hallazgos",
            "series": [
                {"name": f"Base: {vb['file_name'][:22]}", "values": [int(vb["conteo_severidad"].get(s, 0)) for s in sevs], "color": "#64748b"},
                {"name": f"Nueva: {vn['file_name'][:22]}", "values": [int(vn["conteo_severidad"].get(s, 0)) for s in sevs], "color": "#0ea5e9"},
            ],
            "height": 295,
        },
        {
            "chart_id": "cmp_deep_balance",
            "chart_type": "bar",
            "title": "Balance de Hallazgos (Solucionados vs Persistentes vs Nuevos)",
            "x": ["✅ Solucionados", "⚠️ Persistentes", "🚨 Nuevos / Regresiones"],
            "y": [len(comp["solucionados"]), len(comp["persistentes"]), len(comp["nuevos"])],
            "colors": ["#10b981", "#f59e0b", "#ef4444"],
            "y_title": "Cantidad",
            "height": 295,
        },
        {
            "chart_id": "cmp_deep_financial",
            "chart_type": "grouped_bar",
            "title": "Exposición Financiera FAIR (ALE P10 / P50 / P90 en PEN)",
            "x": ["ALE P10 Optimista", "ALE P50 Esperado", "ALE P90 Catastrófico"],
            "y_title": "Monto Anual (S/.)",
            "series": [
                {
                    "name": f"Base: {vb['file_name'][:20]}",
                    "values": [float(vb.get("ale_p10_pen", 0.0)), float(vb.get("ale_p50_pen", 0.0)), float(vb.get("ale_p90_pen", 0.0))],
                    "color": "#f59e0b",
                },
                {
                    "name": f"Nueva: {vn['file_name'][:20]}",
                    "values": [float(vn.get("ale_p10_pen", 0.0)), float(vn.get("ale_p50_pen", 0.0)), float(vn.get("ale_p90_pen", 0.0))],
                    "color": "#10b981",
                },
            ],
            "height": 295,
        },
    ]

    diff_rows: List[Dict[str, Any]] = []
    for f in comp["solucionados"]:
        diff_rows.append({
            "Estado": "✅ Solucionado",
            "Severidad": f["severity"],
            "Vulnerabilidad": f["title"],
            "Tipo": f["finding_type"],
            "CWE": f.get("cwe_id", ""),
            "CVSS": f.get("cvss_score", 0.0),
        })
    for f in comp["persistentes"]:
        diff_rows.append({
            "Estado": "⚠️ Persistente",
            "Severidad": f["severity"],
            "Vulnerabilidad": f["title"],
            "Tipo": f["finding_type"],
            "CWE": f.get("cwe_id", ""),
            "CVSS": f.get("cvss_score", 0.0),
        })
    for f in comp["nuevos"]:
        diff_rows.append({
            "Estado": "🚨 Nuevo / Regresión",
            "Severidad": f["severity"],
            "Vulnerabilidad": f["title"],
            "Tipo": f["finding_type"],
            "CWE": f.get("cwe_id", ""),
            "CVSS": f.get("cvss_score", 0.0),
        })

    tables = [
        {"title": "Tabla Comparativa de Métricas (Base vs Nueva)", "rows": comp.get("tabla_comparativa_metricas", [])},
    ]
    if diff_rows:
        tables.append({"title": f"Detalle Completo de Diferencias ({len(diff_rows)} hallazgos)", "rows": diff_rows})
    return charts, tables


def _build_sql_analytics_charts(
    sql_analytics: Dict[str, Any],
    hallazgos: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    charts: List[Dict[str, Any]] = []
    tables: List[Dict[str, Any]] = []
    rows = sql_analytics.get("rows") or []
    label = sql_analytics.get("label", "Grupo")
    table_name = sql_analytics.get("table", "apk_scans")

    if rows:
        x_vals = [str(r.get("grupo", "")) for r in rows[:12]]
        y_ale = [float(r.get("ale_p50_total", 0.0)) for r in rows[:12]]
        y_cnt = [int(r.get("hallazgos", 0)) for r in rows[:12]]
        charts.append(
            {
                "chart_id": f"sql_group_ale_{sql_analytics.get('dimension', 'grp')}",
                "chart_type": "bar",
                "title": f"Exposición ALE P50 (PEN) Agrupada por {label} (SQL Directo)",
                "x": x_vals,
                "y": y_ale,
                "text": [f"{c} hall." for c in y_cnt],
                "y_title": "ALE P50 Acumulado (S/.)",
                "color": "#38bdf8",
                "height": 300,
            }
        )
        charts.append(
            {
                "chart_id": f"sql_group_pie_{sql_analytics.get('dimension', 'grp')}",
                "chart_type": "pie",
                "title": f"Distribución de Hallazgos por {label}",
                "labels": x_vals,
                "values": y_cnt,
                "height": 300,
            }
        )
        if table_name == "apk_scans":
            tables.append(
                {
                    "title": f"Agregación SQL por {label} ({len(rows)} grupos)",
                    "rows": [
                        {
                            label: r["grupo"],
                            "APKs": r["apks"],
                            "Hallazgos": r["hallazgos"],
                            "Críticos": r["criticos"],
                            "Score Prom.": r["score_promedio"],
                            "ALE P50 (PEN)": r["ale_p50_total"],
                            "Costo Rem. (PEN)": r["costo_remediacion_total"],
                            "Aprob. SBS (%)": r["aprobacion_sbs_pct"],
                            "MASVS L1 (%)": r["cumplimiento_masvs_l1_pct"],
                        }
                        for r in rows
                    ],
                }
            )
        else:
            tables.append(
                {
                    "title": f"Agregación SQL por {label} ({len(rows)} grupos)",
                    "rows": [
                        {
                            label: r["grupo"],
                            "Hallazgos": r["hallazgos"],
                            "APKs Afectados": r["apks_afectados"],
                            "CVSS Prom.": r["cvss_promedio"],
                            "CVSS Máx": r["cvss_maximo"],
                            "Horas": r["horas_totales"],
                            "ALE P50 (PEN)": r["ale_p50_total"],
                            "Costo (PEN)": r["costo_remediacion_total"],
                            "ROSI Prom. (%)": r["rosi_promedio_pct"],
                        }
                        for r in rows
                    ],
                }
            )
    return charts, tables


def _build_budget_plan_charts(plan: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    sel = plan.get("seleccionados") or []
    charts: List[Dict[str, Any]] = []
    tables: List[Dict[str, Any]] = []

    if sel:
        sub = sel[:10]
        charts.append(
            {
                "chart_id": "budget_cost_vs_avoided",
                "chart_type": "grouped_bar",
                "title": f"Plan Óptimo ({len(sel)} parches): Costo vs Pérdida Evitada",
                "x": [f"{str(i['file_name'])[:14]} · {i['cwe_id']}" for i in sub],
                "y_title": "Monto (S/.)",
                "series": [
                    {"name": "Costo Parche (PEN)", "values": [float(i["costo_remediacion_pen"]) for i in sub], "color": "#3b82f6"},
                    {"name": "Pérdida Evitada (PEN)", "values": [float(i["perdida_evitada_pen"]) for i in sub], "color": "#10b981"},
                ],
                "height": 300,
            }
        )
        pct_mit = float(plan.get("pct_riesgo_mitigado", 0.0))
        charts.append(
            {
                "chart_id": "budget_risk_pie",
                "chart_type": "pie",
                "title": "Cobertura de Reducción de Riesgo ALE del Plan",
                "labels": ["Riesgo Mitigado por el Plan (%)", "Riesgo Residual (%)"],
                "values": [round(pct_mit, 1), round(max(0.0, 100.0 - pct_mit), 1)],
                "height": 290,
            }
        )
        tables.append(
            {
                "title": f"Plan Óptimo de Remediación Seleccionado ({len(sel)} vulnerabilidades)",
                "rows": [
                    {
                        "APK": i["file_name"],
                        "Vulnerabilidad": i["titulo_hallazgo"],
                        "Severidad": i["severidad"],
                        "CWE": i["cwe_id"],
                        "CVSS": float(i["cvss_score"]),
                        "Horas": float(i["horas_remediacion"]),
                        "Costo (PEN)": float(i["costo_remediacion_pen"]),
                        "Pérdida Evitada (PEN)": float(i["perdida_evitada_pen"]),
                        "ROSI (%)": float(i["rosi_porcentaje"]),
                    }
                    for i in sel
                ],
            }
        )
    return charts, tables


def _build_apks_and_compare_charts(
    escaneos: List[Dict[str, Any]],
    hallazgos: List[Dict[str, Any]],
    filtros: Dict[str, Any],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    charts: List[Dict[str, Any]] = []
    tables: List[Dict[str, Any]] = []

    anios_cmp = filtros.get("anios_comparar") or []
    if len(anios_cmp) >= 2 and escaneos:
        por_anio: Dict[int, Dict[str, Any]] = {}
        for s in escaneos:
            y = int(s.get("anio", 0) or 0)
            if y not in por_anio:
                por_anio[y] = {"anio": str(y), "apks": 0, "ale_p50": 0.0, "evitada": 0.0, "sbs_sum": 0.0}
            por_anio[y]["apks"] += 1
            por_anio[y]["ale_p50"] += float(s.get("ale_p50_pen", 0.0))
            por_anio[y]["evitada"] += float(s.get("perdida_evitada_pen", 0.0))
            por_anio[y]["sbs_sum"] += float(s.get("score_sbs_pct", 0.0))
        rows_y = sorted(por_anio.values(), key=lambda x: x["anio"])
        charts.append(
            {
                "chart_id": "cmp_years_ale",
                "chart_type": "grouped_bar",
                "title": f"Comparativa Anual ({' vs '.join(str(y) for y in anios_cmp)}): ALE P50 vs Pérdida Evitada",
                "x": [r["anio"] for r in rows_y],
                "y_title": "Monto Anual (S/.)",
                "series": [
                    {"name": "ALE P50 Esperado (PEN)", "values": [round(r["ale_p50"], 2) for r in rows_y], "color": "#f59e0b"},
                    {"name": "Pérdida Evitada (PEN)", "values": [round(r["evitada"], 2) for r in rows_y], "color": "#10b981"},
                ],
                "height": 300,
            }
        )
        charts.append(
            {
                "chart_id": "cmp_years_sbs",
                "chart_type": "bar",
                "title": "Score Promedio SBS N° 504-2021 (%) y APKs por Año",
                "x": [r["anio"] for r in rows_y],
                "y": [round(r["sbs_sum"] / max(1, r["apks"]), 1) for r in rows_y],
                "text": [f"{r['apks']} APKs" for r in rows_y],
                "y_title": "Score SBS Promedio (%)",
                "color": "#38bdf8",
                "height": 280,
            }
        )
        tables.append(
            {
                "title": f"Resumen Comparativo Anual ({len(rows_y)} años)",
                "rows": [
                    {
                        "Año": r["anio"],
                        "APKs Evaluados": r["apks"],
                        "ALE P50 (PEN)": round(r["ale_p50"], 2),
                        "Pérdida Evitada (PEN)": round(r["evitada"], 2),
                        "Score SBS Promedio (%)": round(r["sbs_sum"] / max(1, r["apks"]), 1),
                    }
                    for r in rows_y
                ],
            }
        )
        return charts, tables

    es_completo = bool(filtros.get("todos") or filtros.get("solicita_tabla_completa"))
    chart_subset = escaneos[:15] if es_completo else escaneos[:10]
    table_subset = escaneos if (es_completo or filtros.get("solicita_tabla") or len(escaneos) <= 50) else escaneos[:25]

    if chart_subset:
        labels = [_short_apk_label(s.get("file_name", ""), s.get("fecha_iso", "")) for s in chart_subset]
        charts.append(
            {
                "chart_id": "apk_ale_vs_avoided",
                "chart_type": "grouped_bar",
                "title": f"Exposición ALE P50 vs Pérdida Evitada por APK ({len(chart_subset)} de {len(escaneos)} apps)",
                "x": labels,
                "y_title": "Impacto Anual (S/.)",
                "series": [
                    {"name": "ALE P50 (PEN)", "values": [float(s.get("ale_p50_pen", 0.0)) for s in chart_subset], "color": "#f59e0b"},
                    {"name": "Pérdida Evitada (PEN)", "values": [float(s.get("perdida_evitada_pen", 0.0)) for s in chart_subset], "color": "#10b981"},
                ],
                "height": 310,
            }
        )
        charts.append(
            {
                "chart_id": "apk_sbs_scores",
                "chart_type": "bar",
                "title": "Cumplimiento SBS (%) y Hallazgos por Aplicación",
                "x": labels,
                "y": [float(s.get("score_sbs_pct", 0.0)) for s in chart_subset],
                "text": [f"{int(s.get('total_hallazgos', 0))} hall." for s in chart_subset],
                "colors": [
                    "#ef4444" if "RECHAZADO" in str(s.get("dictamen_sbs", "")) else (
                        "#f59e0b" if "CONDICIONADO" in str(s.get("dictamen_sbs", "")) else "#10b981"
                    )
                    for s in chart_subset
                ],
                "y_title": "Score SBS (%)",
                "y_range": [0, 105],
                "height": 290,
            }
        )
        if es_completo and hallazgos:
            sev_counts: Dict[str, int] = {}
            for h in hallazgos:
                sv = str(h.get("severidad", "Info"))
                sev_counts[sv] = sev_counts.get(sv, 0) + 1
            charts.append(
                {
                    "chart_id": "apk_severity_donut",
                    "chart_type": "pie",
                    "title": f"Distribución Global de Severidad ({len(hallazgos)} hallazgos)",
                    "labels": list(sev_counts.keys()),
                    "values": list(sev_counts.values()),
                    "height": 290,
                }
            )

        tables.append(
            {
                "title": (
                    f"Tabla Maestra Completa de Todas las APKs ({len(table_subset)} aplicaciones)"
                    if es_completo
                    else f"Detalle Estructurado de {len(table_subset)} Aplicaciones APK"
                ),
                "rows": _build_master_apk_rows(table_subset),
            }
        )
        if es_completo and hallazgos:
            tables.append(
                {
                    "title": f"Tabla Maestra Completa de Hallazgos / Vulnerabilidades ({len(hallazgos)} registros)",
                    "rows": _build_master_findings_rows(hallazgos),
                }
            )
    return charts, tables


def _build_fair_rosi_temporal_charts(
    paquete: Dict[str, Any],
    intents: List[str],
    filtros: Dict[str, Any],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    charts: List[Dict[str, Any]] = []
    tables: List[Dict[str, Any]] = []
    r1 = paquete.get("reportes", {}).get("reporte_1_evolucion_riesgo_ale") or []
    r2 = paquete.get("reportes", {}).get("reporte_2_rentabilidad_rosi") or []
    es_completo = bool(filtros.get("todos") or filtros.get("solicita_tabla_completa"))

    if r1:
        charts.append(
            {
                "chart_id": "fair_ale_evolution",
                "chart_type": "ale_evolution",
                "title": "Evolución Temporal FAIR / Monte Carlo (ALE P10, P50 y P90)",
                "x": [row["Periodo (Año-Mes)"] for row in r1],
                "p10": [float(row["ALE P10 Optimista (PEN)"]) for row in r1],
                "p50": [float(row["ALE P50 Esperado (PEN)"]) for row in r1],
                "p90": [float(row["ALE P90 Catastrófico (PEN)"]) for row in r1],
                "y_title": "Impacto Financiero (S/.)",
                "height": 310,
            }
        )

    if r2 and ("financiero_rosi" in intents or len(r1) <= 1):
        sub_r2 = r2[:10]
        charts.append(
            {
                "chart_id": "rosi_investment_vs_avoided",
                "chart_type": "grouped_bar",
                "title": "Rentabilidad ROSI: Inversión Remediación vs Pérdida Evitada",
                "x": [_short_apk_label(r["Aplicación APK"], r["Fecha Auditoría"]) for r in sub_r2],
                "y_title": "Monto (S/.)",
                "series": [
                    {"name": "Inversión (PEN)", "values": [float(r["Inversión Remediación (PEN)"]) for r in sub_r2], "color": "#3b82f6"},
                    {"name": "Pérdida Evitada (PEN)", "values": [float(r["Pérdida Evitada Delta ALE (PEN)"]) for r in sub_r2], "color": "#10b981"},
                ],
                "height": 300,
            }
        )

    if r2 and "financiero_rosi" in intents:
        tables.append({"title": f"Tabla de Rentabilidad ROSI ({len(r2) if es_completo else min(len(r2), 15)} APKs)", "rows": r2 if es_completo else r2[:15]})
    elif r1:
        tables.append({"title": "Serie Temporal de Exposición Financiera (ALE)", "rows": r1 if es_completo else r1[-12:]})
    return charts, tables


def _build_remediation_and_metrics_charts(
    paquete: Dict[str, Any],
    hallazgos: List[Dict[str, Any]],
    filtros: Dict[str, Any],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    charts: List[Dict[str, Any]] = []
    tables: List[Dict[str, Any]] = []
    r3 = paquete.get("reportes", {}).get("reporte_3_taxonomia_masvs_cvss") or []
    r6 = paquete.get("reportes", {}).get("reporte_6_eficiencia_devsecops") or []
    es_completo = bool(filtros.get("todos") or filtros.get("solicita_tabla_completa"))

    if r6:
        sub_r6 = r6[:25]
        charts.append(
            {
                "chart_id": "devsecops_roi_scatter",
                "chart_type": "scatter",
                "title": "Matriz DevSecOps: Esfuerzo (Horas) vs Soles Evitados / Hora",
                "rows": sub_r6,
                "x_field": "Esfuerzo Ingeniería (Horas)",
                "y_field": "Soles Evitados / Hora DevSecOps",
                "size_field": "CVSS v3.1",
                "color_field": "Severidad",
                "hover_field": "Vulnerabilidad",
                "height": 310,
            }
        )
    if r3:
        charts.append(
            {
                "chart_id": "masvs_distribution",
                "chart_type": "horizontal_bar",
                "title": "Impacto ALE P50 por Categoría OWASP MASVS v2.0",
                "x": [float(row["ALE P50 Acumulado (PEN)"]) for row in r3],
                "y": [str(row["Categoría OWASP MASVS v2.0"]) for row in r3],
                "text": [f"{int(row['Total Hallazgos'])} hall. | CVSS {row['CVSS v3.1 Promedio']}" for row in r3],
                "x_title": "ALE P50 Acumulado (S/.)",
                "color": "#a855f7",
                "height": 290,
            }
        )
    if hallazgos:
        ranked = sorted(hallazgos, key=lambda h: float(h.get("soles_evitados_por_hora", 0.0)), reverse=True)
        chosen = ranked if es_completo else ranked[:15]
        tables.append(
            {
                "title": f"Backlog Priorizado ({len(chosen)} de {len(hallazgos)} hallazgos)",
                "rows": _build_master_findings_rows(chosen),
            }
        )
    return charts, tables


def _build_finops_charts(filtros: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    charts: List[Dict[str, Any]] = []
    tables: List[Dict[str, Any]] = []
    consolidado = IaCCostService.consolidar_todos_los_ambientes()
    env = filtros.get("ambiente")

    if env and env in consolidado:
        rep = consolidado[env]
        recursos = sorted(rep["recursos"], key=lambda x: x["costo_mensual_usd"], reverse=True)
        charts.append(
            {
                "chart_id": f"finops_resources_{env}",
                "chart_type": "horizontal_bar",
                "title": f"Desglose FinOps Cloud IaC en {env.upper()} (USD/mes)",
                "x": [float(r["costo_mensual_usd"]) for r in recursos],
                "y": [str(r["servicio_cloud"]) for r in recursos],
                "text": [f"S/. {r['costo_mensual_pen']:.2f}" for r in recursos],
                "x_title": "Costo Mensual (USD)",
                "color": "#38bdf8",
                "height": 290,
            }
        )
        tables.append(
            {
                "title": f"Detalle de Recursos Terraform / Infracost ({env.upper()})",
                "rows": [
                    {
                        "Servicio Cloud": r["servicio_cloud"],
                        "Configuración": r.get("sku_configuracion", ""),
                        "Mensual (USD)": float(r["costo_mensual_usd"]),
                        "Mensual (PEN)": float(r["costo_mensual_pen"]),
                    }
                    for r in recursos
                ],
            }
        )

    envs = ("dev", "staging", "prod")
    charts.append(
        {
            "chart_id": "finops_env_comparison",
            "chart_type": "grouped_bar",
            "title": "Comparativa FinOps Multi-Ambiente: Azure vs Supabase DWH (USD/mes)",
            "x": [e.upper() for e in envs],
            "y_title": "Costo Mensual (USD)",
            "series": [
                {"name": "Azure Container/Lakehouse", "values": [float(consolidado[e]["subtotal_azure_mensual_usd"]) for e in envs], "color": "#38bdf8"},
                {"name": "Supabase PostgreSQL", "values": [float(consolidado[e]["subtotal_dwh_mensual_usd"]) for e in envs], "color": "#10b981"},
            ],
            "height": 280,
        }
    )
    if not tables:
        tables.append(
            {
                "title": "Resumen FinOps Multi-Ambiente (Terraform + Infracost)",
                "rows": [
                    {
                        "Ambiente": e.upper(),
                        "Azure (USD/mes)": float(consolidado[e]["subtotal_azure_mensual_usd"]),
                        "Supabase (USD/mes)": float(consolidado[e]["subtotal_dwh_mensual_usd"]),
                        "Total (USD/mes)": float(consolidado[e]["total_mensual_usd"]),
                        "Total (PEN/mes)": float(consolidado[e]["total_mensual_pen"]),
                    }
                    for e in envs
                ],
            }
        )
    return charts, tables


def _build_sbs_and_ods_charts(
    paquete: Dict[str, Any],
    intents: List[str],
    filtros: Dict[str, Any],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    charts: List[Dict[str, Any]] = []
    tables: List[Dict[str, Any]] = []
    es_completo = bool(filtros.get("todos") or filtros.get("solicita_tabla_completa"))

    if "cumplimiento_sbs" in intents:
        r4_all = paquete.get("reportes", {}).get("reporte_4_cumplimiento_sbs") or []
        r4_ch = r4_all[:12]
        if r4_ch:
            charts.append(
                {
                    "chart_id": "sbs_compliance_bar",
                    "chart_type": "bar",
                    "title": "Cumplimiento Regulatorio Res. SBS N° 504-2021 (%) por APK",
                    "x": [_short_apk_label(r["Aplicación APK"], r["Fecha Evaluación"]) for r in r4_ch],
                    "y": [float(r["Score Cumplimiento SBS (%)"]) for r in r4_ch],
                    "colors": [
                        "#ef4444" if "RECHAZADO" in str(r["Dictamen Pase a Producción"]) else (
                            "#f59e0b" if "CONDICIONADO" in str(r["Dictamen Pase a Producción"]) else "#10b981"
                        )
                        for r in r4_ch
                    ],
                    "y_title": "Score SBS (%)",
                    "y_range": [0, 105],
                    "height": 300,
                }
            )
            tables.append({"title": f"Auditoría Regulatoria SBS 504-2021 ({len(r4_all)} APKs)", "rows": r4_all if es_completo else r4_all[:15]})

    if "sostenibilidad_ods" in intents:
        r5 = sorted(
            paquete.get("reportes", {}).get("reporte_5_sostenibilidad_ods") or [],
            key=lambda x: x["Fecha Evaluación"],
        )
        if r5:
            charts.append(
                {
                    "chart_id": "ods_masvs_trend",
                    "chart_type": "line",
                    "title": f"Evolución % Controles OWASP MASVS L1 — Sector {filtros.get('sector', 'Todos')}",
                    "x": [f"{r['Fecha Evaluación']} · {r['Aplicación APK'][:14]}" for r in r5[-12:]],
                    "y": [float(r["% Controles MASVS L1 Cumplidos"]) for r in r5[-12:]],
                    "y_title": "% Controles MASVS L1",
                    "y_range": [0, 105],
                    "color": "#10b981",
                    "height": 300,
                }
            )
            tables.append({"title": "Alineación ODS (Agenda 2030) y MASVS L1", "rows": r5 if es_completo else r5[-12:]})
    return charts, tables


def _build_hybrid_rag_and_agent_charts(
    retrieved_sources: List[Dict[str, Any]],
    hybrid_meta: Dict[str, Any],
    reports_agente: List[Dict[str, Any]],
    intents: List[str],
    all_docs: List[Any],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    charts: List[Dict[str, Any]] = []
    tables: List[Dict[str, Any]] = []

    if "agente_dispositivos" in intents and reports_agente:
        niveles: Dict[str, int] = {}
        for r in reports_agente:
            niv = str(r.get("nivel", "Info"))
            niveles[niv] = niveles.get(niv, 0) + 1
        charts.append(
            {
                "chart_id": "agent_severity_bar",
                "chart_type": "bar",
                "title": "Hallazgos del Agente Móvil por Nivel de Severidad",
                "x": list(niveles.keys()),
                "y": [float(v) for v in niveles.values()],
                "y_title": "Cantidad de Reportes",
                "color": "#f59e0b",
                "height": 280,
            }
        )
        tables.append({"title": f"Reportes del Agente Móvil ({len(reports_agente)} registros)", "rows": reports_agente[:30]})

    if any(i in intents for i in ("vector_qdrant", "etl_lakehouse", "documentacion_tecnica", "consulta_general")):
        origin_counts: Dict[str, int] = {}
        for d in all_docs:
            origin = str((getattr(d, "metadata", {}) or {}).get("db_origin", "bd_analitica_olap_dwh"))
            origin_counts[origin] = origin_counts.get(origin, 0) + 1
        origin_labels = {
            "bd_relacional_supabase": "BD Relacional (Supabase)",
            "bd_analitica_olap_dwh": "Cubo OLAP / DWH Gold",
            "bd_vectorial_docs_kb": "Docs Técnicas / KB (Vectorial)",
        }
        charts.append(
            {
                "chart_id": "hybrid_db_distribution",
                "chart_type": "bar",
                "title": "Alimentación Híbrida del RAG por Origen de Datos (Qdrant + SQL + BM25)",
                "x": [origin_labels.get(k, k) for k in origin_counts.keys()],
                "y": [float(v) for v in origin_counts.values()],
                "y_title": "Chunks Indexados",
                "colors": ["#10b981", "#38bdf8", "#a855f7"][: len(origin_counts)],
                "height": 280,
            }
        )

    if retrieved_sources and (
        "vector_qdrant" in intents
        or "documentacion_tecnica" in intents
        or "consulta_general" in intents
        or not charts
    ):
        charts.append(
            {
                "chart_id": "rag_evidence_scores",
                "chart_type": "horizontal_bar",
                "title": "Relevancia Híbrida (RRF + MMR: Qdrant 384D + BM25) de Evidencias",
                "x": [float(s.get("score", 0.0)) for s in reversed(retrieved_sources)],
                "y": [f"[{s.get('doc_id', '')}] {str(s.get('category', '')).upper()}" for s in reversed(retrieved_sources)],
                "text": [str(s.get("db_origin", "hibrido")) for s in reversed(retrieved_sources)],
                "x_title": "Score Híbrido RRF/MMR",
                "color": "#a855f7",
                "height": 270,
            }
        )
        if not tables:
            tables.append(
                {
                    "title": "Evidencias Recuperadas (BD Vectorial Qdrant + BD Relacional/SQL)",
                    "rows": [
                        {
                            "ID": s.get("doc_id", ""),
                            "Categoría": s.get("category", ""),
                            "Origen BD": s.get("db_origin", "hibrido"),
                            "Canal": s.get("retrieval_channel", "qdrant+bm25"),
                            "Score": s.get("score", 0.0),
                            "Título": s.get("title", ""),
                        }
                        for s in retrieved_sources
                    ],
                }
            )
    return charts, tables


def build_prompt_dashboard(
    question: str,
    intents: List[str],
    filtros: Dict[str, Any],
    periodo_desc: str,
    paquete: Dict[str, Any],
    escaneos_filtrados: List[Dict[str, Any]],
    hallazgos_filtrados: List[Dict[str, Any]],
    retrieved_sources: List[Dict[str, Any]],
    hybrid_meta: Dict[str, Any],
    vector_status: Dict[str, Any],
    reports_agente: Optional[List[Dict[str, Any]]] = None,
    all_docs: Optional[List[Any]] = None,
    comparison_detail: Optional[Dict[str, Any]] = None,
    sql_analytics: Optional[Dict[str, Any]] = None,
    budget_plan: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """
    Construye dinámicamente el payload `dashboard` acorde al prompt del usuario.
    Retorna KPIs, hasta 3 gráficos Plotly-ready y tablas completas exportables a CSV.
    """
    q_low = (question or "").lower()
    if any(p in q_low for p in ("sin dashboard", "solo texto", "no muestres grafico")):
        return None

    kpis_p = paquete.get("kpis_periodo", {})
    primary = intents[0] if intents else "consulta_general"
    reports_list = reports_agente or []
    docs_list = all_docs or []

    # 1. KPIs adaptativos según la intención principal
    kpi_cards: List[Dict[str, Any]] = []
    if primary == "comparativa" and comparison_detail is not None:
        dsc = float(comparison_detail["delta_security_score"])
        ale_red = float(comparison_detail["riesgo_financiero_reducido_pen"])
        kpi_cards = [
            {"label": "Veredicto", "value": str(comparison_detail["veredicto"]), "tone": "ok" if dsc > 0 else ("crit" if dsc < 0 else "warn")},
            {"label": "Delta Score", "value": f"{dsc:+.1f} pts", "tone": "ok" if dsc >= 0 else "crit"},
            {"label": "Tasa Remediación", "value": f"{comparison_detail['tasa_remediacion_pct']:.1f}%", "tone": _tone_from_score(comparison_detail["tasa_remediacion_pct"])},
            {"label": "Riesgo ALE Reducido", "value": f"S/. {ale_red:,.0f}", "tone": "ok" if ale_red >= 0 else "crit"},
        ]
    elif primary == "optimizacion_presupuesto" and budget_plan is not None:
        kpi_cards = [
            {"label": "Parches Priorizados", "value": f"{len(budget_plan['seleccionados'])} / {budget_plan['total_candidatos']}", "tone": "info"},
            {"label": "Inversión Ejecutada", "value": f"S/. {budget_plan['costo_invertido_pen']:,.0f}", "tone": "info"},
            {"label": "Pérdida Evitada", "value": f"S/. {budget_plan['perdida_evitada_pen']:,.0f}", "tone": "ok"},
            {"label": "Riesgo Mitigado / ROSI", "value": f"{budget_plan['pct_riesgo_mitigado']:.1f}% · {budget_plan['rosi_plan_pct']:,.0f}%", "tone": "ok"},
        ]
    elif primary == "finops_costos":
        consolidado = IaCCostService.consolidar_todos_los_ambientes()
        env = filtros.get("ambiente")
        if env and env in consolidado:
            rep = consolidado[env]
            ahorro = rep["comparativa_finops"][0]["ahorro_vs_aks_pct"]
            kpi_cards = [
                {"label": f"Costo {env.upper()} (USD/mes)", "value": f"${rep['total_mensual_usd']:,.2f}", "tone": "info"},
                {"label": f"Costo {env.upper()} (PEN/mes)", "value": f"S/. {rep['total_mensual_pen']:,.2f}", "tone": "info"},
                {"label": "Azure / Supabase", "value": f"${rep['subtotal_azure_mensual_usd']:,.2f} / ${rep['subtotal_dwh_mensual_usd']:,.2f}", "tone": "ok"},
                {"label": "Ahorro vs AKS", "value": f"{ahorro:.1f}%", "tone": "ok"},
            ]
        else:
            kpi_cards = [
                {"label": "Dev (USD/mes)", "value": f"${consolidado['dev']['total_mensual_usd']:,.2f}", "tone": "ok"},
                {"label": "Staging (USD/mes)", "value": f"${consolidado['staging']['total_mensual_usd']:,.2f}", "tone": "info"},
                {"label": "Prod (USD/mes)", "value": f"${consolidado['prod']['total_mensual_usd']:,.2f}", "tone": "warn"},
                {"label": "Portafolio (PEN/mes)", "value": f"S/. {consolidado['total_portafolio_mensual_pen']:,.2f}", "tone": "ok"},
            ]
    elif primary == "cumplimiento_sbs":
        tasa = float(kpis_p.get("tasa_aprobacion_sbs_pct", 0.0))
        bloq = sum(1 for s in escaneos_filtrados if not s.get("cumple_produccion_sbs"))
        kpi_cards = [
            {"label": "Aprobación SBS", "value": f"{tasa:.1f}%", "tone": _tone_from_score(tasa)},
            {"label": "Apps Evaluadas", "value": str(len(escaneos_filtrados)), "tone": "info"},
            {"label": "Apps Bloqueadas", "value": str(bloq), "tone": "crit" if bloq > 0 else "ok"},
            {"label": "ALE P50 Expuesto", "value": f"S/. {kpis_p.get('ale_p50_total_pen', 0):,.0f}", "tone": "warn"},
        ]
    elif primary == "sostenibilidad_ods":
        sec = filtros.get("sector", "Fintech")
        cfg = CONFIG_ODS_SECTOR.get(sec, CONFIG_ODS_SECTOR["Fintech"])
        l1_pct = float(kpis_p.get("tasa_masvs_l1_pct", 0.0))
        kpi_cards = [
            {"label": "% Apps MASVS L1", "value": f"{l1_pct:.1f}%", "tone": _tone_from_score(l1_pct)},
            {"label": "Sector Evaluado", "value": sec, "tone": "info"},
            {"label": "ODS Sectorial", "value": cfg["ods_codigo"], "tone": "ok"},
            {"label": "ODS Transversales", "value": "ODS 9 & ODS 16", "tone": "ok"},
        ]
    elif primary == "remediacion_priorizada":
        crit_alt = sum(1 for h in hallazgos_filtrados if str(h.get("severidad", "")).lower() in ("critico", "crítico", "alto"))
        kpi_cards = [
            {"label": "Hallazgos en Alcance", "value": str(len(hallazgos_filtrados)), "tone": "warn"},
            {"label": "Críticos + Altos", "value": str(crit_alt), "tone": "crit" if crit_alt > 0 else "ok"},
            {"label": "Esfuerzo Total SLA", "value": f"{kpis_p.get('horas_ingenieria_total', 0):.0f} h", "tone": "info"},
            {"label": "Pérdida Evitada", "value": f"S/. {kpis_p.get('perdida_evitada_total_pen', 0):,.0f}", "tone": "ok"},
        ]
    elif primary == "vector_qdrant":
        kpi_cards = [
            {"label": "Puntos Qdrant 384D", "value": str(vector_status.get("points_count", 0)), "tone": "ok" if vector_status.get("connected") else "warn"},
            {"label": "Chunks Totales", "value": str(len(docs_list)), "tone": "info"},
            {"label": "Registros BD Rel./SQL", "value": str(hybrid_meta.get("registros_relacionales", 0)), "tone": "info"},
            {"label": "Hits Qdrant / BM25", "value": f"{hybrid_meta.get('qdrant_hits', 0)} / {hybrid_meta.get('bm25_hits', 0)}", "tone": "ok"},
        ]
    else:
        sec_score = float(kpis_p.get("security_score_periodo", 0.0))
        kpi_cards = [
            {"label": "APKs / Hallazgos", "value": f"{len(escaneos_filtrados)} / {len(hallazgos_filtrados)}", "tone": "info"},
            {"label": "Security Score", "value": f"{sec_score:.1f}/100 ({kpis_p.get('calificacion_periodo', 'N/A')})", "tone": _tone_from_score(sec_score)},
            {"label": "ALE P50 Esperado", "value": f"S/. {kpis_p.get('ale_p50_total_pen', 0):,.0f}", "tone": "warn"},
            {"label": "ROSI Global", "value": f"{kpis_p.get('rosi_global_pct', 0):,.1f}%", "tone": "ok"},
        ]

    # 2. Selección ordenada de gráficos y tablas acorde a TODAS las intenciones del prompt
    charts: List[Dict[str, Any]] = []
    tables: List[Dict[str, Any]] = []
    seen_ids: set[str] = set()
    max_tables = 3 if (filtros.get("todos") or filtros.get("solicita_tabla_completa")) else 2

    def _extend_unique(new_charts: List[Dict[str, Any]], new_tables: List[Dict[str, Any]]) -> None:
        for ch in new_charts:
            cid = ch["chart_id"]
            if cid not in seen_ids and len(charts) < 3:
                seen_ids.add(cid)
                charts.append(ch)
        for tb in new_tables:
            if len(tables) < max_tables and tb.get("rows"):
                tables.append(tb)

    for intent in intents:
        if intent == "comparativa" and comparison_detail is not None:
            _extend_unique(*_build_deep_comparison_charts(comparison_detail))
        elif intent == "optimizacion_presupuesto" and budget_plan is not None:
            _extend_unique(*_build_budget_plan_charts(budget_plan))
        elif intent == "analitica_agregada" and sql_analytics is not None:
            _extend_unique(*_build_sql_analytics_charts(sql_analytics, hallazgos_filtrados))
        elif intent in ("reporte_apks", "comparativa", "resumen_dashboard"):
            _extend_unique(*_build_apks_and_compare_charts(escaneos_filtrados, hallazgos_filtrados, filtros))
        elif intent in ("riesgo_fair", "financiero_rosi", "reportes_temporales"):
            _extend_unique(*_build_fair_rosi_temporal_charts(paquete, intents, filtros))
        elif intent in ("remediacion_priorizada", "metricas_seguridad"):
            _extend_unique(*_build_remediation_and_metrics_charts(paquete, hallazgos_filtrados, filtros))
        elif intent == "finops_costos":
            _extend_unique(*_build_finops_charts(filtros))
        elif intent in ("cumplimiento_sbs", "sostenibilidad_ods"):
            _extend_unique(*_build_sbs_and_ods_charts(paquete, intents, filtros))
        elif intent in ("agente_dispositivos", "vector_qdrant", "etl_lakehouse", "documentacion_tecnica", "consulta_general"):
            _extend_unique(*_build_hybrid_rag_and_agent_charts(retrieved_sources, hybrid_meta, reports_list, intents, docs_list))

    # Si pidió tabla completa / resumen dashboard y aún no se incluyó la tabla maestra de APKs, agregarla
    if (filtros.get("todos") or filtros.get("solicita_tabla_completa") or filtros.get("solicita_dashboard_resumen")) and escaneos_filtrados:
        existing_titles = {t.get("title", "") for t in tables}
        if not any("APK" in title for title in existing_titles):
            tables.append(
                {
                    "title": f"Tabla Maestra Completa de APKs ({len(escaneos_filtrados)} aplicaciones)",
                    "rows": _build_master_apk_rows(escaneos_filtrados),
                }
            )

    if not charts:
        _extend_unique(*_build_fair_rosi_temporal_charts(paquete, intents, filtros))
        _extend_unique(*_build_hybrid_rag_and_agent_charts(retrieved_sources, hybrid_meta, reports_list, intents, docs_list))

    title_map = {
        "reporte_apks": (
            f"Dashboard RAG — Informe Completo de {len(escaneos_filtrados)} APKs"
            if filtros.get("todos")
            else f"Dashboard RAG — Desglose de {len(escaneos_filtrados)} APKs"
        ),
        "comparativa": "Dashboard RAG — Análisis Comparativo Profundo",
        "analitica_agregada": "Dashboard RAG — Analítica SQL Directa (GROUP BY)",
        "optimizacion_presupuesto": "Dashboard RAG — Optimización de Presupuesto DevSecOps",
        "resumen_dashboard": "Dashboard RAG — Resumen Ejecutivo Consolidado",
        "remediacion_priorizada": "Dashboard RAG — Plan DevSecOps Priorizado",
        "finops_costos": "Dashboard RAG — FinOps Cloud IaC (Terraform/Infracost)",
        "sostenibilidad_ods": "Dashboard RAG — Sostenibilidad ODS y MASVS L1",
        "cumplimiento_sbs": "Dashboard RAG — Cumplimiento SBS N° 504-2021",
        "financiero_rosi": "Dashboard RAG — Rentabilidad ROSI e Inversión",
        "riesgo_fair": "Dashboard RAG — Riesgo Financiero FAIR / Monte Carlo",
        "reportes_temporales": "Dashboard RAG — Evolución Temporal OLAP",
        "metricas_seguridad": "Dashboard RAG — Métricas y Taxonomía de Seguridad",
        "vector_qdrant": "Dashboard RAG — Formato Híbrido (Qdrant 384D + SQL/BD Relacional)",
        "agente_dispositivos": "Dashboard RAG — Telemetría del Agente Móvil",
        "etl_lakehouse": "Dashboard RAG — Data Lakehouse & Pipeline ETL",
        "documentacion_tecnica": "Dashboard RAG — Evidencia Documental y Estado del Sistema",
        "consulta_general": "Dashboard RAG — Respuesta Híbrida Contextual",
    }

    return {
        "enabled": True,
        "titulo": title_map.get(primary, "Dashboard RAG Dinámico"),
        "subtitulo": (
            f"Alcance: {periodo_desc} · Formato Híbrido "
            f"(Qdrant 384D: {hybrid_meta.get('qdrant_hits', 0)} hits | "
            f"SQL/BD Relacional: {hybrid_meta.get('registros_relacionales', 0)} reg. | "
            f"APKs: {hybrid_meta.get('apks_supabase_live', 0)} Live + {hybrid_meta.get('apks_dwh_historico', 0)} DWH)"
        ),
        "kpis": kpi_cards,
        "charts": charts[:3],
        "tables": tables[:max_tables],
    }
