"""
Generador de Diagramas de Arquitectura, Procesos Automatizados (ETL), Infraestructura Cloud y RAG/Qdrant/MCP.

Genera artefactos visuales de alta resolución (PNG 1850x1120 px) en `docs/diagrams/`:
1. `docs/diagrams/proceso_etl_automatizado.png`
   - Diagrama de Procesos Automatizados: Carga periódica (Batch Cron `0 2 * * *` + Event-Driven),
     extracción multi-fuente (SAST ampliado + Comparador APK + FinOps), transformación OWASP/SBS/FAIR/ODS,
     carga Star Schema + ADLS Gold + Qdrant y consumo en Dashboards, Reportes Tiempo, RAG y MCP.

2. `docs/diagrams/infrastructure.png`
   - Diagrama de Infraestructura Cloud: Topología por capas con Terraform/OpenTofu e Infracost FinOps
     en Microsoft Azure (Container Apps `min_replicas=1` prod, ACR, Log Analytics, ADLS Gen2, ADF,
     Event Grid, Blob Static Web MkDocs) integrada con Supabase PostgreSQL, Qdrant Local y MCP.

3. `docs/diagrams/arquitectura_rag_qdrant_mcp.png`
   - Diagrama de Arquitectura RAG Híbrida & MCP: Flujo completo desde Streamlit/FastAPI/MCP stdio
     pasando por Chunking Jerárquico, BM25 + Qdrant Local (384D / fallback SQLite Cosine), fusión
     RRF + MMR, memoria multi-turno, tool calling opcional y exportación ejecutiva a PDF.
"""

from __future__ import annotations

import os
import sys
from typing import List, Optional, Tuple

from PIL import Image, ImageDraw, ImageFont

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)


def _load_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    """Carga una fuente TrueType limpia en Windows o Linux, con fallback seguro."""
    candidates = (
        ["C:/Windows/Fonts/segoeuib.ttf", "C:/Windows/Fonts/arialbd.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"]
        if bold
        else ["C:/Windows/Fonts/segoeui.ttf", "C:/Windows/Fonts/arial.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"]
    )
    for path in candidates:
        if os.path.exists(path):
            try:
                return ImageFont.truetype(path, size=size)
            except Exception:
                continue
    return ImageFont.load_default()


def _draw_box(
    draw: ImageDraw.ImageDraw,
    xy: Tuple[int, int, int, int],
    fill: Tuple[int, int, int],
    outline: Tuple[int, int, int],
    width: int = 2,
    radius: int = 14,
    title: str = "",
    subtitle: str = "",
    bullets: Optional[List[str]] = None,
    badge: str = "",
    badge_color: Tuple[int, int, int] = (16, 185, 129),
) -> None:
    """Dibuja una tarjeta de arquitectura con bordes redondeados, título, subtítulo y viñetas."""
    x1, y1, x2, y2 = xy
    draw.rounded_rectangle(xy, radius=radius, fill=fill, outline=outline, width=width)

    # Barra superior de acento
    draw.rounded_rectangle((x1, y1, x2, y1 + 8), radius=radius, fill=outline)

    f_title = _load_font(15, bold=True)
    f_sub = _load_font(12, bold=True)
    f_body = _load_font(12, bold=False)
    f_badge = _load_font(10, bold=True)

    curr_y = y1 + 14
    if badge:
        bw = len(badge) * 6 + 16
        draw.rounded_rectangle((x1 + 14, curr_y, x1 + 14 + bw, curr_y + 19), radius=6, fill=badge_color)
        draw.text((x1 + 21, curr_y + 2), badge, fill=(10, 15, 28), font=f_badge)
        curr_y += 24

    if title:
        draw.text((x1 + 14, curr_y), title, fill=(248, 250, 252), font=f_title)
        curr_y += 21

    if subtitle:
        draw.text((x1 + 14, curr_y), subtitle, fill=outline, font=f_sub)
        curr_y += 18

    if bullets:
        for b in bullets:
            draw.text((x1 + 14, curr_y), f"• {b}", fill=(203, 213, 225), font=f_body)
            curr_y += 17


def _draw_arrow(
    draw: ImageDraw.ImageDraw,
    start: Tuple[int, int],
    end: Tuple[int, int],
    color: Tuple[int, int, int] = (56, 189, 248),
    width: int = 3,
    label: str = "",
) -> None:
    """Dibuja una flecha direccional ortogonal o recta con punta triangular y etiqueta."""
    x1, y1 = start
    x2, y2 = end
    draw.line([start, end], fill=color, width=width)

    # Punta de flecha
    import math
    angle = math.atan2(y2 - y1, x2 - x1)
    arrow_len = 11
    arrow_angle = math.pi / 6
    p1 = (x2 - arrow_len * math.cos(angle - arrow_angle), y2 - arrow_len * math.sin(angle - arrow_angle))
    p2 = (x2 - arrow_len * math.cos(angle + arrow_angle), y2 - arrow_len * math.sin(angle + arrow_angle))
    draw.polygon([(x2, y2), p1, p2], fill=color)

    if label:
        f_lbl = _load_font(12, bold=True)
        mx, my = (x1 + x2) // 2, (y1 + y2) // 2
        tw = len(label) * 6 + 12
        draw.rounded_rectangle((mx - tw // 2, my - 11, mx + tw // 2, my + 11), radius=6, fill=(15, 23, 42), outline=color, width=1)
        draw.text((mx - tw // 2 + 6, my - 8), label, fill=(226, 232, 240), font=f_lbl)


def generar_diagrama_procesos_automatizados(output_path: Optional[str] = None) -> str:
    """Genera el Diagrama de Procesos Automatizados (Carga Periódica ETL + Simulación DWH)."""
    if output_path is None:
        output_path = os.path.join(_PROJECT_ROOT, "docs", "diagrams", "proceso_etl_automatizado.png")
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    W, H = 1850, 1120
    img = Image.new("RGB", (W, H), (11, 17, 32))
    draw = ImageDraw.Draw(img)

    # Cabecera Principal
    draw.rounded_rectangle((25, 20, W - 25, 105), radius=16, fill=(17, 24, 39), outline=(16, 185, 129), width=2)
    draw.text(
        (45, 34),
        "ANZENCORE BI — DIAGRAMA DE PROCESOS AUTOMATIZADOS (CARGA PERIÓDICA DE DATOS ETL & SIMULACIÓN DWH)",
        fill=(248, 250, 252),
        font=_load_font(22, bold=True),
    )
    draw.text(
        (45, 67),
        "Frecuencia Programada: Cron Diario '0 2 * * *' (02:00 AM UTC / 21:00 PET en GitHub Actions) + Ingesta Event-Driven en Tiempo Real | Arquitectura Kimball Star Schema",
        fill=(148, 163, 184),
        font=_load_font(15, bold=False),
    )

    # Columnas / Carriles de las 5 Fases del Proceso Automatizado
    stages = [
        ("FASE 1: DISPARO Y ORQUESTACIÓN", "Cron 02:00 UTC + Event-Driven", (56, 189, 248), 30, 355),
        ("FASE 2: EXTRACCIÓN (EXTRACT)", "Ingesta Multi-Fuente & SAST", (168, 85, 247), 380, 715),
        ("FASE 3: TRANSFORMACIÓN (TRANSFORM)", "Motores OWASP / FAIR / Monte Carlo / ODS", (245, 158, 11), 740, 1115),
        ("FASE 4: CARGA DWH (LOAD UPSERT)", "Esquema Estrella Supabase PostgreSQL", (16, 185, 129), 1140, 1485),
        ("FASE 5: AUDITORÍA, BI, RAG Y MCP", "Dashboards, Reportes, Qdrant & MCP", (236, 72, 153), 1510, 1820),
    ]

    for title, sub, col, x1, x2 in stages:
        draw.rounded_rectangle((x1, 125, x2, 965), radius=16, fill=(15, 23, 42), outline=col, width=2)
        draw.rounded_rectangle((x1, 125, x2, 180), radius=16, fill=(22, 32, 58), outline=col, width=2)
        draw.text((x1 + 14, 134), title, fill=(248, 250, 252), font=_load_font(15, bold=True))
        draw.text((x1 + 14, 156), sub, fill=col, font=_load_font(12, bold=True))

    # ── FASE 1: Disparo ──
    _draw_box(
        draw,
        (45, 205, 340, 425),
        fill=(23, 37, 68),
        outline=(56, 189, 248),
        title="Programador Cron (Batch Diario)",
        subtitle=".github/workflows/etl-cron.yml",
        badge="CRON 02:00 UTC",
        badge_color=(56, 189, 248),
        bullets=[
            "Expresión: cron '0 2 * * *'",
            "Ejecución diaria 02:00 AM UTC (21:00 PET)",
            "Runner: GitHub Actions ubuntu-latest",
            "Soporta disparo manual workflow_dispatch",
            "Inyecta SUPABASE_URL y SERVICE_ROLE_KEY",
        ],
    )
    _draw_box(
        draw,
        (45, 455, 340, 675),
        fill=(23, 37, 68),
        outline=(56, 189, 248),
        title="Disparo por Eventos (Azure Event Grid)",
        subtitle="evgt-anzencore-storage-prod / Streamlit",
        badge="EVENT-DRIVEN",
        badge_color=(16, 185, 129),
        bullets=[
            "Subida de binario .APK al contenedor Bronze",
            "Evento Microsoft.Storage.BlobCreated",
            "Dispara Azure Data Factory (adf-anzencore-prod)",
            "Ingesta reactiva e incremental inmediata",
        ],
    )
    _draw_box(
        draw,
        (45, 705, 340, 935),
        fill=(23, 37, 68),
        outline=(56, 189, 248),
        title="Orquestadores ETL (Medallón & Star)",
        subtitle="app/dwh/etl_pipeline.py + etl_automatizado.py",
        badge="MEDALLION",
        badge_color=(56, 189, 248),
        bullets=[
            "Flujo Medallón: Bronze -> Silver -> Gold",
            "Calcula clave temporal tiempo_sk (YYYYMMDD)",
            "Sincroniza Supabase OLTP con Data Lakehouse",
            "Controla bloqueo e idempotencia SHA-256",
        ],
    )

    # ── FASE 2: Extracción ──
    _draw_box(
        draw,
        (395, 205, 700, 435),
        fill=(31, 24, 58),
        outline=(168, 85, 247),
        title="Fuente 1: Ingeniería Inversa APK",
        subtitle="apk_analyzer.py + apk_version_comparator",
        badge="SAST & COMPARE",
        badge_color=(168, 85, 247),
        bullets=[
            "Decompila Manifest, DEX, .so y secrets",
            "Reglas SAST ampliadas (22 tipos CWE)",
            "Comparador APK (resueltos/nuevos/delta)",
            "Security Score (0-100) y WRI ponderado",
            "Tablas: apk_scans, apk_findings",
        ],
    )
    _draw_box(
        draw,
        (395, 460, 700, 685),
        fill=(31, 24, 58),
        outline=(168, 85, 247),
        title="Fuente 2: Telemetría Móvil y Red",
        subtitle="models/supabase_model.py",
        badge="AGENT & NET",
        badge_color=(168, 85, 247),
        bullets=[
            "Reportes del Agente Móvil en dispositivos",
            "Escaneos auxiliares de IP / TLS / Puertos",
            "Historial incremental de las últimas 24h",
            "Tabla origen: public.vulnerabilities",
        ],
    )
    _draw_box(
        draw,
        (395, 710, 700, 935),
        fill=(31, 24, 58),
        outline=(168, 85, 247),
        title="Fuente 3: Calidad GitHub & Costos IaC",
        subtitle="iac_cost_service.py + repo_quality",
        badge="FINOPS & QA",
        badge_color=(168, 85, 247),
        bullets=[
            "Métricas de complejidad y code smells",
            "Lectura de módulos HCL Terraform/OpenTofu",
            "Cálculo de costos cloud Infracost (USD/PEN)",
            "Consolidación multi-ambiente dev/staging/prod",
        ],
    )

    # ── FASE 3: Transformación ──
    _draw_box(
        draw,
        (755, 205, 1100, 415),
        fill=(45, 32, 18),
        outline=(245, 158, 11),
        title="1. Clasificador Estándar y Reglas SBS",
        subtitle="clasificador_owasp_cvss.py + reglas_fintech.py",
        badge="OWASP + SBS",
        badge_color=(245, 158, 11),
        bullets=[
            "Mapeo a 22 tipologías CWE y OWASP Mobile 2024",
            "Asignación de dominio y control OWASP MASVS v2.0",
            "Cálculo exacto CVSS v3.1 (fórmula FIRST.org)",
            "Dictamen regulatorio Res. SBS N° 504-2021 / PCI-DSS",
        ],
    )
    _draw_box(
        draw,
        (755, 440, 1100, 685),
        fill=(45, 32, 18),
        outline=(245, 158, 11),
        title="2. Motor Financiero FAIR + Monte Carlo 10k",
        subtitle="simulacion_escenarios.py + calculadora_rosi.py",
        badge="10,000 ITER",
        badge_color=(245, 158, 11),
        bullets=[
            "Cálculo de SLE (6 componentes de pérdida en PEN)",
            "Simulación Beta-PERT de 10,000 iteraciones/APK",
            "Extracción de percentiles ALE: P10, P50 y P90",
            "Cálculo de Costo de Remediación (S/. 95/hora)",
            "Cálculo de Pérdida Evitada (Delta ALE) y ROSI (%)",
        ],
    )
    _draw_box(
        draw,
        (755, 710, 1100, 935),
        fill=(45, 32, 18),
        outline=(245, 158, 11),
        title="3. Motor de Sostenibilidad Agenda 2030",
        subtitle="services/mapeador_ods.py (Punto 8)",
        badge="ODS 8, 9, 16",
        badge_color=(245, 158, 11),
        bullets=[
            "Cruce con tabla dimensional map_categoria_ods",
            "ODS Transversales fijos: ODS 9 y ODS 16",
            "ODS Sectorial dinámico: ODS 8 (Fintech) / 3 / 4",
            "Cálculo: % de apps del sector que cumplen MASVS L1",
        ],
    )

    # ── FASE 4: Carga DWH (Modelo Estrella) ──
    _draw_box(
        draw,
        (1155, 205, 1470, 520),
        fill=(14, 42, 36),
        outline=(16, 185, 129),
        title="Tablas de Dimensiones (UPSERT)",
        subtitle="Esquema Estrella en Supabase PostgreSQL",
        badge="5 DIMENSIONES",
        badge_color=(16, 185, 129),
        bullets=[
            "dim_tiempo (id_tiempo, fecha, trimestre, mes)",
            "dim_aplicacion_apk (scan_id, hash, dictamen_sbs)",
            "dim_taxonomia_seguridad (CWE, MASVS, CVSS)",
            "dim_regla_fintech (FINTECH-01..05, Art. SBS)",
            "map_categoria_ods (ODS 9, 16 y ODS 8/3/4)",
            "Política: ON CONFLICT DO UPDATE (0 duplicados)",
        ],
    )
    _draw_box(
        draw,
        (1155, 550, 1470, 935),
        fill=(14, 42, 36),
        outline=(16, 185, 129),
        title="Tabla Central de Hechos (Fact Table)",
        subtitle="fact_hallazgos_financieros + Gold + RAG",
        badge="STAR SCHEMA",
        badge_color=(16, 185, 129),
        bullets=[
            "PK: id_hecho (Hash compuesto SHA-256)",
            "FKs: id_tiempo, scan_id, id_taxonomia, ods",
            "Métricas: cvss_base_score, sle_esperado",
            "Monte Carlo: ale_p10, ale_p50, ale_p90",
            "Inversión: costo_remediacion, perdida_evitada",
            "Rentabilidad: rosi_porcentaje, soles_salvados",
            "Snapshot JSON + Capa ADLS Gold (Parquet)",
            "Sync índice semántico Qdrant Local 384D",
        ],
    )

    # ── FASE 5: Auditoría y Consumo BI / RAG / MCP ──
    _draw_box(
        draw,
        (1525, 205, 1805, 450),
        fill=(48, 20, 43),
        outline=(236, 72, 153),
        title="Control de Calidad y Auditoría",
        subtitle="etl_audit_log & Eval RAG",
        badge="100% QA",
        badge_color=(236, 72, 153),
        bullets=[
            "0 valores nulos y 0 duplicados",
            "Integridad referencial FK 100%",
            "Caché Streamlit TTL 30s coherente",
            "Eval RAG Benchmark (rag_eval_cases)",
        ],
    )
    _draw_box(
        draw,
        (1525, 475, 1805, 945),
        fill=(48, 20, 43),
        outline=(236, 72, 153),
        title="Consumo BI, RAG Híbrido y MCP",
        subtitle="Streamlit UX, FastAPI & MCP",
        badge="LIVE BI + AI",
        badge_color=(236, 72, 153),
        bullets=[
            "1. Observatorio Público + Dark/Light",
            "2. 4 Dashboards BI (Ger/Neg/Tec/Dec)",
            "3. 7 Reportes Tiempo (Año/Mes/Día)",
            "4. Comparador APK + PDF Ejecutivo",
            "5. Costos IaC FinOps (dev/stg/prod)",
            "6. RAG Híbrido: BM25 + Qdrant 384D",
            "   Fusión RRF + MMR + Memoria",
            "7. FastAPI /api/v1/chat*, /qdrant/*",
            "8. MCP stdio (7 tools, 4 resources)",
        ],
    )

    # Flechas de flujo entre fases
    _draw_arrow(draw, (340, 315), (395, 315), color=(56, 189, 248), width=3)
    _draw_arrow(draw, (340, 565), (395, 565), color=(56, 189, 248), width=3)
    _draw_arrow(draw, (340, 820), (395, 820), color=(56, 189, 248), width=3)

    _draw_arrow(draw, (700, 315), (755, 315), color=(168, 85, 247), width=3)
    _draw_arrow(draw, (700, 565), (755, 565), color=(168, 85, 247), width=3)
    _draw_arrow(draw, (700, 820), (755, 820), color=(168, 85, 247), width=3)

    _draw_arrow(draw, (1100, 315), (1155, 350), color=(245, 158, 11), width=3)
    _draw_arrow(draw, (1100, 565), (1155, 720), color=(245, 158, 11), width=3)
    _draw_arrow(draw, (1100, 820), (1155, 820), color=(245, 158, 11), width=3)

    _draw_arrow(draw, (1470, 350), (1525, 335), color=(16, 185, 129), width=3)
    _draw_arrow(draw, (1470, 720), (1525, 720), color=(16, 185, 129), width=3)

    # Barra inferior de SLA y Garantías del Proceso Automatizado
    draw.rounded_rectangle((30, 985, W - 30, 1095), radius=14, fill=(17, 24, 39), outline=(56, 189, 248), width=2)
    draw.text(
        (50, 1000),
        "GARANTÍAS DE INGENIERÍA DE DATOS Y GOBERNANZA DEL PROCESO PERIÓDICO (RESUMEN EJECUTIVO):",
        fill=(56, 189, 248),
        font=_load_font(15, bold=True),
    )
    draw.text(
        (50, 1028),
        "• Periodicidad Dual: Lote nocturno programado a las 02:00 AM UTC vía GitHub Actions (.github/workflows/etl-cron.yml) + Ingesta reactiva al analizar nuevos APKs.",
        fill=(226, 232, 240),
        font=_load_font(14, bold=False),
    )
    draw.text(
        (50, 1054),
        "• Idempotencia y Trazabilidad: Claves primarias deterministas SHA-256 (id_hecho) que permiten re-ejecutar el pipeline sin duplicar filas en fact_hallazgos_financieros.",
        fill=(226, 232, 240),
        font=_load_font(14, bold=False),
    )

    img.save(output_path, format="PNG", optimize=True)
    return output_path


def generar_diagrama_infraestructura_cloud(output_path: Optional[str] = None) -> str:
    """Genera el Diagrama de Infraestructura Cloud (Azure Container Apps + Terraform/OpenTofu + Infracost + Supabase DWH)."""
    if output_path is None:
        output_path = os.path.join(_PROJECT_ROOT, "docs", "diagrams", "infrastructure.png")
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    W, H = 1850, 1120
    img = Image.new("RGB", (W, H), (11, 17, 32))
    draw = ImageDraw.Draw(img)

    # Cabecera Principal
    draw.rounded_rectangle((25, 20, W - 25, 105), radius=16, fill=(17, 24, 39), outline=(56, 189, 248), width=2)
    draw.text(
        (45, 34),
        "ANZENCORE BI — DIAGRAMA DE INFRAESTRUCTURA CLOUD & DEVSECOPS (TERRAFORM / OPENTOFU + INFRACOST FINOPS)",
        fill=(248, 250, 252),
        font=_load_font(21, bold=True),
    )
    draw.text(
        (45, 67),
        "Proveedor Cloud: Microsoft Azure (Región: East US) + Supabase Cloud PostgreSQL 15 | Costo Total Prod: $59.85 USD/mes (S/. 224.44 PEN/mes — Ahorro 64.5% vs AKS)",
        fill=(148, 163, 184),
        font=_load_font(15, bold=False),
    )

    # ── ZONA 1 (Izquierda): Usuarios, Dispositivos y Pipelines GitHub Actions ──
    draw.rounded_rectangle((30, 125, 465, 965), radius=16, fill=(15, 23, 42), outline=(148, 163, 184), width=2)
    draw.text((48, 138), "1. CLIENTES & AUTOMATIZACIÓN CI/CD", fill=(248, 250, 252), font=_load_font(16, bold=True))
    draw.text((48, 162), "Ingesta SAST, GitOps y Auditoría FinOps", fill=(148, 163, 184), font=_load_font(13, bold=True))

    _draw_box(
        draw,
        (48, 195, 447, 405),
        fill=(23, 37, 68),
        outline=(56, 189, 248),
        title="Usuarios, Browser y Clientes MCP",
        subtitle="HTTPS TLS 1.3 (:443) + MCP stdio",
        badge="CLIENTES",
        badge_color=(56, 189, 248),
        bullets=[
            "Observatorio Público (pre-login) + Login",
            "Gerencia & DevSecOps (4 BI, 7 Reportes, APK)",
            "Agente Móvil Android + Exportación PDF",
            "Clientes MCP (Claude, Cursor, VS Code, Agy)",
        ],
    )

    _draw_box(
        draw,
        (48, 425, 447, 685),
        fill=(23, 37, 68),
        outline=(168, 85, 247),
        title="GitHub Actions CI/CD (11 Workflows)",
        subtitle=".github/workflows/*.yml",
        badge="DEVSECOPS",
        badge_color=(168, 85, 247),
        bullets=[
            "ci.yml & quality-extended.yml (Pytest + BDD)",
            "security.yml & sonarcloud.yml (SAST/SCA/Semgrep)",
            "chaos-testing.yml (Resiliencia e Ing. del Caos)",
            "etl-cron.yml (Carga periódica DWH 02:00 UTC)",
            "deploy.yml & release.yml (Entrega continua ACR)",
        ],
    )

    _draw_box(
        draw,
        (48, 715, 447, 940),
        fill=(23, 37, 68),
        outline=(16, 185, 129),
        title="Gobernanza IaC & FinOps (Terraform)",
        subtitle="infra/terraform/ + infracost.yml",
        badge="IAC & FINOPS",
        badge_color=(16, 185, 129),
        bullets=[
            "Módulo HCL: anzencore_container_apps",
            "Ambientes aislados: dev ($5.25), staging ($14.63), prod",
            "Tags FinOps: cost_center = CC-FINTECH-SEC-06",
            "Auditoría automática PR: infracost.yml",
        ],
    )

    # ── ZONA 2 (Centro): Microsoft Azure Cloud (Resource Group) ──
    draw.rounded_rectangle((495, 125, 1345, 965), radius=16, fill=(13, 28, 52), outline=(0, 120, 212), width=3)
    draw.rounded_rectangle((495, 125, 1345, 182), radius=16, fill=(0, 90, 170), outline=(56, 189, 248), width=2)
    draw.text(
        (515, 135),
        "2. MICROSOFT AZURE CLOUD — RESOURCE GROUP: rg-anzencore-prod (Región: East US)",
        fill=(255, 255, 255),
        font=_load_font(16, bold=True),
    )
    draw.text(
        (515, 158),
        "Aprovisionado 100% con Terraform / OpenTofu (azurerm ~> 3.116) | Costo Azure Prod: $34.85 USD/mes (S/. 130.69 PEN/mes)",
        fill=(224, 242, 254),
        font=_load_font(13, bold=True),
    )

    # Sub-caja: Container Apps Environment
    draw.rounded_rectangle((515, 200, 1325, 605), radius=14, fill=(18, 38, 70), outline=(56, 189, 248), width=2)
    draw.text(
        (535, 212),
        "Azure Container Apps Environment (cae-anzencore-prod) — Entorno Serverless Gestionado",
        fill=(56, 189, 248),
        font=_load_font(15, bold=True),
    )

    _draw_box(
        draw,
        (535, 248, 915, 585),
        fill=(23, 45, 82),
        outline=(16, 185, 129),
        title="Container App: Dashboard BI",
        subtitle="azurerm_container_app.dashboard",
        badge="$12.40 / MES",
        badge_color=(16, 185, 129),
        bullets=[
            "Imagen: anzencore-dashboard:latest",
            "Recursos: 0.5 vCPU | 1.0 GiB RAM",
            "Prod: min_replicas=1, max_replicas=2",
            "HTTPS :8501 | Theme Dark/Light + ?section=",
            "Observatorio Público + Caché TTL 30s",
            "4 Dashboards BI + 7 Reportes Tiempo + PDF",
            "SAST APK + Comparador Versiones + FinOps",
            "RAG Híbrido (BM25 + Qdrant Local 384D)",
        ],
    )

    _draw_box(
        draw,
        (935, 248, 1305, 585),
        fill=(23, 45, 82),
        outline=(56, 189, 248),
        title="Container App: Backend API & AI",
        subtitle="azurerm_container_app.api",
        badge="$10.80 / MES",
        badge_color=(56, 189, 248),
        bullets=[
            "Imagen: anzencore-api:latest (FastAPI)",
            "Recursos: 0.5 vCPU | 1.0 GiB RAM",
            "Prod: min_replicas=1, max_replicas=2",
            "HTTPS :8000 | /api/v1/health & /reports",
            "/api/v1/chat, /chat/pdf, /chat/stats",
            "/api/v1/chat/qdrant/status & /sync",
            "POST /api/analizar + QdrantVectorStore",
            "Servidor MCP (7 tools, 4 resources stdio)",
        ],
    )

    # Tres servicios de soporte en Azure (ACR, Log Analytics, Storage Static Web)
    _draw_box(
        draw,
        (515, 630, 775, 940),
        fill=(20, 35, 62),
        outline=(245, 158, 11),
        title="Container Registry (ACR)",
        subtitle="azurerm_container_registry.acr",
        badge="$5.00 / MES",
        badge_color=(245, 158, 11),
        bullets=[
            "SKU: Basic (acranzencoreprod)",
            "Almacena imágenes Docker",
            "Escaneo de vulnerabilidades",
            "Pull directo hacia Container Apps",
        ],
    )

    _draw_box(
        draw,
        (790, 630, 1050, 940),
        fill=(20, 35, 62),
        outline=(245, 158, 11),
        title="Log Analytics Workspace",
        subtitle="azurerm_log_analytics_workspace",
        badge="$5.52 / MES",
        badge_color=(245, 158, 11),
        bullets=[
            "SKU: PerGB2018 (Retención 30d)",
            "7 GB/mes ingestados (2 GB fact.)",
            "Centraliza stdout/stderr y métricas",
            "Auditoría técnica de contenedores",
        ],
    )

    _draw_box(
        draw,
        (1065, 630, 1325, 940),
        fill=(20, 35, 62),
        outline=(245, 158, 11),
        title="ADLS Gen2 Lakehouse & ADF",
        subtitle="adlsanzencoreprod2ote8u + Data Factory",
        badge="BRONZE/SILVER/GOLD",
        badge_color=(245, 158, 11),
        bullets=[
            "ADLS Gen2 (HNS=true): bronze, silver, gold",
            "Azure Data Factory: adf-anzencore-prod",
            "Event Grid: evgt-anzencore-storage-prod",
            "Blob Docs ($web): MkDocs ($1.13/mes)",
        ],
    )

    # ── ZONA 3 (Derecha): Supabase Cloud Data Warehouse ──
    draw.rounded_rectangle((1375, 125, 1820, 965), radius=16, fill=(14, 38, 34), outline=(16, 185, 129), width=3)
    draw.rounded_rectangle((1375, 125, 1820, 182), radius=16, fill=(12, 110, 75), outline=(16, 185, 129), width=2)
    draw.text(
        (1392, 135),
        "3. SUPABASE CLOUD (DATA WAREHOUSE)",
        fill=(255, 255, 255),
        font=_load_font(16, bold=True),
    )
    draw.text(
        (1392, 158),
        "PostgreSQL 15 Managed | Plan Pro: $25.00 USD/mes",
        fill=(209, 250, 229),
        font=_load_font(13, bold=True),
    )

    _draw_box(
        draw,
        (1395, 205, 1800, 465),
        fill=(18, 50, 44),
        outline=(16, 185, 129),
        title="Capa Operacional (OLTP & Auth)",
        subtitle="Conexión Segura TLS + Row Level Security",
        badge="OLTP TABLES",
        badge_color=(16, 185, 129),
        bullets=[
            "users (PBKDF2-HMAC-SHA256 260k iter)",
            "apk_scans (Metadatos y hashes SHA-256)",
            "apk_findings (Hallazgos SAST detectados)",
            "apk_artifacts (Certificados, URLs, IPs)",
            "vulnerabilities (Reportes Agente Móvil)",
        ],
    )

    _draw_box(
        draw,
        (1395, 490, 1800, 765),
        fill=(18, 50, 44),
        outline=(56, 189, 248),
        title="Data Warehouse (Esquema Estrella BI)",
        subtitle="Modelo Dimensional de Ralph Kimball",
        badge="OLAP STAR",
        badge_color=(56, 189, 248),
        bullets=[
            "FACT: fact_hallazgos_financieros (SLE, ALE, ROSI)",
            "DIM 1: dim_tiempo (Calendario de corridas ETL)",
            "DIM 2: dim_aplicacion_apk (Paquetes y dictamen)",
            "DIM 3: dim_taxonomia_seguridad (CWE/MASVS/CVSS)",
            "DIM 4: dim_regla_fintech (Res. SBS N° 504-2021)",
            "DIM 5: map_categoria_ods (ODS 9, 16 y ODS 8/3/4)",
        ],
    )

    _draw_box(
        draw,
        (1395, 790, 1800, 940),
        fill=(18, 50, 44),
        outline=(245, 158, 11),
        title="Backups, Pooler & Seguridad DWH",
        subtitle="Alta Disponibilidad y Cumplimiento",
        badge="RESILIENCIA",
        badge_color=(245, 158, 11),
        bullets=[
            "PgBouncer Connection Pooling (Puerto 6543)",
            "Backups diarios automáticos (Retención 7d)",
            "Cifrado en reposo AES-256 y en tránsito TLS",
        ],
    )

    # Flechas de interconexión entre las 3 zonas
    _draw_arrow(draw, (447, 295), (535, 340), color=(56, 189, 248), width=3, label="HTTPS :443")
    _draw_arrow(draw, (447, 555), (515, 750), color=(168, 85, 247), width=3, label="docker push")
    _draw_arrow(draw, (447, 825), (495, 825), color=(16, 185, 129), width=3, label="tofu apply")
    _draw_arrow(draw, (915, 360), (935, 360), color=(56, 189, 248), width=3)
    _draw_arrow(draw, (1305, 340), (1395, 340), color=(16, 185, 129), width=3, label="OLTP TLS")
    _draw_arrow(draw, (1305, 510), (1395, 610), color=(56, 189, 248), width=3, label="DWH SQL")

    # Pie de Resumen Financiero FinOps
    draw.rounded_rectangle((30, 985, W - 30, 1095), radius=14, fill=(17, 24, 39), outline=(16, 185, 129), width=2)
    draw.text(
        (50, 1000),
        "RESUMEN DEL REPORTE DE COSTOS DE INFRAESTRUCTURA COMO CÓDIGO (INFRACOST FINOPS — TIPO DE CAMBIO: 1 USD = S/. 3.75 PEN):",
        fill=(16, 185, 129),
        font=_load_font(15, bold=True),
    )
    draw.text(
        (50, 1028),
        "• Ambiente Desarrollo (dev): $5.25 USD/mes (S/. 19.69 PEN)  |  Ambiente Pre-Producción (staging): $14.63 USD/mes (S/. 54.86 PEN)  |  Ambiente Producción (prod): $59.85 USD/mes (S/. 224.44 PEN).",
        fill=(226, 232, 240),
        font=_load_font(14, bold=False),
    )
    draw.text(
        (50, 1054),
        "• Eficiencia FinOps: Azure Container Apps Serverless (prod min_replicas=1; dev/staging escalado a cero) ahorra 64.5% frente a AKS ($168.40/mes) y 75.6% frente a VMs ($245.00/mes).",
        fill=(226, 232, 240),
        font=_load_font(14, bold=False),
    )

    img.save(output_path, format="PNG", optimize=True)
    return output_path


def _draw_polyline_arrow(
    draw: ImageDraw.ImageDraw,
    points: List[Tuple[int, int]],
    color: Tuple[int, int, int] = (16, 185, 129),
    width: int = 3,
    label: str = "",
    label_pos: Optional[Tuple[int, int]] = None,
) -> None:
    """Dibuja una flecha ortogonal multi-segmento sin cruzar cajas de contenido."""
    if len(points) < 2:
        return
    import math

    for i in range(len(points) - 1):
        draw.line([points[i], points[i + 1]], fill=color, width=width)

    x1, y1 = points[-2]
    x2, y2 = points[-1]
    angle = math.atan2(y2 - y1, x2 - x1)
    arrow_len = 11
    arrow_angle = math.pi / 6
    p1 = (x2 - arrow_len * math.cos(angle - arrow_angle), y2 - arrow_len * math.sin(angle - arrow_angle))
    p2 = (x2 - arrow_len * math.cos(angle + arrow_angle), y2 - arrow_len * math.sin(angle + arrow_angle))
    draw.polygon([(x2, y2), p1, p2], fill=color)

    if label:
        f_lbl = _load_font(12, bold=True)
        mx, my = label_pos if label_pos else ((points[0][0] + points[-1][0]) // 2, points[0][1])
        tw = len(label) * 6 + 14
        draw.rounded_rectangle((mx - tw // 2, my - 11, mx + tw // 2, my + 11), radius=6, fill=(15, 23, 42), outline=color, width=1)
        draw.text((mx - tw // 2 + 7, my - 8), label, fill=(226, 232, 240), font=f_lbl)


def generar_diagrama_rag_qdrant_mcp(output_path: Optional[str] = None) -> str:
    """Genera el Diagrama de Arquitectura RAG Híbrida (BM25 + Qdrant Local 384D + RRF + MMR) y Servidor MCP."""
    if output_path is None:
        output_path = os.path.join(_PROJECT_ROOT, "docs", "diagrams", "arquitectura_rag_qdrant_mcp.png")
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    W, H = 1850, 1120
    img = Image.new("RGB", (W, H), (11, 17, 32))
    draw = ImageDraw.Draw(img)

    # Cabecera Principal
    draw.rounded_rectangle((25, 20, W - 25, 105), radius=16, fill=(17, 24, 39), outline=(168, 85, 247), width=2)
    draw.text(
        (45, 34),
        "ANZENCORE AI — ARQUITECTURA RAG HÍBRIDA (BM25 + QDRANT LOCAL 384D) Y SERVIDOR MCP NATIVO",
        fill=(248, 250, 252),
        font=_load_font(22, bold=True),
    )
    draw.text(
        (45, 67),
        "Motor Semántico Local-First | Chunking Jerárquico + Qdrant Vector Store (384D / Fallback SQLite Cosine) + Fusión RRF & MMR + Exportación PDF + MCP JSON-RPC 2.0",
        fill=(148, 163, 184),
        font=_load_font(15, bold=False),
    )

    cols = [
        ("1. CANALES DE CONSUMO", "Streamlit UX, FastAPI & MCP stdio", (56, 189, 248), 30, 415),
        ("2. INDEXACIÓN & RETRIEVAL HÍBRIDO", "BM25 + Qdrant 384D + RRF + MMR", (168, 85, 247), 440, 925),
        ("3. MEMORIA, AGENTE Y MCP SERVER", "Multi-Intención, Tool Calling & Tools", (16, 185, 129), 950, 1390),
        ("4. SALIDAS & GOBERNANZA AI", "Citas, PDF Ejecutivo & Telemetría", (245, 158, 11), 1415, 1820),
    ]
    for title, sub, col, x1, x2 in cols:
        draw.rounded_rectangle((x1, 125, x2, 972), radius=16, fill=(15, 23, 42), outline=col, width=2)
        draw.rounded_rectangle((x1, 125, x2, 180), radius=16, fill=(22, 32, 58), outline=col, width=2)
        draw.text((x1 + 14, 134), title, fill=(248, 250, 252), font=_load_font(15, bold=True))
        draw.text((x1 + 14, 156), sub, fill=col, font=_load_font(12, bold=True))

    # ── COL 1: Canales ──
    _draw_box(
        draw,
        (45, 200, 400, 430),
        fill=(23, 37, 68),
        outline=(56, 189, 248),
        title="UI Streamlit (Asistente RAG)",
        subtitle="views/dashboard_view.py + styles.py",
        badge="INTERACTIVO UX",
        badge_color=(56, 189, 248),
        bullets=[
            "Chat multi-turno con memoria de contexto",
            "Botones rápidos y reportes de N APKs",
            "Panel Qdrant: estado, colección y sync",
            "Descarga directa de PDF ejecutivo",
            "Soporte Theme Dark / Light y caché TTL",
        ],
    )
    _draw_box(
        draw,
        (45, 455, 400, 695),
        fill=(23, 37, 68),
        outline=(56, 189, 248),
        title="API REST FastAPI (chat.py)",
        subtitle="app/api/routes/chat.py",
        badge="REST OPENAPI",
        badge_color=(56, 189, 248),
        bullets=[
            "POST /api/v1/chat (RAG multi-turno)",
            "POST /api/v1/chat/pdf (PDF binario)",
            "GET  /api/v1/chat/stats (Métricas RAG)",
            "GET  /api/v1/chat/qdrant/status",
            "POST /api/v1/chat/qdrant/sync",
        ],
    )
    _draw_box(
        draw,
        (45, 720, 400, 945),
        fill=(23, 37, 68),
        outline=(56, 189, 248),
        title="Clientes MCP Externos",
        subtitle="Claude, Cursor, VS Code, Antigravity",
        badge="MCP 2024-11-05",
        badge_color=(16, 185, 129),
        bullets=[
            "Comando: python -m app.mcp.server",
            "Transporte JSON-RPC 2.0 sobre stdio",
            "Invoca tools/list, tools/call",
            "Lee resources/list y resources/read",
        ],
    )

    # ── COL 2: Indexación & Retrieval Híbrido ──
    _draw_box(
        draw,
        (455, 200, 910, 405),
        fill=(31, 24, 58),
        outline=(168, 85, 247),
        title="Ingesta y Chunking Jerárquico",
        subtitle="rag_assistant_service.py (CHUNK_CONFIGS)",
        badge="CORPUS MULTI-FUENTE",
        badge_color=(168, 85, 247),
        bullets=[
            "Fuentes: APK scans, hallazgos CWE/MASVS, FAIR/ROSI,",
            "7 Reportes Tiempo, ODS (map_categoria_ods) e IaC FinOps",
            "Segmentación por entidad, período (A/M/D) y sección",
            "Metadatos enriquecidos para filtrado y citas exactas",
        ],
    )
    _draw_box(
        draw,
        (455, 425, 675, 700),
        fill=(31, 24, 58),
        outline=(168, 85, 247),
        title="Motor Léxico BM25",
        subtitle="Exact Match & Sinónimos",
        badge="SPARSE",
        badge_color=(168, 85, 247),
        bullets=[
            "Okapi BM25 tokenizado",
            "Expansión sinónimos sec.",
            "Preciso en códigos CWE,",
            "SBS 504-2021, hashes,",
            "fechas y paquetes APK",
        ],
    )
    _draw_box(
        draw,
        (690, 425, 910, 700),
        fill=(24, 34, 64),
        outline=(56, 189, 248),
        title="Qdrant Vector Store",
        subtitle="qdrant_vector_store.py",
        badge="DENSE 384D",
        badge_color=(56, 189, 248),
        bullets=[
            "Embeddings locales 384D",
            "Hash subword (o Gemini/",
            "OpenAI vía API key)",
            "Disco: data/qdrant_local",
            "o Docker HTTP :6333",
            "Fallback SQLite Cosine",
        ],
    )
    _draw_box(
        draw,
        (455, 720, 910, 915),
        fill=(31, 24, 58),
        outline=(168, 85, 247),
        title="Fusión Híbrida RRF + Reranking MMR",
        subtitle="Reciprocal Rank Fusion (k=60) & Maximal Marginal Relevance",
        badge="HYBRID TOP-K",
        badge_color=(168, 85, 247),
        bullets=[
            "Combina rankings BM25 + Qdrant Dense Cosine vía RRF",
            "MMR optimiza relevancia vs diversidad entre documentos",
            "Validado continuamente con tests/eval/rag_eval_cases.json",
        ],
    )

    # ── COL 3: Razonamiento, Memoria & MCP ──
    _draw_box(
        draw,
        (965, 200, 1375, 445),
        fill=(14, 42, 36),
        outline=(16, 185, 129),
        title="Enrutador Multi-Intención & Memoria",
        subtitle="Contexto Multi-Turno & Comparador APK",
        badge="CONTEXT-AWARE",
        badge_color=(16, 185, 129),
        bullets=[
            "Detecta múltiples intenciones por consulta",
            "Memoria deslizante + resolución de anáforas",
            "Comparación APK v1 vs v2 y planes DevSecOps",
            "Cómputo exacto de N APKs y filtros A/M/D",
        ],
    )
    _draw_box(
        draw,
        (965, 465, 1375, 695),
        fill=(14, 42, 36),
        outline=(16, 185, 129),
        title="Modo Local-First + Tool Calling Agéntico",
        subtitle="Cero Costo por Defecto | LLM Opcional",
        badge="ZERO-COST LOCAL",
        badge_color=(16, 185, 129),
        bullets=[
            "100% funcional en local sin API Keys externas",
            "Opcional: Gemini / OpenAI con Tool Calling",
            "Invoca comparativas, KPIs y filtros con rigor",
        ],
    )
    _draw_box(
        draw,
        (965, 715, 1375, 945),
        fill=(14, 42, 36),
        outline=(16, 185, 129),
        title="Servidor MCP Nativo (anzencore-mcp)",
        subtitle="app/mcp/server.py — 7 Tools & 4 Resources",
        badge="7 TOOLS / 4 RES",
        badge_color=(16, 185, 129),
        bullets=[
            "Tools: consultar_rag, reportes_temporales, metricas,",
            "costos_iac, cumplimiento_ods, reporte_pdf, reporte_apks",
            "Resources: anzencore://kpis/resumen, catalogo,",
            "finops/costos-iac y rag/qdrant-status",
        ],
    )

    # ── COL 4: Salidas & Trazabilidad ──
    _draw_box(
        draw,
        (1430, 200, 1805, 435),
        fill=(45, 32, 18),
        outline=(245, 158, 11),
        title="Respuesta Trazable con Citas",
        subtitle="Evidencia Verificable (Anti-Alucinación)",
        badge="GROUNDED",
        badge_color=(245, 158, 11),
        bullets=[
            "Incluye fuentes, chunk_id y score RRF",
            "Indica backend activo (qdrant/sqlite)",
            "JSON estructurado o Markdown legible",
        ],
    )
    _draw_box(
        draw,
        (1430, 455, 1805, 695),
        fill=(45, 32, 18),
        outline=(245, 158, 11),
        title="Exportador PDF Ejecutivo",
        subtitle="services/report_export_service.py",
        badge="REPORTLAB PDF",
        badge_color=(245, 158, 11),
        bullets=[
            "Genera PDFs de N APKs y períodos A/M/D",
            "Tablas CVSS, FAIR, ROSI y dictamen SBS",
            "Accesible vía UI, FastAPI y MCP tool",
        ],
    )
    _draw_box(
        draw,
        (1430, 715, 1805, 945),
        fill=(45, 32, 18),
        outline=(245, 158, 11),
        title="Gobernanza Qdrant & Resiliencia",
        subtitle="Sync Incremental + Fallback Automático",
        badge="LOCAL PERSISTENT",
        badge_color=(245, 158, 11),
        bullets=[
            "Persistencia en disco data/qdrant_local",
            "Re-indexado vía UI o POST /qdrant/sync",
            "Fallback transparente a SQLite Cosine",
        ],
    )

    # Flechas de flujo principal (sin cruzar tarjetas de contenido)
    _draw_arrow(draw, (400, 315), (455, 305), color=(56, 189, 248), width=3)
    _draw_arrow(draw, (400, 575), (455, 560), color=(56, 189, 248), width=3)
    _draw_polyline_arrow(
        draw,
        [(400, 860), (428, 860), (428, 948), (938, 948), (938, 860), (965, 860)],
        color=(16, 185, 129),
        width=3,
        label="MCP stdio JSON-RPC 2.0",
        label_pos=(682, 948),
    )
    _draw_arrow(draw, (565, 405), (565, 425), color=(168, 85, 247), width=3)
    _draw_arrow(draw, (800, 405), (800, 425), color=(56, 189, 248), width=3)
    _draw_arrow(draw, (565, 700), (565, 720), color=(168, 85, 247), width=3)
    _draw_arrow(draw, (800, 700), (800, 720), color=(56, 189, 248), width=3)
    _draw_polyline_arrow(
        draw,
        [(910, 815), (934, 815), (934, 325), (965, 325)],
        color=(168, 85, 247),
        width=3,
    )
    _draw_arrow(draw, (910, 560), (965, 580), color=(56, 189, 248), width=3)
    _draw_arrow(draw, (1375, 325), (1430, 315), color=(245, 158, 11), width=3)
    _draw_arrow(draw, (1375, 580), (1430, 575), color=(245, 158, 11), width=3)
    _draw_arrow(draw, (1375, 830), (1430, 830), color=(245, 158, 11), width=3)

    # Pie informativo
    draw.rounded_rectangle((30, 992, W - 30, 1100), radius=14, fill=(17, 24, 39), outline=(168, 85, 247), width=2)
    draw.text(
        (50, 1007),
        "ARQUITECTURA DE INTELIGENCIA ARTIFICIAL Y RECUPERACIÓN HÍBRIDA ANZENCORE (LOCAL-FIRST + MULTI-CANAL):",
        fill=(168, 85, 247),
        font=_load_font(15, bold=True),
    )
    draw.text(
        (50, 1034),
        "• Recuperación Dual: Combina precisión exacta de palabras clave (BM25) con similitud semántica vectorial (Qdrant 384D local o SQLite Cosine) fusionada por RRF y diversificada con MMR.",
        fill=(226, 232, 240),
        font=_load_font(14, bold=False),
    )
    draw.text(
        (50, 1060),
        "• Interoperabilidad Total: Exposición unificada hacia el Dashboard Streamlit, endpoints FastAPI (/api/v1/chat*) y clientes agénticos MCP vía stdio JSON-RPC 2.0 (7 herramientas y 4 recursos).",
        fill=(226, 232, 240),
        font=_load_font(14, bold=False),
    )

    img.save(output_path, format="PNG", optimize=True)
    return output_path


if __name__ == "__main__":
    p_etl = generar_diagrama_procesos_automatizados()
    p_inf = generar_diagrama_infraestructura_cloud()
    p_rag = generar_diagrama_rag_qdrant_mcp()
    print(f"[OK] Diagrama de Procesos Automatizados generado en: {p_etl}")
    print(f"[OK] Diagrama de Infraestructura Cloud generado en  : {p_inf}")
    print(f"[OK] Diagrama RAG Híbrido + Qdrant + MCP generado en: {p_rag}")
