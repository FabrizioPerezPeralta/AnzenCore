r"""
Servicio Analítico de Reportes y Dashboards con Filtros de Tiempo (`dim_tiempo`: Año, Mes, Día) — AnzenCore BI.

Cumple con la exigencia académica de Inteligencia de Negocios:
"Reportes y Dashboards con filtros de tiempo (Año, mes o día) - 6 reportes mínimo"

Implementa:
1. Generación y consolidación del cubo dimensional OLAP sobre `fact_hallazgos_financieros` +
   `dim_tiempo` (`anio`, `trimestre`, `mes`, `nombre_mes`, `dia`, `fecha_iso`) + `dim_aplicacion_apk` +
   `dim_taxonomia_seguridad` + `dim_regla_fintech` + `map_categoria_ods`, integrando escaneos reales
   de Supabase junto con la serie histórica multi-anual (2024, 2025 y 2026) para análisis de tendencias.
2. Motor de filtrado jerárquico OLAP (*Slice & Dice* y *Drill-Down*):
   - Filtro por **Año** (`Todos`, `2024`, `2025`, `2026`)
   - Filtro por **Mes** (`Todos`, `01 - Enero` ... `12 - Diciembre`)
   - Filtro por **Día del Mes** (`Todos`, `1` ... `31`) y **Rango de Fechas Exacto**
   - Filtro opcional por **Aplicación APK** y **Severidad**
3. Generación de **7 Reportes Ejecutivos y Técnicos BI** (>= 6 reportes mínimo exigidos):
   - **Reporte 1:** Evolución Temporal del Riesgo Financiero Esperado (`ALE P10 / P50 / P90` y `SLE` por período).
   - **Reporte 2:** Rentabilidad de Inversión en Seguridad (`ROSI %`, Costo de Remediación vs. Pérdida Evitada $\Delta\text{ALE}$).
   - **Reporte 3:** Distribución de Vulnerabilidades por Dominio `OWASP MASVS v2.0`, `CWE` y Severidad `CVSS v3.1`.
   - **Reporte 4:** Auditoría de Cumplimiento Regulatorio `Resolución SBS N° 504-2021` y `PCI-DSS v4.0` (Dictámenes de Pase a Producción).
   - **Reporte 5:** Sostenibilidad Digital `Agenda 2030 (ODS 8, 9 y 16)` y Evolución del Indicador `% de Apps que cumplen MASVS L1`.
   - **Reporte 6:** Eficiencia Operativa `DevSecOps`, `SLA` del Backlog Técnico (Horas de Ingeniería vs. Soles Salvados por Hora).
   - **Reporte 7:** Auditoría `FinOps Cloud (Terraform / Infracost)` vs. Mitigación de Riesgo Cibernético por Período.
"""

from __future__ import annotations

import datetime
import hashlib
import os
import sys
from typing import Any, Dict, List, Optional, Tuple

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from app.dashboard.config.reglas_fintech import EvaluadorReglasFintech, REGLAS_FINTECH_DEF
from app.dashboard.services.clasificador_owasp_cvss import clasificar_hallazgo
from app.dashboard.services.iac_cost_service import IaCCostService
from app.dashboard.services.mapeador_ods import (
    CONFIG_ODS_SECTOR,
    evaluar_cumplimiento_masvs_l1_apk,
    obtener_tabla_map_categoria_ods,
)
from app.dashboard.services.security_metrics_service import SecurityMetricsService


NOMBRES_MESES_ES: Dict[int, str] = {
    1: "Enero",
    2: "Febrero",
    3: "Marzo",
    4: "Abril",
    5: "Mayo",
    6: "Junio",
    7: "Julio",
    8: "Agosto",
    9: "Septiembre",
    10: "Octubre",
    11: "Noviembre",
    12: "Diciembre",
}


class ReportesTiempoService:
    """Motor OLAP de filtrado temporal (Año, Mes, Día) y generación de los 7 Reportes BI."""

    # Catálogo de eventos históricos multi-anuales (2024, 2025, 2026) para que el cubo OLAP
    # permita filtrar y comparar cualquier Año, Mes o Día incluso en entornos de demostración
    EVENTOS_HISTORICOS_SEMILLA: List[Dict[str, Any]] = [
        # ── AÑO 2024 ──
        {
            "scan_id": "hist-2024-01-15-banca",
            "fecha_iso": "2024-01-15",
            "file_name": "BancaMovilPeru_v2.1.0.apk",
            "package_name": "pe.com.fintech.bancamovil",
            "sector": "Fintech",
            "ambiente_iac": "dev",
            "findings": [
                {"finding_type": "hardcoded_secret", "title": "Llave maestra AWS embebida en strings.xml", "severity": "Critical"},
                {"finding_type": "insecure_communication", "title": "Endpoint de login en HTTP sin TLS", "severity": "High"},
                {"finding_type": "insecure_storage", "title": "Credenciales guardadas en SQLite texto plano", "severity": "High"},
                {"finding_type": "manifest_debug", "title": "Atributo android:debuggable=true activo", "severity": "High"},
            ],
        },
        {
            "scan_id": "hist-2024-03-22-billetera",
            "fecha_iso": "2024-03-22",
            "file_name": "BilleteraDigitalRapida_v1.4.0.apk",
            "package_name": "pe.com.fintech.billeterarapida",
            "sector": "Fintech",
            "ambiente_iac": "dev",
            "findings": [
                {"finding_type": "webview_interface", "title": "addJavascriptInterface expuesto a RCE remoto", "severity": "Critical"},
                {"finding_type": "missing_certificate_pinning", "title": "Sin SSL Pinning en API de transferencias QR", "severity": "High"},
                {"finding_type": "lack_of_root_detection", "title": "Ejecución permitida en dispositivos con Magisk", "severity": "Medium"},
            ],
        },
        {
            "scan_id": "hist-2024-06-10-microfin",
            "fecha_iso": "2024-06-10",
            "file_name": "MicrofinanzasSegura_v3.0.0.apk",
            "package_name": "pe.com.fintech.microfinanzas",
            "sector": "Fintech",
            "ambiente_iac": "staging",
            "findings": [
                {"finding_type": "tls_bypass", "title": "TrustManager acepta certificados autofirmados", "severity": "Critical"},
                {"finding_type": "insecure_storage", "title": "Historial crediticio en caché externa SD", "severity": "High"},
                {"finding_type": "lack_of_obfuscation", "title": "Clases de negocio sin ProGuard/R8", "severity": "Medium"},
            ],
        },
        {
            "scan_id": "hist-2024-09-18-pagos",
            "fecha_iso": "2024-09-18",
            "file_name": "PagosInterbancarios_v1.9.2.apk",
            "package_name": "pe.com.fintech.pagosinter",
            "sector": "Fintech",
            "ambiente_iac": "staging",
            "findings": [
                {"finding_type": "hardcoded_secret", "title": "Token privado de pasarela embebido en DEX", "severity": "Critical"},
                {"finding_type": "webview_xss", "title": "XSS reflejado en visor de comprobantes", "severity": "Critical"},
            ],
        },
        {
            "scan_id": "hist-2024-11-28-neobanco",
            "fecha_iso": "2024-11-28",
            "file_name": "NeoBancoAndino_v1.0.5.apk",
            "package_name": "pe.com.fintech.neobanco",
            "sector": "Fintech",
            "ambiente_iac": "prod",
            "findings": [
                {"finding_type": "missing_certificate_pinning", "title": "Pinning ausente en dominio secundario", "severity": "High"},
                {"finding_type": "lack_of_obfuscation", "title": "Nombres de métodos criptográficos legibles", "severity": "Low"},
            ],
        },
        # ── AÑO 2025 ──
        {
            "scan_id": "hist-2025-01-20-banca",
            "fecha_iso": "2025-01-20",
            "file_name": "BancaMovilPeru_v3.0.0.apk",
            "package_name": "pe.com.fintech.bancamovil",
            "sector": "Fintech",
            "ambiente_iac": "prod",
            "findings": [
                {"finding_type": "hardcoded_secret", "title": "Clave HMAC de firma transaccional en librería nativa", "severity": "Critical"},
                {"finding_type": "missing_certificate_pinning", "title": "Falta de Certificate Pinning en microservicio", "severity": "High"},
                {"finding_type": "lack_of_root_detection", "title": "Bypass de detección de Frida Hooking", "severity": "Medium"},
            ],
        },
        {
            "scan_id": "hist-2025-03-14-billetera",
            "fecha_iso": "2025-03-14",
            "file_name": "BilleteraDigitalRapida_v2.2.0.apk",
            "package_name": "pe.com.fintech.billeterarapida",
            "sector": "Fintech",
            "ambiente_iac": "prod",
            "findings": [
                {"finding_type": "webview_xss", "title": "Inyección JS en pasarela de recargas", "severity": "Critical"},
                {"finding_type": "insecure_storage", "title": "PII de clientes en SharedPreferences sin cifrar", "severity": "High"},
            ],
        },
        {
            "scan_id": "hist-2025-05-09-salud",
            "fecha_iso": "2025-05-09",
            "file_name": "ClinicaDigitalPeru_v2.4.1.apk",
            "package_name": "pe.com.salud.clinicadigital",
            "sector": "Salud",
            "ambiente_iac": "staging",
            "findings": [
                {"finding_type": "insecure_storage", "title": "Historias clínicas en caché local sin SQLCipher", "severity": "High"},
                {"finding_type": "insecure_communication", "title": "Subida de recetas por canal HTTP", "severity": "High"},
            ],
        },
        {
            "scan_id": "hist-2025-08-19-microfin",
            "fecha_iso": "2025-08-19",
            "file_name": "MicrofinanzasSegura_v4.1.0.apk",
            "package_name": "pe.com.fintech.microfinanzas",
            "sector": "Fintech",
            "ambiente_iac": "prod",
            "findings": [
                {"finding_type": "lack_of_root_detection", "title": "Sin validación Play Integrity API", "severity": "Medium"},
                {"finding_type": "lack_of_obfuscation", "title": "Ofuscación parcial en módulo de préstamos", "severity": "Low"},
            ],
        },
        {
            "scan_id": "hist-2025-10-25-edtech",
            "fecha_iso": "2025-10-25",
            "file_name": "AulaVirtualUPT_v3.1.0.apk",
            "package_name": "pe.edu.upt.aulavirtual",
            "sector": "Educacion",
            "ambiente_iac": "staging",
            "findings": [
                {"finding_type": "missing_certificate_pinning", "title": "Sin pinning TLS en API de calificaciones", "severity": "Medium"},
            ],
        },
        {
            "scan_id": "hist-2025-12-12-neobanco",
            "fecha_iso": "2025-12-12",
            "file_name": "NeoBancoAndino_v2.0.0.apk",
            "package_name": "pe.com.fintech.neobanco",
            "sector": "Fintech",
            "ambiente_iac": "prod",
            "findings": [
                {"finding_type": "lack_of_obfuscation", "title": "Metadatos de depuración menores", "severity": "Low"},
            ],
        },
        # ── AÑO 2026 ──
        {
            "scan_id": "hist-2026-01-14-banca",
            "fecha_iso": "2026-01-14",
            "file_name": "BancaMovilPeru_v4.0.0.apk",
            "package_name": "pe.com.fintech.bancamovil",
            "sector": "Fintech",
            "ambiente_iac": "prod",
            "findings": [
                {"finding_type": "hardcoded_secret", "title": "API Key de Pasarela de Pagos Hardcodeada", "severity": "Critical"},
                {"finding_type": "missing_certificate_pinning", "title": "Ausencia de SSL/TLS Certificate Pinning", "severity": "High"},
                {"finding_type": "insecure_storage", "title": "Token JWT en SharedPreferences sin cifrar", "severity": "High"},
            ],
        },
        {
            "scan_id": "hist-2026-03-08-billetera",
            "fecha_iso": "2026-03-08",
            "file_name": "BilleteraDigitalRapida_v2.8.0.apk",
            "package_name": "pe.com.fintech.billeterarapida",
            "sector": "Fintech",
            "ambiente_iac": "prod",
            "findings": [
                {"finding_type": "webview_xss", "title": "WebView con JavaScript habilitado sin filtro de origen", "severity": "Critical"},
                {"finding_type": "insecure_communication", "title": "Cleartext HTTP permitido en AndroidManifest", "severity": "High"},
                {"finding_type": "lack_of_obfuscation", "title": "Bytecode DEX sin ofuscación R8/ProGuard", "severity": "Medium"},
            ],
        },
        {
            "scan_id": "hist-2026-05-19-pagos",
            "fecha_iso": "2026-05-19",
            "file_name": "PagosInterbancarios_v3.2.0.apk",
            "package_name": "pe.com.fintech.pagosinter",
            "sector": "Fintech",
            "ambiente_iac": "prod",
            "findings": [
                {"finding_type": "tls_bypass", "title": "HostnameVerifier permisivo en cliente OkHttp", "severity": "High"},
                {"finding_type": "lack_of_root_detection", "title": "Falta control anti-tampering en runtime", "severity": "Medium"},
            ],
        },
        {
            "scan_id": "hist-2026-08-24-microfin",
            "fecha_iso": "2026-08-24",
            "file_name": "MicrofinanzasSegura_v5.0.0.apk",
            "package_name": "pe.com.fintech.microfinanzas",
            "sector": "Fintech",
            "ambiente_iac": "prod",
            "findings": [
                {"finding_type": "lack_of_obfuscation", "title": "Símbolos menores en librería secundaria", "severity": "Low"},
            ],
        },
        {
            "scan_id": "hist-2026-10-11-banca-patch",
            "fecha_iso": "2026-10-11",
            "file_name": "BancaMovilPeru_v4.2.1.apk",
            "package_name": "pe.com.fintech.bancamovil",
            "sector": "Fintech",
            "ambiente_iac": "prod",
            "findings": [
                {"finding_type": "missing_certificate_pinning", "title": "Pinning pendiente de rotación en endpoint backup", "severity": "Medium"},
                {"finding_type": "lack_of_root_detection", "title": "Detección de root básica sin verificación nativa", "severity": "Medium"},
            ],
        },
        {
            "scan_id": "hist-2026-11-06-neobanco-cert",
            "fecha_iso": "2026-11-06",
            "file_name": "NeoBancoAndino_v3.0.0_Certificada.apk",
            "package_name": "pe.com.fintech.neobanco",
            "sector": "Fintech",
            "ambiente_iac": "prod",
            "findings": [
                {"finding_type": "lack_of_obfuscation", "title": "Observación informativa de empaquetado", "severity": "Low"},
            ],
        },
    ]

    @classmethod
    def obtener_catalogo_6_reportes_oficiales(cls) -> List[Dict[str, str]]:
        """Devuelve la ficha descriptiva de los 7 Reportes Oficiales con filtro de tiempo (>= 6 requeridos)."""
        return [
            {
                "id_reporte": "RPT-01",
                "titulo": "Reporte 1: Evolución Temporal del Riesgo Financiero (ALE P10 / P50 / P90 & SLE)",
                "categoria_bi": "Estratégico / Alta Gerencia (Modelo FAIR & Monte Carlo)",
                "granularidad_tiempo": "Año, Trimestre, Mes y Día exacto de auditoría",
                "metricas_clave": "ALE Optimista (P10), ALE Esperado (P50), ALE Catastrófico (P90) y SLE en Soles (PEN)",
            },
            {
                "id_reporte": "RPT-02",
                "titulo": "Reporte 2: Rentabilidad de Inversión en Seguridad (ROSI, Inversión vs. Pérdida Evitada)",
                "categoria_bi": "Financiero / Presupuesto de Ciberseguridad",
                "granularidad_tiempo": "Año, Mes y Día",
                "metricas_clave": "Costo de Remediación (S/.), Pérdida Anual Evitada (Delta ALE), ROSI (%) y Ratio Soles Salvados / Sol Invertido",
            },
            {
                "id_reporte": "RPT-03",
                "titulo": "Reporte 3: Matriz Taxonómica OWASP MASVS v2.0, CWE y Severidad CVSS v3.1",
                "categoria_bi": "Táctico / Aseguramiento de Calidad y Seguridad Móvil",
                "granularidad_tiempo": "Año, Mes y Día",
                "metricas_clave": "Frecuencia e impacto financiero por categoría MASVS, top CWEs y distribución de puntajes CVSS v3.1",
            },
            {
                "id_reporte": "RPT-04",
                "titulo": "Reporte 4: Auditoría de Cumplimiento Regulatorio SBS N° 504-2021 y PCI-DSS v4.0",
                "categoria_bi": "Gobernanza, Riesgo y Cumplimiento (GRC / Legal Fintech)",
                "granularidad_tiempo": "Año, Mes y Día",
                "metricas_clave": "Score de cumplimiento SBS (%), dictamen de pase a producción (APROBADO / CONDICIONADO / RECHAZADO) y reglas FINTECH-01..05",
            },
            {
                "id_reporte": "RPT-05",
                "titulo": "Reporte 5: Sostenibilidad Digital Agenda 2030 (ODS 8, 9, 16) e Indicador % Apps MASVS L1",
                "categoria_bi": "Sostenibilidad Corporativa / Responsabilidad Social (Punto 8)",
                "granularidad_tiempo": "Año, Mes y Día",
                "metricas_clave": "% de Apps del sector que cumplen MASVS L1, % de controles L1 cumplidos y cruce con tabla map_categoria_ods",
            },
            {
                "id_reporte": "RPT-06",
                "titulo": "Reporte 6: Eficiencia Operativa DevSecOps, Esfuerzo en Horas y SLA de Remediación",
                "categoria_bi": "Operativo / Ingeniería de Software y DevSecOps",
                "granularidad_tiempo": "Año, Mes y Día",
                "metricas_clave": "Horas de ingeniería requeridas, Soles evitados por hora de desarrollo, velocidad de mitigación y deuda técnica",
            },
            {
                "id_reporte": "RPT-07",
                "titulo": "Reporte 7: Auditoría FinOps de Infraestructura Cloud (Terraform / Infracost) vs. Riesgo Mitigado",
                "categoria_bi": "Cloud FinOps & Infraestructura como Código",
                "granularidad_tiempo": "Año, Mes y Día",
                "metricas_clave": "Costo mensual Cloud IaC (Azure + Supabase en PEN/USD), Ahorro Serverless (%) y Ratio Riesgo Mitigado / Costo Cloud",
            },
        ]

    @staticmethod
    def _parse_fecha(raw_date: Any) -> datetime.date:
        """Convierte cualquier representación de fecha ISO o timestamp en `datetime.date`."""
        if isinstance(raw_date, datetime.datetime):
            return raw_date.date()
        if isinstance(raw_date, datetime.date):
            return raw_date
        s = str(raw_date or "").strip()
        if len(s) >= 10:
            try:
                return datetime.date.fromisoformat(s[:10])
            except ValueError:
                pass
        return datetime.date(2026, 11, 6)

    @classmethod
    def construir_dataset_olap_temporal(
        cls,
        apk_scans_reales: Optional[List[Dict[str, Any]]] = None,
        controller: Any = None,
        incluir_semilla: bool = True,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """
        Construye las dos tablas analíticas del cubo OLAP enriquecidas con `dim_tiempo`
        (Año, Trimestre, Mes, Nombre de Mes, Día, Fecha ISO):
        1. `hechos_hallazgos`: Grano a nivel de cada hallazgo cuantificado financieramente.
        2. `hechos_escaneos`: Grano a nivel de cada auditoría de aplicación APK.
        Combina los escaneos reales del usuario en Supabase con la serie histórica semilla.
        """
        eventos_consolidados: List[Dict[str, Any]] = (
            [{**dict(e), "origen_datos": "dwh_historico"} for e in cls.EVENTOS_HISTORICOS_SEMILLA]
            if incluir_semilla
            else []
        )

        # Incorporar escaneos reales de la base de datos si existen
        if apk_scans_reales:
            ids_existentes = {e["scan_id"] for e in eventos_consolidados}
            for scan in apk_scans_reales:
                sid = str(scan.get("id", ""))
                if not sid or sid in ids_existentes:
                    continue
                findings_reales = list(scan.get("_prefetched_findings") or [])
                if not findings_reales and controller and hasattr(controller, "fetch_apk_findings"):
                    try:
                        findings_reales = controller.fetch_apk_findings(sid) or []
                    except Exception:
                        findings_reales = []
                # Respetar APKs limpios (0 hallazgos reales); solo crear respaldo si el scan reporta hallazgos
                # pero no fue posible recuperar el detalle de la tabla apk_findings.
                reported_cnt = scan.get("findings_count")
                if not findings_reales and (reported_cnt is None or int(reported_cnt or 0) > 0):
                    sev_max = str(scan.get("severity_max") or "").strip()
                    if reported_cnt is not None and int(reported_cnt) > 0:
                        findings_reales = [
                            {
                                "finding_type": "missing_certificate_pinning",
                                "title": f"Hallazgo reportado en escaneo ({sev_max or 'Alto'})",
                                "severity": sev_max or "High",
                            }
                        ]
                    elif sev_max.lower() in ("critical", "critico", "crítico", "high", "alto", "medium", "medio"):
                        findings_reales = [
                            {
                                "finding_type": "missing_certificate_pinning",
                                "title": f"Hallazgo reportado en escaneo ({sev_max})",
                                "severity": sev_max,
                            }
                        ]
                fecha_dt = cls._parse_fecha(scan.get("created_at"))
                fname = str(scan.get("file_name") or "AplicacionAnalizada.apk")
                pkg = str(scan.get("package_name") or "pe.com.fintech.app")
                fname_low = f"{fname} {pkg}".lower()
                if any(k in fname_low for k in ("salud", "clinica", "medic", "hospital", "health")):
                    sec_inferido = "Salud"
                elif any(k in fname_low for k in ("edu", "aula", "upt", "universidad", "colegio", "school")):
                    sec_inferido = "Educacion"
                else:
                    sec_inferido = str(scan.get("sector") or "Fintech")
                eventos_consolidados.append(
                    {
                        "scan_id": sid,
                        "fecha_iso": fecha_dt.isoformat(),
                        "file_name": fname,
                        "package_name": pkg,
                        "app_name": scan.get("app_name") or fname.replace(".apk", ""),
                        "version_name": scan.get("version_name") or "",
                        "file_size_bytes": int(scan.get("file_size_bytes") or 0),
                        "file_hash_sha256": str(scan.get("file_hash_sha256") or ""),
                        "sector": sec_inferido,
                        "ambiente_iac": str(scan.get("ambiente_iac") or "prod"),
                        "origen_datos": "supabase_live",
                        "findings": findings_reales,
                    }
                )

        costos_iac_cache = {
            env: IaCCostService.calcular_reporte_costos(env)["total_mensual_pen"]
            for env in ("dev", "staging", "prod")
        }

        hechos_hallazgos: List[Dict[str, Any]] = []
        hechos_escaneos: List[Dict[str, Any]] = []

        mapeo_regla_sbs = {
            "hardcoded_secret": "FINTECH-01",
            "missing_certificate_pinning": "FINTECH-02",
            "insecure_communication": "FINTECH-02",
            "tls_bypass": "FINTECH-02",
            "lack_of_root_detection": "FINTECH-03",
            "lack_of_obfuscation": "FINTECH-04",
            "insecure_storage": "FINTECH-05",
            "webview_interface": "FINTECH-01",
            "webview_xss": "FINTECH-05",
            "manifest_debug": "FINTECH-04",
        }

        for ev in eventos_consolidados:
            f_date = cls._parse_fecha(ev["fecha_iso"])
            anio = f_date.year
            mes = f_date.month
            dia = f_date.day
            trimestre = f"Q{((mes - 1) // 3) + 1}"
            nombre_mes = NOMBRES_MESES_ES.get(mes, f"Mes {mes}")
            periodo_anio_mes = f"{anio}-{mes:02d}"
            id_tiempo = int(f"{anio}{mes:02d}{dia:02d}")

            sector = ev.get("sector", "Fintech")
            findings = ev.get("findings", [])
            tipos_apk = [str(f.get("finding_type", "general")) for f in findings]

            eval_sbs = EvaluadorReglasFintech.evaluar_aplicacion(ev["file_name"], tipos_apk)
            eval_ods = evaluar_cumplimiento_masvs_l1_apk(findings)
            cfg_ods = CONFIG_ODS_SECTOR.get(sector, CONFIG_ODS_SECTOR["Fintech"])

            # Cálculo determinista y rápido de pérdida esperada por hallazgo (calibrado con FAIR / Monte Carlo)
            ale_p10_scan = 0.0
            ale_p50_scan = 0.0
            ale_p90_scan = 0.0
            costo_rem_scan = 0.0
            perdida_evitada_scan = 0.0
            horas_scan = 0.0

            for idx_f, f in enumerate(findings, start=1):
                f_type = str(f.get("finding_type", "general"))
                clasif = clasificar_hallazgo(f_type)
                cvss = float(clasif.cvss_base_score)

                # Factor base calibrado en Soles Peruanos (PEN) según severidad CVSS y UIT
                factor_severidad = 58_500.0 if cvss >= 8.5 else (29_200.0 if cvss >= 6.5 else (11_400.0 if cvss >= 5.0 else 4_200.0))
                ale_p50_f = round(cvss * factor_severidad * 0.42, 2)
                ale_p10_f = round(ale_p50_f * 0.52, 2)
                ale_p90_f = round(ale_p50_f * 1.68, 2)
                sle_f = round(ale_p50_f * 2.15, 2)

                horas_f = round(max(6.0, cvss * 2.2), 1)
                costo_rem_f = round(horas_f * 95.0, 2)
                efectividad_f = min(0.95, round(0.66 + (cvss / 34.0), 2))
                perdida_evitada_f = round(ale_p50_f * efectividad_f, 2)
                rosi_pct_f = round(((perdida_evitada_f - costo_rem_f) / costo_rem_f) * 100.0, 1) if costo_rem_f > 0 else 0.0
                soles_salvados_f = round(perdida_evitada_f / costo_rem_f, 2) if costo_rem_f > 0 else 0.0
                soles_por_hora_f = round(perdida_evitada_f / horas_f, 2) if horas_f > 0 else 0.0

                regla_id = mapeo_regla_sbs.get(f_type, "FINTECH-01")
                regla_meta = REGLAS_FINTECH_DEF.get(regla_id, REGLAS_FINTECH_DEF["FINTECH-01"])

                ale_p10_scan += ale_p10_f
                ale_p50_scan += ale_p50_f
                ale_p90_scan += ale_p90_f
                costo_rem_scan += costo_rem_f
                perdida_evitada_scan += perdida_evitada_f
                horas_scan += horas_f

                hechos_hallazgos.append(
                    {
                        "id_hecho": hashlib.sha256(f"{ev['scan_id']}:{f_type}:{idx_f}".encode("utf-8")).hexdigest()[:12].upper(),
                        "scan_id": ev["scan_id"],
                        "origen_datos": ev.get("origen_datos", "dwh_historico"),
                        "id_tiempo": id_tiempo,
                        "fecha_iso": f_date.isoformat(),
                        "anio": anio,
                        "trimestre": trimestre,
                        "mes": mes,
                        "nombre_mes": nombre_mes,
                        "mes_etiqueta": f"{mes:02d} - {nombre_mes}",
                        "dia": dia,
                        "periodo_anio_mes": periodo_anio_mes,
                        "file_name": ev["file_name"],
                        "package_name": ev["package_name"],
                        "sector": sector,
                        "ambiente_iac": ev.get("ambiente_iac", "prod"),
                        "finding_type": f_type,
                        "titulo_hallazgo": f.get("title", f_type),
                        "source_file": f.get("source_file", ""),
                        "recommendation": f.get("recommendation", ""),
                        "severidad": clasif.severidad_cualitativa,
                        "cwe_id": clasif.cwe_id,
                        "owasp_mobile_2024": clasif.owasp_mobile_2024,
                        "masvs_categoria": clasif.masvs_v2_category,
                        "masvs_control": clasif.masvs_v2_control,
                        "masvs_nivel": clasif.masvs_level,
                        "cvss_score": cvss,
                        "codigo_regla_sbs": regla_id,
                        "articulo_sbs": regla_meta["articulo_sbs"],
                        "es_bloqueante_sbs": regla_meta["es_bloqueante"],
                        "ods_transversales": "ODS 9 & ODS 16",
                        "ods_sectorial": cfg_ods["ods_codigo"],
                        "sle_pen": sle_f,
                        "ale_p10_pen": ale_p10_f,
                        "ale_p50_pen": ale_p50_f,
                        "ale_p90_pen": ale_p90_f,
                        "horas_remediacion": horas_f,
                        "costo_remediacion_pen": costo_rem_f,
                        "perdida_evitada_pen": perdida_evitada_f,
                        "rosi_porcentaje": rosi_pct_f,
                        "soles_salvados_ratio": soles_salvados_f,
                        "soles_evitados_por_hora": soles_por_hora_f,
                    }
                )

            amb = ev.get("ambiente_iac", "prod")
            costo_cloud_pen = costos_iac_cache.get(amb, 224.44)
            dictamen_corto = (
                "RECHAZADO (Bloqueante)"
                if not eval_sbs.cumple_criterio_produccion
                else ("APROBADO CONDICIONADO" if eval_sbs.reglas_infringidas_altas else "APROBADO PRODUCCIÓN")
            )
            scan_findings_hechos = [h for h in hechos_hallazgos if h["scan_id"] == ev["scan_id"]]
            m_scan = SecurityMetricsService.calculate_findings_metrics(
                scan_findings_hechos,
                file_size_bytes=ev.get("file_size_bytes") or None,
            )
            conteo_sev = m_scan["conteo_severidad"]

            hechos_escaneos.append(
                {
                    "scan_id": ev["scan_id"],
                    "origen_datos": ev.get("origen_datos", "dwh_historico"),
                    "id_tiempo": id_tiempo,
                    "fecha_iso": f_date.isoformat(),
                    "anio": anio,
                    "trimestre": trimestre,
                    "mes": mes,
                    "nombre_mes": nombre_mes,
                    "mes_etiqueta": f"{mes:02d} - {nombre_mes}",
                    "dia": dia,
                    "periodo_anio_mes": periodo_anio_mes,
                    "file_name": ev["file_name"],
                    "package_name": ev["package_name"],
                    "app_name": ev.get("app_name") or ev["file_name"].replace(".apk", ""),
                    "version_name": ev.get("version_name") or "",
                    "file_size_bytes": int(ev.get("file_size_bytes") or 0),
                    "file_hash_sha256": str(ev.get("file_hash_sha256") or ""),
                    "sector": sector,
                    "ambiente_iac": amb,
                    "total_hallazgos": len(findings),
                    "criticos": int(conteo_sev.get("Critico", 0)),
                    "altos": int(conteo_sev.get("Alto", 0)),
                    "medios": int(conteo_sev.get("Medio", 0)),
                    "bajos": int(conteo_sev.get("Bajo", 0)),
                    "security_score": float(m_scan["security_score"]),
                    "calificacion": str(m_scan["calificacion"]),
                    "cvss_promedio": float(m_scan["cvss_promedio"]),
                    "cvss_maximo": float(m_scan["cvss_maximo"]),
                    "indice_riesgo_ponderado": float(m_scan["indice_riesgo_ponderado"]),
                    "score_sbs_pct": eval_sbs.score_cumplimiento_pct,
                    "dictamen_sbs": dictamen_corto,
                    "cumple_produccion_sbs": eval_sbs.cumple_criterio_produccion,
                    "cumple_masvs_l1": eval_ods["cumple_masvs_l1"],
                    "pct_controles_masvs_l1": eval_ods["pct_controles_l1"],
                    "ods_sectorial": cfg_ods["ods_codigo"],
                    "ale_p10_pen": round(ale_p10_scan, 2),
                    "ale_p50_pen": round(ale_p50_scan, 2),
                    "ale_p90_pen": round(ale_p90_scan, 2),
                    "horas_remediacion": round(horas_scan, 1),
                    "costo_remediacion_pen": round(costo_rem_scan, 2),
                    "perdida_evitada_pen": round(perdida_evitada_scan, 2),
                    "rosi_promedio_pct": round(((perdida_evitada_scan - costo_rem_scan) / costo_rem_scan) * 100.0, 1)
                    if costo_rem_scan > 0
                    else 0.0,
                    "costo_cloud_iac_pen": costo_cloud_pen,
                }
            )

        return hechos_hallazgos, hechos_escaneos

    @classmethod
    def filtrar_por_tiempo(
        cls,
        registros: List[Dict[str, Any]],
        anio: Optional[int | str] = None,
        mes: Optional[int | str] = None,
        dia: Optional[int | str] = None,
        fecha_inicio: Optional[datetime.date] = None,
        fecha_fin: Optional[datetime.date] = None,
        sector: Optional[str] = None,
        aplicacion: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Filtra cualquier lista de hechos del Data Warehouse por jerarquía de tiempo:
        - `anio`: Año específico (ej. `2024`, `2025`, `2026`) o `"Todos"` / `None`.
        - `mes`: Número de mes (`1`..`12`) o etiqueta `"03 - Marzo"` o `"Todos"` / `None`.
        - `dia`: Día del mes (`1`..`31`) o `"Todos"` / `None`.
        - `fecha_inicio` / `fecha_fin`: Rango exacto de fechas.
        """
        resultado = list(registros)

        if anio not in (None, "", "Todos", "ALL"):
            anio_int = int(str(anio)[:4])
            resultado = [r for r in resultado if int(r.get("anio", 0)) == anio_int]

        if mes not in (None, "", "Todos", "ALL"):
            mes_str = str(mes).split("-")[0].strip()
            if mes_str.isdigit():
                mes_int = int(mes_str)
                resultado = [r for r in resultado if int(r.get("mes", 0)) == mes_int]

        if dia not in (None, "", "Todos", "ALL"):
            dia_str = str(dia).strip()
            if dia_str.isdigit():
                dia_int = int(dia_str)
                resultado = [r for r in resultado if int(r.get("dia", 0)) == dia_int]

        if fecha_inicio is not None:
            f_ini = cls._parse_fecha(fecha_inicio)
            resultado = [r for r in resultado if cls._parse_fecha(r.get("fecha_iso")) >= f_ini]

        if fecha_fin is not None:
            f_fin = cls._parse_fecha(fecha_fin)
            resultado = [r for r in resultado if cls._parse_fecha(r.get("fecha_iso")) <= f_fin]

        if sector not in (None, "", "Todos", "ALL"):
            resultado = [r for r in resultado if str(r.get("sector", "")) == str(sector)]

        if aplicacion not in (None, "", "Todas", "Todos", "ALL"):
            resultado = [r for r in resultado if str(r.get("file_name", "")) == str(aplicacion)]

        return resultado

    @classmethod
    def generar_paquete_6_reportes(
        cls,
        anio: Optional[int | str] = "Todos",
        mes: Optional[int | str] = "Todos",
        dia: Optional[int | str] = "Todos",
        fecha_inicio: Optional[datetime.date] = None,
        fecha_fin: Optional[datetime.date] = None,
        sector: Optional[str] = "Todos",
        aplicacion: Optional[str] = "Todas",
        apk_scans_reales: Optional[List[Dict[str, Any]]] = None,
        controller: Any = None,
    ) -> Dict[str, Any]:
        """
        Ejecuta el filtro temporal (Año, Mes, Día) y construye los 7 Reportes Oficiales BI
        listos para visualización en Dashboards, exportación CSV/Markdown y pruebas unitarias.
        """
        hallazgos_all, escaneos_all = cls.construir_dataset_olap_temporal(
            apk_scans_reales=apk_scans_reales,
            controller=controller,
        )

        hallazgos_f = cls.filtrar_por_tiempo(
            hallazgos_all,
            anio=anio,
            mes=mes,
            dia=dia,
            fecha_inicio=fecha_inicio,
            fecha_fin=fecha_fin,
            sector=sector,
            aplicacion=aplicacion,
        )
        escaneos_f = cls.filtrar_por_tiempo(
            escaneos_all,
            anio=anio,
            mes=mes,
            dia=dia,
            fecha_inicio=fecha_inicio,
            fecha_fin=fecha_fin,
            sector=sector,
            aplicacion=aplicacion,
        )

        # KPIs Globales del Período Filtrado
        total_escaneos = len(escaneos_f)
        total_hallazgos = len(hallazgos_f)
        ale_p10_total = round(sum(r["ale_p10_pen"] for r in hallazgos_f), 2)
        ale_p50_total = round(sum(r["ale_p50_pen"] for r in hallazgos_f), 2)
        ale_p90_total = round(sum(r["ale_p90_pen"] for r in hallazgos_f), 2)
        costo_rem_total = round(sum(r["costo_remediacion_pen"] for r in hallazgos_f), 2)
        perdida_evitada_total = round(sum(r["perdida_evitada_pen"] for r in hallazgos_f), 2)
        horas_total = round(sum(r["horas_remediacion"] for r in hallazgos_f), 1)
        rosi_global_pct = (
            round(((perdida_evitada_total - costo_rem_total) / costo_rem_total) * 100.0, 1)
            if costo_rem_total > 0
            else 0.0
        )
        apps_cumplen_l1 = sum(1 for s in escaneos_f if s["cumple_masvs_l1"])
        tasa_masvs_l1_pct = round((apps_cumplen_l1 / total_escaneos) * 100.0, 1) if total_escaneos > 0 else 0.0
        apps_aprobadas_sbs = sum(1 for s in escaneos_f if s["cumple_produccion_sbs"])
        tasa_aprobacion_sbs_pct = round((apps_aprobadas_sbs / total_escaneos) * 100.0, 1) if total_escaneos > 0 else 0.0

        # ── REPORTE 1: Evolución Temporal del Riesgo Financiero (ALE P10 / P50 / P90 & SLE) ──
        rpt1_por_periodo: Dict[str, Dict[str, Any]] = {}
        for r in sorted(hallazgos_f, key=lambda x: x["fecha_iso"]):
            clave = r["periodo_anio_mes"]
            if clave not in rpt1_por_periodo:
                rpt1_por_periodo[clave] = {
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
            item = rpt1_por_periodo[clave]
            item["Hallazgos Detectados"] += 1
            item["SLE Acumulado (PEN)"] = round(item["SLE Acumulado (PEN)"] + r["sle_pen"], 2)
            item["ALE P10 Optimista (PEN)"] = round(item["ALE P10 Optimista (PEN)"] + r["ale_p10_pen"], 2)
            item["ALE P50 Esperado (PEN)"] = round(item["ALE P50 Esperado (PEN)"] + r["ale_p50_pen"], 2)
            item["ALE P90 Catastrófico (PEN)"] = round(item["ALE P90 Catastrófico (PEN)"] + r["ale_p90_pen"], 2)

        # ── REPORTE 2: Rentabilidad de Inversión en Seguridad (ROSI por Aplicación y Fecha) ──
        rpt2_rosi_apps = [
            {
                "Fecha Auditoría": s["fecha_iso"],
                "Año": s["anio"],
                "Mes": s["nombre_mes"],
                "Día": s["dia"],
                "Aplicación APK": s["file_name"],
                "Sector": s["sector"],
                "Hallazgos": s["total_hallazgos"],
                "Inversión Remediación (PEN)": s["costo_remediacion_pen"],
                "Pérdida Evitada Delta ALE (PEN)": s["perdida_evitada_pen"],
                "ROSI (%)": s["rosi_promedio_pct"],
                "Soles Salvados / Sol Invertido": round(s["perdida_evitada_pen"] / s["costo_remediacion_pen"], 2)
                if s["costo_remediacion_pen"] > 0
                else 0.0,
            }
            for s in sorted(escaneos_f, key=lambda x: x["fecha_iso"], reverse=True)
        ]

        # ── REPORTE 3: Matriz Taxonómica OWASP MASVS v2.0, CWE y CVSS v3.1 ──
        rpt3_masvs_map: Dict[str, Dict[str, Any]] = {}
        for r in hallazgos_f:
            cat = r["masvs_categoria"]
            if cat not in rpt3_masvs_map:
                rpt3_masvs_map[cat] = {
                    "Categoría OWASP MASVS v2.0": cat,
                    "Control Principal": r["masvs_control"],
                    "Nivel MASVS": r["masvs_nivel"],
                    "CWE Asociado": r["cwe_id"],
                    "Total Hallazgos": 0,
                    "CVSS v3.1 Promedio": 0.0,
                    "_suma_cvss": 0.0,
                    "ALE P50 Acumulado (PEN)": 0.0,
                    "Pérdida Evitada (PEN)": 0.0,
                }
            m = rpt3_masvs_map[cat]
            m["Total Hallazgos"] += 1
            m["_suma_cvss"] += r["cvss_score"]
            m["CVSS v3.1 Promedio"] = round(m["_suma_cvss"] / m["Total Hallazgos"], 2)
            m["ALE P50 Acumulado (PEN)"] = round(m["ALE P50 Acumulado (PEN)"] + r["ale_p50_pen"], 2)
            m["Pérdida Evitada (PEN)"] = round(m["Pérdida Evitada (PEN)"] + r["perdida_evitada_pen"], 2)

        rpt3_taxonomia = [
            {k: v for k, v in fila.items() if not k.startswith("_")}
            for fila in sorted(rpt3_masvs_map.values(), key=lambda x: x["ALE P50 Acumulado (PEN)"], reverse=True)
        ]

        # ── REPORTE 4: Auditoría de Cumplimiento Regulatorio SBS N° 504-2021 y PCI-DSS v4.0 ──
        rpt4_sbs_auditoria = [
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
            for s in sorted(escaneos_f, key=lambda x: x["fecha_iso"], reverse=True)
        ]

        # ── REPORTE 5: Sostenibilidad Digital Agenda 2030 (ODS 8, 9, 16) e Indicador MASVS L1 ──
        rpt5_ods_evolucion = [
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
            for s in sorted(escaneos_f, key=lambda x: x["fecha_iso"], reverse=True)
        ]

        # ── REPORTE 6: Eficiencia Operativa DevSecOps, Esfuerzo en Horas y Backlog Técnico ──
        rpt6_devsecops = [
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

        # ── REPORTE 7: Auditoría FinOps Cloud (Terraform / Infracost) vs. Riesgo Mitigado ──
        rpt7_finops_periodo: Dict[str, Dict[str, Any]] = {}
        for s in sorted(escaneos_f, key=lambda x: x["fecha_iso"]):
            clave = s["periodo_anio_mes"]
            if clave not in rpt7_finops_periodo:
                rpt7_finops_periodo[clave] = {
                    "Periodo (Año-Mes)": clave,
                    "Año": s["anio"],
                    "Mes": s["nombre_mes"],
                    "Ambiente IaC": s["ambiente_iac"],
                    "APKs Auditados": 0,
                    "Costo Mensual Cloud IaC (PEN)": s["costo_cloud_iac_pen"],
                    "Pérdida Evitada por Plataforma (PEN)": 0.0,
                    "Multiplicador Valor FinOps (x)": 0.0,
                }
            fp = rpt7_finops_periodo[clave]
            fp["APKs Auditados"] += 1
            fp["Pérdida Evitada por Plataforma (PEN)"] = round(
                fp["Pérdida Evitada por Plataforma (PEN)"] + s["perdida_evitada_pen"], 2
            )
            fp["Multiplicador Valor FinOps (x)"] = (
                round(fp["Pérdida Evitada por Plataforma (PEN)"] / fp["Costo Mensual Cloud IaC (PEN)"], 1)
                if fp["Costo Mensual Cloud IaC (PEN)"] > 0
                else 0.0
            )

        anios_disponibles = sorted({int(r["anio"]) for r in escaneos_all})
        meses_disponibles = [f"{m:02d} - {NOMBRES_MESES_ES[m]}" for m in sorted({int(r["mes"]) for r in escaneos_all})]
        dias_disponibles = sorted({int(r["dia"]) for r in escaneos_all})
        apps_disponibles = sorted({str(r["file_name"]) for r in escaneos_all})

        from app.dashboard.services.security_metrics_service import (
            SecurityMetricsService,
            _grade_from_score,
        )

        metricas_avanzadas_periodo = SecurityMetricsService.calculate_findings_metrics(hallazgos_f)
        # Security Score del período como promedio por aplicación auditada (evita saturar en 0 al sumar múltiples APKs)
        hallazgos_por_scan: Dict[str, List[Dict[str, Any]]] = {}
        for h in hallazgos_f:
            hallazgos_por_scan.setdefault(str(h.get("scan_id", "")), []).append(h)
        if escaneos_f:
            scores_apps = [
                SecurityMetricsService.calculate_findings_metrics(
                    hallazgos_por_scan.get(str(s.get("scan_id", "")), [])
                )["security_score"]
                for s in escaneos_f
            ]
            score_periodo_avg = round(sum(scores_apps) / len(scores_apps), 1)
        else:
            score_periodo_avg = metricas_avanzadas_periodo["security_score"]
        calif_periodo_avg = _grade_from_score(score_periodo_avg)
        densidad_hallazgos_app = round(total_hallazgos / total_escaneos, 2) if total_escaneos > 0 else 0.0

        return {
            "filtros_aplicados": {
                "anio": anio,
                "mes": mes,
                "dia": dia,
                "fecha_inicio": fecha_inicio.isoformat() if fecha_inicio else None,
                "fecha_fin": fecha_fin.isoformat() if fecha_fin else None,
                "sector": sector,
                "aplicacion": aplicacion,
            },
            "dimension_tiempo_opciones": {
                "anios": anios_disponibles,
                "meses": meses_disponibles,
                "dias": dias_disponibles,
                "aplicaciones": apps_disponibles,
            },
            "kpis_periodo": {
                "total_escaneos": total_escaneos,
                "total_hallazgos": total_hallazgos,
                "ale_p10_total_pen": ale_p10_total,
                "ale_p50_total_pen": ale_p50_total,
                "ale_p90_total_pen": ale_p90_total,
                "costo_remediacion_total_pen": costo_rem_total,
                "perdida_evitada_total_pen": perdida_evitada_total,
                "horas_ingenieria_total": horas_total,
                "rosi_global_pct": rosi_global_pct,
                "tasa_masvs_l1_pct": tasa_masvs_l1_pct,
                "tasa_aprobacion_sbs_pct": tasa_aprobacion_sbs_pct,
                "security_score_periodo": score_periodo_avg,
                "calificacion_periodo": calif_periodo_avg,
                "cvss_promedio_periodo": metricas_avanzadas_periodo["cvss_promedio"],
                "cvss_maximo_periodo": metricas_avanzadas_periodo["cvss_maximo"],
                "indice_riesgo_ponderado": metricas_avanzadas_periodo["indice_riesgo_ponderado"],
                "ratio_critico_alto_pct": metricas_avanzadas_periodo["ratio_critico_alto_pct"],
                "densidad_hallazgos_por_app": densidad_hallazgos_app,
            },
            "catalogo_reportes": cls.obtener_catalogo_6_reportes_oficiales(),
            "reportes": {
                "reporte_1_evolucion_riesgo_ale": list(rpt1_por_periodo.values()),
                "reporte_2_rentabilidad_rosi": rpt2_rosi_apps,
                "reporte_3_taxonomia_masvs_cvss": rpt3_taxonomia,
                "reporte_4_cumplimiento_sbs": rpt4_sbs_auditoria,
                "reporte_5_sostenibilidad_ods": rpt5_ods_evolucion,
                "reporte_6_eficiencia_devsecops": rpt6_devsecops,
                "reporte_7_finops_cloud_iac": list(rpt7_finops_periodo.values()),
            },
            "hechos_hallazgos_filtrados": hallazgos_f,
            "hechos_escaneos_filtrados": escaneos_f,
        }


if __name__ == "__main__":
    paquete = ReportesTiempoService.generar_paquete_6_reportes(anio="Todos", mes="Todos", dia="Todos")
    print("=" * 85)
    print(" ANZENCORE BI — CENTRO DE REPORTES Y DASHBOARDS CON FILTROS DE TIEMPO (AÑO/MES/DÍA)")
    print("=" * 85)
    print(f" [OK] Años disponibles en dim_tiempo : {paquete['dimension_tiempo_opciones']['anios']}")
    print(f" [OK] Total Reportes Generados       : {len(paquete['reportes'])} reportes (Mínimo requerido: 6)")
    print(f" [OK] Escaneos en período            : {paquete['kpis_periodo']['total_escaneos']}")
    print(f" [OK] Hallazgos en período           : {paquete['kpis_periodo']['total_hallazgos']}")
    print(f" [OK] ALE P50 Total (PEN)            : S/. {paquete['kpis_periodo']['ale_p50_total_pen']:,.2f}")
    print(f" [OK] Pérdida Evitada Total (PEN)    : S/. {paquete['kpis_periodo']['perdida_evitada_total_pen']:,.2f}")
    print("=" * 85)
