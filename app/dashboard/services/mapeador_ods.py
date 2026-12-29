"""
Módulo del Punto 8 (ODS - Objetivos de Desarrollo Sostenible) para AnzenCore.

Implementa:
[A] Tabla `map_categoria_ods`:
    - Mapeo transversal hacia ODS 9 (Industria, Innovación e Infraestructura) y ODS 16 (Paz, Justicia e Instituciones Sólidas).
    - Mapeo sectorial dinámico:
        * Sector Fintech / Banca Móvil -> ODS 8 (Trabajo Decente y Crecimiento Económico - Meta 8.10)
        * Sector Salud / mHealth       -> ODS 3 (Salud y Bienestar - Meta 3.8)
        * Sector Educación / EdTech    -> ODS 4 (Educación de Calidad - Meta 4.3 / 4.4)

[B] Indicador Propio de Sostenibilidad Digital:
    - "% de apps del sector que cumplen OWASP MASVS L1" (Tasa de Cumplimiento Base de Seguridad Móvil Sectorial).
    - "% de controles MASVS L1 cumplidos por la APK evaluada".
"""

from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass
class RegistroMapCategoriaODS:
    id_mapeo: str
    categoria_masvs: str
    control_masvs: str
    nivel_masvs: str
    tipos_hallazgo_asociados: List[str]
    sector: str
    ods_transversales: str
    metas_transversales: str
    ods_sectorial: str
    meta_sectorial: str
    peso_sostenibilidad: float
    justificacion_aporte: str


# Definición de los ODS Sectoriales según giro de negocio (Regla 8.A)
CONFIG_ODS_SECTOR: Dict[str, Dict[str, str]] = {
    "Fintech": {
        "ods_codigo": "ODS 8",
        "ods_nombre": "ODS 8: Trabajo Decente y Crecimiento Económico",
        "meta_onu": "Meta 8.10: Fortalecer la capacidad de las instituciones financieras nacionales para fomentar y ampliar el acceso a servicios bancarios, financieros y de seguros seguros para todos.",
        "icono": "🏦",
        "enfoque": "Inclusión financiera segura, protección del ahorro digital y continuidad de pagos móviles.",
    },
    "Salud": {
        "ods_codigo": "ODS 3",
        "ods_nombre": "ODS 3: Salud y Bienestar",
        "meta_onu": "Meta 3.8: Lograr la cobertura sanitaria universal y proteger la confidencialidad e integridad de las historias clínicas electrónicas y servicios de telemedicina.",
        "icono": "🏥",
        "enfoque": "Protección de datos clínicos sensibles (Ley N° 29733 / HIPAA) y disponibilidad de plataformas mHealth.",
    },
    "Educacion": {
        "ods_codigo": "ODS 4",
        "ods_nombre": "ODS 4: Educación de Calidad",
        "meta_onu": "Meta 4.3 y 4.4: Asegurar el acceso igualitario a entornos de aprendizaje digital seguros, protegiendo la identidad y privacidad de estudiantes y docentes.",
        "icono": "🎓",
        "enfoque": "Continuidad de plataformas educativas móviles y protección de datos de menores y registros académicos.",
    },
}


# Controles oficiales OWASP MASVS v2.0 que componen la línea base MASVS-L1 y MASVS-L2/R
CATALOGO_BASE_MASVS_ODS: List[Dict[str, Any]] = [
    {
        "id_base": "MAP-ODS-01",
        "categoria_masvs": "MASVS-STORAGE",
        "control_masvs": "MASVS-STORAGE-1 / STORAGE-2 (Almacenamiento Seguro y Exclusión de Backups)",
        "nivel_masvs": "L1",
        "tipos_hallazgo": ["insecure_storage", "manifest_backup", "sqli_android", "sensitive_file"],
        "ods_transversales": "ODS 9 & ODS 16",
        "metas_transversales": "Meta 9.1 (Infraestructura fiable) | Meta 16.10 (Protección de datos y libertades)",
        "peso_sostenibilidad": 20.0,
        "justificacion_fintech": "Previene el robo de credenciales financieras locales y bases SQLite en billeteras móviles (ODS 8 - Meta 8.10).",
        "justificacion_salud": "Garantiza el cifrado local de diagnósticos y recetas médicas en dispositivos de pacientes (ODS 3 - Meta 3.8).",
        "justificacion_educacion": "Protege los datos personales y académicos almacenados en apps estudiantiles (ODS 4 - Meta 4.3).",
    },
    {
        "id_base": "MAP-ODS-02",
        "categoria_masvs": "MASVS-CRYPTO",
        "control_masvs": "MASVS-CRYPTO-1 / CRYPTO-2 (Criptografía Moderna y Generación Segura de Llaves)",
        "nivel_masvs": "L1",
        "tipos_hallazgo": ["weak_cryptography", "crypto_weak", "random_weak"],
        "ods_transversales": "ODS 9 & ODS 16",
        "metas_transversales": "Meta 9.c (Tecnologías TIC seguras) | Meta 16.5 (Reducción de fraude y corrupción)",
        "peso_sostenibilidad": 18.0,
        "justificacion_fintech": "Asegura la integridad criptográfica de firmas transaccionales y tokens bancarios (ODS 8 - Meta 8.10).",
        "justificacion_salud": "Resguarda la confidencialidad criptográfica de teleconsultas y expedientes médicos (ODS 3 - Meta 3.8).",
        "justificacion_educacion": "Evita la falsificación de certificados digitales y evaluaciones en línea (ODS 4 - Meta 4.4).",
    },
    {
        "id_base": "MAP-ODS-03",
        "categoria_masvs": "MASVS-AUTH",
        "control_masvs": "MASVS-AUTH-1 (Gestión Segura de Credenciales y Secretos)",
        "nivel_masvs": "L1",
        "tipos_hallazgo": ["hardcoded_secret"],
        "ods_transversales": "ODS 9 & ODS 16",
        "metas_transversales": "Meta 9.1 (Resiliencia de infraestructura cloud) | Meta 16.6 (Instituciones eficaces y transparentes)",
        "peso_sostenibilidad": 22.0,
        "justificacion_fintech": "Impide el compromiso masivo de pasarelas de pago y APIs core bancarias por llaves embebidas (ODS 8 - Meta 8.10).",
        "justificacion_salud": "Evita el acceso no autorizado a servidores hospitalarios mediante llaves expuestas en el APK (ODS 3 - Meta 3.8).",
        "justificacion_educacion": "Previene la toma de control de plataformas LMS e infraestructura universitaria (ODS 4 - Meta 4.3).",
    },
    {
        "id_base": "MAP-ODS-04",
        "categoria_masvs": "MASVS-NETWORK",
        "control_masvs": "MASVS-NETWORK-1 (Canales Cifrados TLS y Prohibición de Tráfico en Texto Claro)",
        "nivel_masvs": "L1",
        "tipos_hallazgo": ["insecure_communication", "manifest_cleartext", "tls_bypass"],
        "ods_transversales": "ODS 9 & ODS 16",
        "metas_transversales": "Meta 9.c (Conectividad segura universal) | Meta 16.10 (Tránsito seguro de información)",
        "peso_sostenibilidad": 18.0,
        "justificacion_fintech": "Protege las transferencias interbancarias y pagos QR frente a intercepción en redes públicas (ODS 8 - Meta 8.10).",
        "justificacion_salud": "Asegura la transmisión cifrada de signos vitales y monitoreo remoto de pacientes (ODS 3 - Meta 3.8).",
        "justificacion_educacion": "Garantiza sesiones seguras de educación a distancia en redes domésticas o públicas (ODS 4 - Meta 4.3).",
    },
    {
        "id_base": "MAP-ODS-05",
        "categoria_masvs": "MASVS-PLATFORM",
        "control_masvs": "MASVS-PLATFORM-1 / PLATFORM-2 (Permisos Mínimos, Componentes y WebViews Seguros)",
        "nivel_masvs": "L1",
        "tipos_hallazgo": ["manifest_misconfiguration", "manifest_exported", "permission", "webview_xss", "webview_interface"],
        "ods_transversales": "ODS 9 & ODS 16",
        "metas_transversales": "Meta 9.4 (Modernización tecnológica) | Meta 16.6 (Protección al ciudadano frente al abuso digital)",
        "peso_sostenibilidad": 12.0,
        "justificacion_fintech": "Bloquea la inyección de código en pasarelas WebView y el secuestro de sesiones financieras (ODS 8 - Meta 8.10).",
        "justificacion_salud": "Evita que otras apps maliciosas accedan a sensores biométricos o notificaciones médicas (ODS 3 - Meta 3.8).",
        "justificacion_educacion": "Limita los permisos excesivos protegiendo la privacidad de los estudiantes (ODS 4 - Meta 4.3).",
    },
    {
        "id_base": "MAP-ODS-06",
        "categoria_masvs": "MASVS-CODE",
        "control_masvs": "MASVS-CODE-4 (Desactivación de Depuración en Producción)",
        "nivel_masvs": "L1",
        "tipos_hallazgo": ["manifest_debug"],
        "ods_transversales": "ODS 9 & ODS 16",
        "metas_transversales": "Meta 9.1 (Calidad de ingeniería de software) | Meta 16.5 (Integridad operativa)",
        "peso_sostenibilidad": 10.0,
        "justificacion_fintech": "Evita la manipulación en caliente de saldos y variables de memoria en apps bancarias (ODS 8 - Meta 8.10).",
        "justificacion_salud": "Impide alterar parámetros de dosificación o alertas médicas en tiempo de ejecución (ODS 3 - Meta 3.8).",
        "justificacion_educacion": "Previene la alteración local de calificaciones o validaciones en clientes móviles (ODS 4 - Meta 4.4).",
    },
    {
        "id_base": "MAP-ODS-07",
        "categoria_masvs": "MASVS-NETWORK / RESILIENCE",
        "control_masvs": "MASVS-NETWORK-2 / RESILIENCE-1 / CODE-2 (Pinning TLS, Anti-Root y Ofuscación)",
        "nivel_masvs": "L2 / MASVS-R",
        "tipos_hallazgo": ["missing_certificate_pinning", "lack_of_root_detection", "lack_of_obfuscation", "native_code", "dex"],
        "ods_transversales": "ODS 9 & ODS 16",
        "metas_transversales": "Meta 9.1 (Infraestructura crítica de alta resiliencia) | Meta 16.4 (Lucha contra el crimen organizado cibernético)",
        "peso_sostenibilidad": 15.0,
        "justificacion_fintech": "Defensa en profundidad contra troyanos bancarios, ingeniería inversa y fraude sistémico (ODS 8 - Meta 8.10).",
        "justificacion_salud": "Blinda dispositivos médicos conectados e propiedad intelectual biotecnológica (ODS 3 - Meta 3.8).",
        "justificacion_educacion": "Protege la propiedad intelectual de contenidos educativos y evita piratería (ODS 4 - Meta 4.4).",
    },
]


def obtener_tabla_map_categoria_ods(sector: str = "Fintech") -> List[Dict[str, Any]]:
    """
    Construye las filas de la tabla `map_categoria_ods` según el sector seleccionado:
    - Transversal siempre: ODS 9 y ODS 16.
    - Sectorial dinámico: ODS 8 (Fintech), ODS 3 (Salud) u ODS 4 (Educacion).
    """
    sector_key = sector if sector in CONFIG_ODS_SECTOR else "Fintech"
    cfg = CONFIG_ODS_SECTOR[sector_key]

    campo_justificacion = {
        "Fintech": "justificacion_fintech",
        "Salud": "justificacion_salud",
        "Educacion": "justificacion_educacion",
    }[sector_key]

    filas = []
    for item in CATALOGO_BASE_MASVS_ODS:
        filas.append({
            "id_mapeo": f"{item['id_base']}-{sector_key[:3].upper()}",
            "categoria_masvs": item["categoria_masvs"],
            "control_masvs": item["control_masvs"],
            "nivel_masvs": item["nivel_masvs"],
            "sector": sector_key,
            "ods_primario": "ODS 9: Industria, Innovación e Infraestructura",
            "ods_secundario": "ODS 16: Paz, Justicia e Instituciones Sólidas",
            "ods_sectorial": cfg["ods_nombre"],
            "meta_sectorial": cfg["meta_onu"],
            "tipos_hallazgo": item["tipos_hallazgo"],
            "peso_sostenibilidad": item["peso_sostenibilidad"],
            "justificacion_aporte": item[campo_justificacion],
        })
    return filas


def evaluar_cumplimiento_masvs_l1_apk(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Evalúa si un conjunto de hallazgos de un APK cumple con el estándar OWASP MASVS Nivel 1 (L1).
    Un control L1 se da por incumplido si presenta algún hallazgo de severidad Crítica, Alta o Media
    perteneciente a dicho control.
    """
    controles_l1 = [c for c in CATALOGO_BASE_MASVS_ODS if c["nivel_masvs"] == "L1"]
    total_controles_l1 = len(controles_l1)

    hallazgos_relevantes = set()
    hallazgos_bloqueantes = 0

    for f in findings or []:
        f_type = str(f.get("finding_type", "")).lower().strip()
        f_sev = str(f.get("severity", "info")).lower().strip()
        if any(k in f_sev for k in ["crit", "crítica", "alt", "high", "alta", "med", "media"]):
            hallazgos_relevantes.add(f_type)
        if any(k in f_sev for k in ["crit", "crítica", "alt", "high", "alta"]):
            hallazgos_bloqueantes += 1

    controles_cumplidos = 0
    detalle_controles = []

    for ctrl in controles_l1:
        afectados = [t for t in ctrl["tipos_hallazgo"] if t in hallazgos_relevantes]
        cumple_ctrl = len(afectados) == 0
        if cumple_ctrl:
            controles_cumplidos += 1
        detalle_controles.append({
            "categoria_masvs": ctrl["categoria_masvs"],
            "control_masvs": ctrl["control_masvs"],
            "cumple": cumple_ctrl,
            "hallazgos_detectados": afectados,
        })

    pct_controles_l1 = round((controles_cumplidos / total_controles_l1) * 100.0, 1) if total_controles_l1 > 0 else 100.0
    # Una app cumple formalmente el perfil MASVS-L1 si alcanza >= 80% de controles L1 sin fallos críticos/altos bloqueantes
    cumple_masvs_l1 = (pct_controles_l1 >= 80.0) and (hallazgos_bloqueantes == 0)

    return {
        "cumple_masvs_l1": cumple_masvs_l1,
        "controles_l1_cumplidos": controles_cumplidos,
        "total_controles_l1": total_controles_l1,
        "pct_controles_l1": pct_controles_l1,
        "hallazgos_bloqueantes_l1": hallazgos_bloqueantes,
        "detalle_controles": detalle_controles,
    }


def calcular_indicador_ods_sector(
    current_findings: List[Dict[str, Any]],
    apk_scans: List[Dict[str, Any]] = None,
    controller: Any = None,
    sector: str = "Fintech",
) -> Dict[str, Any]:
    """
    [B] Calcula el Indicador Propio de Sostenibilidad Digital:
    "% de apps del sector que cumplen MASVS L1" (evaluado sobre las apps analizadas en la plataforma)
    y cruza la tabla `map_categoria_ods` con los hallazgos reales del APK seleccionado.
    """
    sector_key = sector if sector in CONFIG_ODS_SECTOR else "Fintech"
    cfg_sector = CONFIG_ODS_SECTOR[sector_key]

    # 1. Evaluar la APK actualmente seleccionada
    eval_actual = evaluar_cumplimiento_masvs_l1_apk(current_findings)

    # 2. Evaluar todas las APKs registradas en el portafolio del usuario/sector
    total_apps_evaluadas = 0
    apps_que_cumplen_l1 = 0
    suma_pct_controles_sector = 0.0

    if apk_scans and controller:
        for scan in apk_scans:
            scan_id = scan.get("id")
            if not scan_id:
                continue
            scan_findings = controller.fetch_apk_findings(scan_id) or []
            res_scan = evaluar_cumplimiento_masvs_l1_apk(scan_findings)
            total_apps_evaluadas += 1
            suma_pct_controles_sector += res_scan["pct_controles_l1"]
            if res_scan["cumple_masvs_l1"]:
                apps_que_cumplen_l1 += 1
    else:
        total_apps_evaluadas = 1
        suma_pct_controles_sector = eval_actual["pct_controles_l1"]
        apps_que_cumplen_l1 = 1 if eval_actual["cumple_masvs_l1"] else 0

    pct_apps_cumplen_sector = round((apps_que_cumplen_l1 / total_apps_evaluadas) * 100.0, 1) if total_apps_evaluadas > 0 else 0.0
    promedio_cobertura_l1_sector = round(suma_pct_controles_sector / total_apps_evaluadas, 1) if total_apps_evaluadas > 0 else 0.0

    # Meta referencial del sector según estándares SBS / OWASP
    metas_referenciales = {"Fintech": 85.0, "Salud": 80.0, "Educacion": 75.0}
    meta_sector_pct = metas_referenciales.get(sector_key, 80.0)
    brecha_sector_pct = round(pct_apps_cumplen_sector - meta_sector_pct, 1)

    # 3. Cruzar `map_categoria_ods` con los hallazgos del APK actual
    tabla_base = obtener_tabla_map_categoria_ods(sector_key)
    tipos_presentes = [str(f.get("finding_type", "")).lower().strip() for f in (current_findings or [])]

    tabla_evaluada = []
    for fila in tabla_base:
        coincidencias = [t for t in tipos_presentes if t in fila["tipos_hallazgo"]]
        en_riesgo = len(coincidencias) > 0
        tabla_evaluada.append({
            "ID Mapeo": fila["id_mapeo"],
            "Categoría MASVS": fila["categoria_masvs"],
            "Nivel": fila["nivel_masvs"],
            "Sector": fila["sector"],
            "ODS Transversales": "ODS 9 & ODS 16",
            "ODS Sectorial": cfg_sector["ods_codigo"],
            "Estado en APK": "⚠️ Con Hallazgos" if en_riesgo else "✅ Cumple",
            "Hallazgos": len(coincidencias),
            "Justificación de Aporte Sostenible": fila["justificacion_aporte"],
        })

    return {
        "sector": sector_key,
        "config_sector": cfg_sector,
        "indicador_nombre": f"% de Apps del Sector ({sector_key}) que cumplen OWASP MASVS L1",
        "pct_apps_cumplen_masvs_l1": pct_apps_cumplen_sector,
        "apps_cumplen_count": apps_que_cumplen_l1,
        "total_apps_sector": total_apps_evaluadas,
        "promedio_cobertura_l1_sector": promedio_cobertura_l1_sector,
        "meta_sector_pct": meta_sector_pct,
        "brecha_sector_pct": brecha_sector_pct,
        "apk_actual": eval_actual,
        "tabla_map_categoria_ods": tabla_evaluada,
    }


def generar_sql_map_categoria_ods() -> str:
    """Devuelve el script DDL y DML SQL para crear y poblar `map_categoria_ods` en PostgreSQL / Supabase."""
    return """-- ============================================================================
-- PUNTO 8 [A]: TABLA DE MAPEO DE CATEGORÍAS DE SEGURIDAD A ODS (map_categoria_ods)
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.map_categoria_ods (
    id_mapeo VARCHAR(30) PRIMARY KEY,
    categoria_masvs VARCHAR(50) NOT NULL,
    control_masvs VARCHAR(120) NOT NULL,
    nivel_masvs VARCHAR(20) NOT NULL DEFAULT 'L1',
    sector VARCHAR(30) NOT NULL CHECK (sector IN ('Fintech', 'Salud', 'Educacion')),
    ods_primario VARCHAR(80) NOT NULL DEFAULT 'ODS 9: Industria, Innovación e Infraestructura',
    ods_secundario VARCHAR(80) NOT NULL DEFAULT 'ODS 16: Paz, Justicia e Instituciones Sólidas',
    ods_sectorial VARCHAR(80) NOT NULL,
    meta_onu_sectorial TEXT NOT NULL,
    peso_sostenibilidad NUMERIC(5,2) NOT NULL DEFAULT 15.00,
    justificacion_aporte TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Poblamiento para Sector Fintech (ODS 9, 16 y ODS 8)
INSERT INTO public.map_categoria_ods
(id_mapeo, categoria_masvs, control_masvs, nivel_masvs, sector, ods_sectorial, meta_onu_sectorial, peso_sostenibilidad, justificacion_aporte)
VALUES
('MAP-ODS-01-FIN', 'MASVS-STORAGE', 'MASVS-STORAGE-1 / STORAGE-2', 'L1', 'Fintech', 'ODS 8: Trabajo Decente y Crecimiento Económico', 'Meta 8.10: Acceso seguro a servicios bancarios y financieros', 20.00, 'Previene el robo de credenciales financieras locales y bases SQLite en billeteras móviles.'),
('MAP-ODS-02-FIN', 'MASVS-CRYPTO', 'MASVS-CRYPTO-1 / CRYPTO-2', 'L1', 'Fintech', 'ODS 8: Trabajo Decente y Crecimiento Económico', 'Meta 8.10: Acceso seguro a servicios bancarios y financieros', 18.00, 'Asegura la integridad criptográfica de firmas transaccionales y tokens bancarios.'),
('MAP-ODS-03-FIN', 'MASVS-AUTH', 'MASVS-AUTH-1', 'L1', 'Fintech', 'ODS 8: Trabajo Decente y Crecimiento Económico', 'Meta 8.10: Acceso seguro a servicios bancarios y financieros', 22.00, 'Impide el compromiso masivo de pasarelas de pago y APIs core bancarias por llaves embebidas.'),
('MAP-ODS-04-FIN', 'MASVS-NETWORK', 'MASVS-NETWORK-1', 'L1', 'Fintech', 'ODS 8: Trabajo Decente y Crecimiento Económico', 'Meta 8.10: Acceso seguro a servicios bancarios y financieros', 18.00, 'Protege las transferencias interbancarias y pagos QR frente a intercepción en redes públicas.'),
('MAP-ODS-05-FIN', 'MASVS-PLATFORM', 'MASVS-PLATFORM-1 / PLATFORM-2', 'L1', 'Fintech', 'ODS 8: Trabajo Decente y Crecimiento Económico', 'Meta 8.10: Acceso seguro a servicios bancarios y financieros', 12.00, 'Bloquea la inyección de código en pasarelas WebView y el secuestro de sesiones financieras.'),
('MAP-ODS-06-FIN', 'MASVS-CODE', 'MASVS-CODE-4', 'L1', 'Fintech', 'ODS 8: Trabajo Decente y Crecimiento Económico', 'Meta 8.10: Acceso seguro a servicios bancarios y financieros', 10.00, 'Evita la manipulación en caliente de saldos y variables de memoria en apps bancarias.'),
-- Poblamiento para Sector Salud (ODS 9, 16 y ODS 3)
('MAP-ODS-01-SAL', 'MASVS-STORAGE', 'MASVS-STORAGE-1 / STORAGE-2', 'L1', 'Salud', 'ODS 3: Salud y Bienestar', 'Meta 3.8: Cobertura sanitaria universal y protección de datos clínicos', 20.00, 'Garantiza el cifrado local de diagnósticos y recetas médicas en dispositivos de pacientes.'),
('MAP-ODS-04-SAL', 'MASVS-NETWORK', 'MASVS-NETWORK-1', 'L1', 'Salud', 'ODS 3: Salud y Bienestar', 'Meta 3.8: Cobertura sanitaria universal y protección de datos clínicos', 18.00, 'Asegura la transmisión cifrada de signos vitales y monitoreo remoto de pacientes.'),
-- Poblamiento para Sector Educación (ODS 9, 16 y ODS 4)
('MAP-ODS-01-EDU', 'MASVS-STORAGE', 'MASVS-STORAGE-1 / STORAGE-2', 'L1', 'Educacion', 'ODS 4: Educación de Calidad', 'Meta 4.3 / 4.4: Entornos de aprendizaje digital seguros', 20.00, 'Protege los datos personales y académicos almacenados en aplicaciones estudiantiles.'),
('MAP-ODS-04-EDU', 'MASVS-NETWORK', 'MASVS-NETWORK-1', 'L1', 'Educacion', 'ODS 4: Educación de Calidad', 'Meta 4.3 / 4.4: Entornos de aprendizaje digital seguros', 18.00, 'Garantiza sesiones seguras de educación a distancia en redes domésticas o públicas.')
ON CONFLICT (id_mapeo) DO NOTHING;
"""


if __name__ == "__main__":
    print("=== DEMOSTRACIÓN PUNTO 8: TABLA map_categoria_ods E INDICADOR PROPIO ===")
    for sec in ["Fintech", "Salud", "Educacion"]:
        res = calcular_indicador_ods_sector(
            current_findings=[{"finding_type": "hardcoded_secret", "severity": "critico"}],
            sector=sec,
        )
        print(f"\n[+] Sector: {sec} -> ODS Sectorial: {res['config_sector']['ods_nombre']}")
        print(f"    • Indicador Propio: {res['indicador_nombre']} = {res['pct_apps_cumplen_masvs_l1']}%")
        print(f"    • Cumplimiento Controles MASVS L1 en APK actual: {res['apk_actual']['pct_controles_l1']}%")
