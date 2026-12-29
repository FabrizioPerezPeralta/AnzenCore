-- ============================================================================
-- ANZENCORE DATA WAREHOUSE - MODELO DIMENSIONAL ESTRELLA (STAR SCHEMA)
-- Compatible con: Azure Synapse SQL, Azure SQL Database, Snowflake y PostgreSQL
-- Arquitectura Medallón: Capa Gold (Analytical & Serving Layer)
-- ============================================================================

-- ----------------------------------------------------------------------------
-- 1. DIMENSIÓN: TIEMPO (dim_tiempo)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dim_tiempo (
    tiempo_sk INT PRIMARY KEY,                       -- Formato YYYYMMDD (ej. 20261106)
    fecha DATE NOT NULL,
    anio INT NOT NULL,
    semestre INT NOT NULL,                           -- 1 o 2
    trimestre INT NOT NULL,                          -- 1, 2, 3 o 4
    mes INT NOT NULL,                                -- 1 a 12
    mes_nombre VARCHAR(20) NOT NULL,                 -- 'Enero', 'Febrero', etc.
    semana_anio INT NOT NULL,                        -- 1 a 53
    dia_mes INT NOT NULL,                            -- 1 a 31
    dia_semana_nombre VARCHAR(15) NOT NULL,          -- 'Lunes', 'Martes', etc.
    es_fin_semana BOOLEAN NOT NULL
);

-- ----------------------------------------------------------------------------
-- 2. DIMENSIÓN: APLICACIÓN ANDROID (dim_aplicacion)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dim_aplicacion (
    app_sk SERIAL PRIMARY KEY,
    package_name VARCHAR(255) NOT NULL,              -- ej. 'com.banco.app'
    app_version VARCHAR(50) DEFAULT '1.0.0',
    target_sdk INT,
    min_sdk INT,
    file_hash_sha256 VARCHAR(64) NOT NULL UNIQUE,    -- Llave natural para deduplicación
    file_size_bytes BIGINT DEFAULT 0,
    file_name VARCHAR(255),
    total_components INT DEFAULT 0,
    total_permissions INT DEFAULT 0,
    fecha_registro TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- ----------------------------------------------------------------------------
-- 3. DIMENSIÓN: VULNERABILIDAD (dim_vulnerabilidad)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dim_vulnerabilidad (
    vuln_sk SERIAL PRIMARY KEY,
    cwe_id VARCHAR(20),                              -- ej. 'CWE-89', 'CWE-295'
    cwe_nombre VARCHAR(255),
    owasp_mobile_category VARCHAR(10),               -- 'M1' a 'M10'
    owasp_mobile_nombre VARCHAR(255),
    titulo_hallazgo VARCHAR(255) NOT NULL,
    vector_ataque VARCHAR(50) DEFAULT 'LOCAL',       -- 'LOCAL', 'NETWORK', 'INTER-PROCESS'
    descripcion_remediacion TEXT
);

-- ----------------------------------------------------------------------------
-- 4. DIMENSIÓN: SEVERIDAD (dim_severidad)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dim_severidad (
    severidad_sk INT PRIMARY KEY,
    nivel VARCHAR(20) NOT NULL UNIQUE,               -- 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'
    peso_riesgo_ponderado INT NOT NULL,              -- 10, 7, 4, 1, 0
    sla_remediacion_dias INT NOT NULL                -- Días sugeridos para mitigación
);

-- ----------------------------------------------------------------------------
-- 5. DIMENSIÓN: ORGANIZACIÓN / ENTIDAD (dim_organizacion)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dim_organizacion (
    org_sk SERIAL PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL,                    -- ID del usuario en Supabase
    username VARCHAR(100),
    sector_industrial VARCHAR(100) DEFAULT 'Financiero/Banca',
    tamano_empresa VARCHAR(50) DEFAULT 'Corporativo',
    pais VARCHAR(50) DEFAULT 'Perú'
);

-- ----------------------------------------------------------------------------
-- 6. TABLA DE HECHOS: HALLAZGOS DE SEGURIDAD (fact_apk_findings)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS fact_apk_findings (
    finding_fact_id BIGSERIAL PRIMARY KEY,
    tiempo_sk INT NOT NULL REFERENCES dim_tiempo(tiempo_sk),
    app_sk INT NOT NULL REFERENCES dim_aplicacion(app_sk),
    vuln_sk INT NOT NULL REFERENCES dim_vulnerabilidad(vuln_sk),
    severidad_sk INT NOT NULL REFERENCES dim_severidad(severidad_sk),
    org_sk INT NOT NULL REFERENCES dim_organizacion(org_sk),
    
    -- Métricas cuantitativas
    cvss_base_score NUMERIC(3, 1) DEFAULT 0.0,
    costo_remediacion_usd NUMERIC(10, 2) DEFAULT 0.0,
    tiempo_deteccion_ms INT DEFAULT 0,
    
    -- Indicadores de vector de riesgo (Flags)
    es_secreto_hardcodeado BOOLEAN DEFAULT FALSE,
    es_evasion_tls BOOLEAN DEFAULT FALSE,
    es_inyeccion_sqlite BOOLEAN DEFAULT FALSE,
    fecha_carga TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- ----------------------------------------------------------------------------
-- 7. TABLA DE HECHOS: SIMULACIÓN ROSI Y MODELO FAIR (fact_rosi_simulation)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS fact_rosi_simulation (
    rosi_fact_id BIGSERIAL PRIMARY KEY,
    tiempo_sk INT NOT NULL REFERENCES dim_tiempo(tiempo_sk),
    app_sk INT NOT NULL REFERENCES dim_aplicacion(app_sk),
    org_sk INT NOT NULL REFERENCES dim_organizacion(org_sk),
    
    -- Métricas de Finanzas y Modelos Predictivos
    perdida_esperada_anual_ale NUMERIC(14, 2) NOT NULL,
    perdida_reducida_ale NUMERIC(14, 2) NOT NULL,
    inversion_seguridad_costo NUMERIC(10, 2) NOT NULL,
    rosi_porcentaje NUMERIC(6, 2) NOT NULL,
    deuda_tecnica_proyectada_6m NUMERIC(14, 2) NOT NULL,
    z_score_sectorial NUMERIC(5, 2) NOT NULL,
    percentil_seguridad NUMERIC(4, 1) NOT NULL,
    fecha_carga TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- ============================================================================
-- ÍNDICES DE RENDIMIENTO (Performance Tuning)
-- ============================================================================
CREATE INDEX IF NOT EXISTS idx_findings_app ON fact_apk_findings(app_sk);
CREATE INDEX IF NOT EXISTS idx_findings_tiempo ON fact_apk_findings(tiempo_sk);
CREATE INDEX IF NOT EXISTS idx_findings_severidad ON fact_apk_findings(severidad_sk);
CREATE INDEX IF NOT EXISTS idx_rosi_app_tiempo ON fact_rosi_simulation(app_sk, tiempo_sk);

-- ============================================================================
-- DATOS SEMILLA (SEED DATA)
-- ============================================================================

-- Semilla de Severidades
INSERT INTO dim_severidad (severidad_sk, nivel, peso_riesgo_ponderado, sla_remediacion_dias) VALUES
(1, 'CRITICAL', 10, 7),
(2, 'HIGH', 7, 15),
(3, 'MEDIUM', 4, 30),
(4, 'LOW', 1, 90),
(5, 'INFO', 0, 180)
ON CONFLICT (severidad_sk) DO NOTHING;

-- Semilla de Organización Predeterminada
INSERT INTO dim_organizacion (org_sk, user_id, username, sector_industrial, tamano_empresa, pais) VALUES
(1, 'system-default', 'admin_global', 'Financiero/Banca', 'Enterprise', 'Perú')
ON CONFLICT (org_sk) DO NOTHING;

-- Semilla de Taxonomía OWASP Mobile Top 10 & CWE Comunes
INSERT INTO dim_vulnerabilidad (vuln_sk, cwe_id, cwe_nombre, owasp_mobile_category, owasp_mobile_nombre, titulo_hallazgo, vector_ataque, descripcion_remediacion) VALUES
(1, 'CWE-798', 'Hard-coded Credentials', 'M1', 'Improper Credential Usage', 'Credenciales o Tokens Hardcodeados (AWS/JWT)', 'LOCAL', 'Almacenar secretos en Key Vault / Keystore en lugar del código fuente.'),
(2, 'CWE-295', 'Improper Certificate Validation', 'M5', 'Insecure Communication', 'Evasión de Validación TLS / TrustManager Permisivo', 'NETWORK', 'Implementar Certificate Pinning estricto y no anular SSLSocketFactory.'),
(3, 'CWE-89', 'SQL Injection', 'M4', 'Insufficient Input/Output Validation', 'Vulnerabilidad de Inyección SQLite', 'LOCAL', 'Utilizar consultas parametrizadas o un ORM seguro (ej. Room).'),
(4, 'CWE-200', 'Exposure of Sensitive Information', 'M9', 'Insecure Data Storage', 'Exposición de URLs internas y credenciales en Smali', 'LOCAL', 'Ofuscar código con ProGuard/R8 y cifrar constantes en reposo.'),
(5, 'CWE-276', 'Incorrect Default Permissions', 'M1', 'Improper Credential Usage', 'Permiso Peligroso en AndroidManifest', 'INTER-PROCESS', 'Solicitar únicamente permisos necesarios en tiempo de ejecución.')
ON CONFLICT (vuln_sk) DO NOTHING;

-- ============================================================================
-- VISTAS GOLD PARA DASHBOARDS (SERVING LAYER)
-- ============================================================================

-- 1. Vista Resumen Ejecutivo (KPIs Directivos)
CREATE OR REPLACE VIEW vw_gold_executive_kpis AS
SELECT
    COUNT(DISTINCT f.app_sk) AS total_aplicaciones_analizadas,
    COUNT(f.finding_fact_id) AS total_vulnerabilidades_detectadas,
    COUNT(CASE WHEN s.nivel = 'CRITICAL' THEN 1 END) AS total_criticas,
    COUNT(CASE WHEN s.nivel = 'HIGH' THEN 1 END) AS total_altas,
    ROUND(AVG(f.cvss_base_score), 2) AS promedio_cvss_global,
    SUM(f.costo_remediacion_usd) AS costo_total_remediacion_usd,
    ROUND(AVG(r.rosi_porcentaje), 2) AS promedio_retorno_inversion_rosi
FROM fact_apk_findings f
JOIN dim_severidad s ON f.severidad_sk = s.severidad_sk
LEFT JOIN fact_rosi_simulation r ON f.app_sk = r.app_sk;

-- 2. Vista Tendencia Mensual de Vulnerabilidades
CREATE OR REPLACE VIEW vw_gold_monthly_trends AS
SELECT
    t.anio,
    t.mes,
    t.mes_nombre,
    s.nivel AS severidad,
    COUNT(f.finding_fact_id) AS cantidad_hallazgos,
    SUM(f.costo_remediacion_usd) AS costo_estimado_mes
FROM fact_apk_findings f
JOIN dim_tiempo t ON f.tiempo_sk = t.tiempo_sk
JOIN dim_severidad s ON f.severidad_sk = s.severidad_sk
GROUP BY t.anio, t.mes, t.mes_nombre, s.nivel, s.peso_riesgo_ponderado
ORDER BY t.anio, t.mes, s.peso_riesgo_ponderado DESC;

-- 3. Vista Top Categorías OWASP
CREATE OR REPLACE VIEW vw_gold_top_owasp_categories AS
SELECT
    v.owasp_mobile_category,
    v.owasp_mobile_nombre,
    COUNT(f.finding_fact_id) AS total_incidentes,
    ROUND(AVG(f.cvss_base_score), 2) AS cvss_promedio
FROM fact_apk_findings f
JOIN dim_vulnerabilidad v ON f.vuln_sk = v.vuln_sk
GROUP BY v.owasp_mobile_category, v.owasp_mobile_nombre
ORDER BY total_incidentes DESC;

