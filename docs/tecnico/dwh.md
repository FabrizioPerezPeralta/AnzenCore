# Data Warehouse y Data Lakehouse (Medallion Architecture + Star Schema + ODS) - AnzenCore BI

Este documento detalla la arquitectura de almacenamiento analítico de **AnzenCore**, basada en la **Arquitectura Medallón (Bronze, Silver, Gold)** en Microsoft Azure, el modelado dimensional en estrella (**Star Schema**) y la tabla de mapeo de sostenibilidad **`map_categoria_ods`** (Punto 8), desacoplando las consultas analíticas pesadas (OLAP) de la base de datos operacional (OLTP en Supabase PostgreSQL).

---

## 1. Arquitectura Medallón en Microsoft Azure (Data Lakehouse)

```mermaid
flowchart LR
    subgraph B["CAPA BRONZE - Raw Ingestion"]
        B1["Archivos binarios .apk"]
        B2["JSON crudos de escaneo y manifiestos XML"]
    end

    subgraph S["CAPA SILVER - Cleaned & Enriched"]
        S1["Hallazgos normalizados en Parquet Snappy"]
        S2["Mapeo CWE, OWASP Mobile 2024 y MASVS v2.0"]
        S3["Vectores CVSS v3.1 y Reglas SBS N 504-2021"]
    end

    subgraph G["CAPA GOLD - Serving, DWH & Semantic Index"]
        G1["Star Schema PostgreSQL - fact_hallazgos_financieros y fact_apk_findings / fact_rosi_simulation"]
        G2["Vistas Gold: vw_gold_executive_kpis, vw_gold_monthly_trends, vw_gold_top_owasp_categories"]
        G3["Snapshot JSON + Sincronizacion QdrantVectorStore 384D"]
    end

    B1 --> S1
    B2 --> S1
    S1 --> S2 --> S3 --> G1
    G1 --> G2
    G1 --> G3
```

- **Bronze (Datos Crudos / Raw):** Contenedor `bronze` en **Azure Data Lake Storage Gen2 (`ADLS Gen2`)** (`adlsanzencoreprod2ote8u`). Almacena los archivos binarios `.apk`, volcados en JSON crudos de los escaneos y manifiestos XML sin alterar (inmutables), particionados cronológicamente por año, mes y día.
- **Silver (Datos Curados / Cleaned):** Contenedor `silver`. Limpia, deduplica y estandariza los hallazgos en formato columnar **Parquet** con compresión Snappy, mapeando la taxonomía oficial de **OWASP Mobile Top 10 (M1 a M10)**, **OWASP MASVS v2.0**, **CWE** y calculando indicadores clave (detección de secretos AWS/JWT hardcodeados, bypass de TLS e inyecciones SQLite).
- **Gold (Capa Analítica / Serving):** Contenedor `gold` y esquema relacional del **Data Warehouse** ([`docs/tecnico/schema_dwh.sql`](schema_dwh.sql) / [`database/dwh/schema_dwh.sql`](../../database/dwh/schema_dwh.sql)). Estructura dimensional en estrella optimizada para consultas agregadas instantáneas del Dashboard de Inteligencia de Negocios.

---

## 2. Diccionario de Datos del Modelo Dimensional (`schema_dwh.sql`)

El script DDL completo se encuentra versionado en [`docs/tecnico/schema_dwh.sql`](schema_dwh.sql), [`app/dwh/schema_dwh.sql`](../../app/dwh/schema_dwh.sql) y [`database/dwh/schema_dwh.sql`](../../database/dwh/schema_dwh.sql).

### 2.1 Tablas Dimensionales (5 Dimensiones)

#### `dim_tiempo`
Almacena el desglose de fechas para agregaciones cronológicas y filtros por **Año, Mes y Día**.
- `tiempo_sk` (INT, PK): Clave subrogada con formato numérico `YYYYMMDD`.
- `fecha` (DATE): Fecha calendario.
- `anio` (INT), `semestre` (INT), `trimestre` (INT), `mes` (INT): Componentes del calendario.
- `mes_nombre` (VARCHAR): Nombre del mes (ej. `"Noviembre"`).
- `semana_anio` (INT): Número de semana (`1` a `53`).
- `es_fin_semana` (BOOLEAN): Indicador de día no laborable.

#### `dim_aplicacion`
Registra las características intrínsecas de cada aplicación móvil analizada.
- `app_sk` (SERIAL, PK): Identificador único de la dimensión.
- `package_name` (VARCHAR): Nombre del paquete Android (ej. `com.banco.app`).
- `app_version` (VARCHAR): Versión semántica reportada.
- `target_sdk` (INT), `min_sdk` (INT): Nivel de API de Android objetivo y mínimo.
- `file_hash_sha256` (VARCHAR, UNIQUE): Hash criptográfico del APK (llave natural de negocio).
- `file_size_bytes` (BIGINT): Tamaño del binario.
- `total_components` (INT): Conteo de Activities, Services, Receivers y Providers.
- `total_permissions` (INT): Total de permisos declarados en el Manifest.

#### `dim_vulnerabilidad`
Catálogo maestro de riesgos, mapeado a estándares de la industria.
- `vuln_sk` (SERIAL, PK): Identificador único de la vulnerabilidad.
- `cwe_id` (VARCHAR): Código Common Weakness Enumeration (ej. `CWE-89`, `CWE-798`).
- `owasp_mobile_category` (VARCHAR): Código de OWASP Mobile Top 10 (`M1` a `M10`).
- `titulo_hallazgo` (VARCHAR): Denominación del hallazgo de seguridad.
- `vector_ataque` (VARCHAR): Vector de explotación (`LOCAL`, `NETWORK`, `INTER-PROCESS`).
- `descripcion_remediacion` (TEXT): Recomendación técnica defensiva.

#### `dim_severidad`
Parámetros de clasificación y criticidad.
- `severidad_sk` (INT, PK): Clave única (`1` a `5`).
- `nivel` (VARCHAR): `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`.
- `peso_riesgo_ponderado` (INT): Ponderación numérica para cálculo de deuda técnica (`10`, `7`, `4`, `1`, `0`).
- `sla_remediacion_dias` (INT): Días recomendados por SLA de seguridad.

#### `dim_organizacion`
Contexto corporativo de las aplicaciones auditadas.
- `org_sk` (SERIAL, PK): Identificador de la entidad.
- `user_id` (VARCHAR): Llave foránea hacia la tabla de cuentas (`usuarios`).
- `sector_industrial` (VARCHAR): Sector para benchmarking (ej. `"Financiero/Banca"`).
- `pais` (VARCHAR): Localización geográfica.

---

### 2.2 Tablas de Hechos (2 Fact Tables)

#### `fact_apk_findings`
Registra cada vulnerabilidad detectada en cada escaneo individual.
- `finding_fact_id` (BIGSERIAL, PK): Clave primaria de la medición.
- `tiempo_sk` (INT, FK): Vinculado a `dim_tiempo`.
- `app_sk` (INT, FK): Vinculado a `dim_aplicacion`.
- `vuln_sk` (INT, FK): Vinculado a `dim_vulnerabilidad`.
- `severidad_sk` (INT, FK): Vinculado a `dim_severidad`.
- `org_sk` (INT, FK): Vinculado a `dim_organizacion`.
- `cvss_base_score` (NUMERIC): Puntuación cuantitativa de impacto CVSS v3.1.
- `costo_remediacion_usd` (NUMERIC): Costo estimado de corrección según severidad.
- `es_secreto_hardcodeado` (BOOLEAN): Indicador de secretos expuestos en código.
- `es_evasion_tls` (BOOLEAN): Indicador de alteración en canales SSL/TLS.
- `es_inyeccion_sqlite` (BOOLEAN): Indicador de consultas SQL inseguras.

#### `fact_rosi_simulation`
Registra los resultados de las evaluaciones cuantitativas financieras (FAIR, Monte Carlo y ROSI).
- `rosi_fact_id` (BIGSERIAL, PK): Identificador del registro financiero.
- `tiempo_sk` (INT, FK), `app_sk` (INT, FK), `org_sk` (INT, FK).
- `perdida_esperada_anual_ale` (NUMERIC): Annual Loss Expectancy antes de mitigar.
- `perdida_reducida_ale` (NUMERIC): ALE proyectado tras aplicar controles.
- `inversion_seguridad_costo` (NUMERIC): Costo del plan de seguridad.
- `rosi_porcentaje` (NUMERIC): Retorno sobre la Inversión en Seguridad (ROSI %).
- `deuda_tecnica_proyectada_6m` (NUMERIC): Estimación de deuda acumulada a 6 meses.
- `z_score_sectorial` (NUMERIC): Posición en la Campana de Gauss sectorial.
- `percentil_seguridad` (NUMERIC): Percentil relativo de postura de ciberseguridad.

---

### 2.3 Vistas Gold Disponibles (3 Vistas Analíticas)

Las vistas Gold consolidan las consultas para los cuadros de mando de BI y el cliente [`app/dashboard/services/dwh_client.py`](../../app/dashboard/services/dwh_client.py):

1. `vw_gold_executive_kpis`: KPIs consolidados de nivel directivo (total apps, conteo por criticidad, CVSS medio, costo total de remediación y promedio de ROSI).
2. `vw_gold_monthly_trends`: Tendencias temporales de vulnerabilidades por año, mes y nivel de severidad.
3. `vw_gold_top_owasp_categories`: Distribución de vulnerabilidades por categorías del OWASP Mobile Top 10.

---

## 3. Tabla `map_categoria_ods` (Punto 8.A - Alineación con los ODS)

Mapea las categorías y controles del estándar **OWASP MASVS v2.0** hacia los **Objetivos de Desarrollo Sostenible (ODS)** de las Naciones Unidas:
- **ODS Transversales (Fijos):**
  - **ODS 9:** Industria, Innovación e Infraestructura (*Metas 9.1 y 9.c: Infraestructura digital resiliente, confiable y segura*).
  - **ODS 16:** Paz, Justicia e Instituciones Sólidas (*Metas 16.5, 16.6 y 16.10: Reducción del fraude/corrupción, instituciones transparentes y protección de datos personales*).
- **ODS Sectorial Dinámico (según giro de la aplicación):**
  - **Sector Fintech / Banca Móvil:** **ODS 8** (*Trabajo Decente y Crecimiento Económico — Meta 8.10: Fortalecer la capacidad de las instituciones financieras y ampliar el acceso seguro a servicios bancarios y financieros*).
  - **Sector Salud / mHealth:** **ODS 3** (*Salud y Bienestar — Meta 3.8: Cobertura sanitaria universal y resguardo de historias clínicas electrónicas*).
  - **Sector Educación / EdTech:** **ODS 4** (*Educación de Calidad — Metas 4.3 y 4.4: Entornos de aprendizaje digital seguros y protección de datos estudiantiles*).

### 3.1 Diccionario de Columnas de `map_categoria_ods`

| Columna | Tipo de Dato | Restricción | Descripción |
| :--- | :--- | :--- | :--- |
| `id_mapeo` | `VARCHAR(30)` | `PRIMARY KEY` | Identificador único del mapeo por categoría MASVS y sector (ej. `MAP-ODS-01-FIN`). |
| `categoria_masvs` | `VARCHAR(50)` | `NOT NULL` | Dominio OWASP MASVS v2.0 (`MASVS-STORAGE`, `MASVS-CRYPTO`, `MASVS-AUTH`, `MASVS-NETWORK`, `MASVS-PLATFORM`, `MASVS-CODE`, `MASVS-RESILIENCE`). |
| `control_masvs` | `VARCHAR(120)` | `NOT NULL` | Control específico evaluado (ej. `MASVS-AUTH-1`, `MASVS-NETWORK-1`). |
| `nivel_masvs` | `VARCHAR(20)` | `NOT NULL` | Perfil de verificación requerido (`L1`, `L2`, `MASVS-R`). |
| `sector` | `VARCHAR(30)` | `NOT NULL` | Sector económico evaluado (`Fintech`, `Salud`, `Educacion`). |
| `ods_primario` | `VARCHAR(80)` | `NOT NULL` | `ODS 9: Industria, Innovación e Infraestructura`. |
| `ods_secundario` | `VARCHAR(80)` | `NOT NULL` | `ODS 16: Paz, Justicia e Instituciones Sólidas`. |
| `ods_sectorial` | `VARCHAR(80)` | `NOT NULL` | `ODS 8` (si es Fintech), `ODS 3` (si es Salud) u `ODS 4` (si es Educación). |
| `meta_onu_sectorial` | `TEXT` | `NOT NULL` | Meta oficial de la Agenda 2030 de la ONU asociada al sector. |
| `peso_sostenibilidad` | `NUMERIC(5,2)` | `NOT NULL` | Ponderación porcentual del control en el índice de cumplimiento sostenible. |
| `justificacion_aporte` | `TEXT` | `NOT NULL` | Justificación técnica y de negocio del impacto sobre el ODS asignado. |
| `created_at` | `TIMESTAMPTZ` | `DEFAULT NOW()` | Fecha de registro en el Data Warehouse. |

### 3.2 Script DDL SQL (`map_categoria_ods`)

```sql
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
```

---

## 4. Indicador Propio de Sostenibilidad Digital (Punto 8.B)

* **Nombre del Indicador:** `% de apps del sector que cumplen MASVS L1` (*Tasa de Cumplimiento Base de Seguridad Móvil Sectorial*).
* **Fórmula:**
  $$\text{\% Apps MASVS-L1} = \left( \frac{\text{Apps del sector con } \ge 80\% \text{ de controles L1 cumplidos y } 0 \text{ fallos críticos/altos}}{\text{Total de Apps evaluadas en el sector}} \right) \times 100$$
* **Diagramas visuales actualizados (Mermaid + PNG):** Consulta [`docs/arquitectura/diagramas.md`](../arquitectura/diagramas.md) para ver tanto el **Modelo Estrella operativo (`fact_hallazgos_financieros`)** como la **Arquitectura Medallón y Flujo ETL/Qdrant**.
