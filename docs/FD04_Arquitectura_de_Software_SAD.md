<img src="media/logo-upt.png" style="width:1.088in;height:1.46256in" alt="Logo Universidad Privada de Tacna" />

**UNIVERSIDAD PRIVADA DE TACNA**

**FACULTAD DE INGENIERÍA**

**Escuela Profesional de Ingeniería de Sistemas**

**Proyecto *AnzenCore - Analizador de Vulnerabilidades Móviles***

Curso: *Inteligencia de Negocios (SI-885)*

Docente: *Mag. Ing. Patrick Cuadros Quiroga*

Integrantes:

- **Perez Peralta, Fabrizio Salvador Elias (2023077476)**
- **Cortez Mamani, Julio Samuel (2023077283)**
- **Arocutipa Arocutipa, Gian Franco (2023076790)**

**Tacna – Perú**

**2026**

---

**Sistema *AnzenCore v1.0***

**Documento de Arquitectura de Software (SAD)**

**Versión *1.0***

| CONTROL DE VERSIONES | | | | | |
|---|---|---|---|---|---|
| **Versión** | **Hecha por** | **Revisada por** | **Aprobada por** | **Fecha** | **Motivo** |
| 1.0 | Perez Peralta, F.; Cortez Mamani, J.; Arocutipa Arocutipa, G. | Mag. Ing. Patrick Cuadros Quiroga | Mag. Ing. Patrick Cuadros Quiroga | 14/12/2026 | Versión Final Completa del SAD (Modelo 4+1) |

---

# **ÍNDICE GENERAL**

1. [Introducción](#1-introducción)
   - [1.1 Propósito (Modelo 4+1)](#11-propósito-modelo-41)
   - [1.2 Alcance](#12-alcance)
   - [1.3 Definiciones, siglas y abreviaturas](#13-definiciones-siglas-y-abreviaturas)
   - [1.4 Organización del documento](#14-organización-del-documento)
2. [Objetivos y Restricciones Arquitectónicas](#2-objetivos-y-restricciones-arquitectónicas)
   - [2.1 Priorización de requerimientos](#21-priorización-de-requerimientos)
   - [2.2 Restricciones](#22-restricciones)
3. [Representación de la Arquitectura del Sistema (Vistas 4+1)](#3-representación-de-la-arquitectura-del-sistema)
   - [3.1 Vista de Casos de Uso](#31-vista-de-casos-de-uso)
   - [3.2 Vista Lógica (Subsistemas, Secuencia, Clases y Base de Datos/DWH)](#32-vista-lógica)
   - [3.3 Vista de Implementación (Desarrollo y Componentes)](#33-vista-de-implementación)
   - [3.4 Vista de Procesos (ETL, SAST, RAG/MCP)](#34-vista-de-procesos)
   - [3.5 Vista de Despliegue (Física Cloud Azure + Supabase)](#35-vista-de-despliegue)
4. [Atributos de Calidad del Software](#4-atributos-de-calidad-del-software)

---

## 1. Introducción

### 1.1 Propósito (Modelo 4+1)
Este Documento de Arquitectura de Software (SAD) describe de manera integral la arquitectura de **AnzenCore v1.0** siguiendo el modelo de vistas **4+1 de Kruchten** (*Casos de Uso, Vista Lógica, Vista de Implementación, Vista de Procesos y Vista de Despliegue*).

La arquitectura prioriza tres decisiones fundamentales:
1. **Separación de planos (MVC + API + DWH + MCP):** Desacopla la interfaz analítica en Streamlit de los servicios de cálculo SAST/FAIR/ROSI, la API REST FastAPI, el Data Warehouse dimensional y el servidor MCP.
2. **Eficiencia Cloud Serverless (FinOps):** Despliegue en **Azure Container Apps** (Consumption Plan) con infraestructura como código (**Terraform/OpenTofu + Infracost**) frente a clústeres pesados, logrando un costo de **$59.85 USD/mes**.
3. **Analítica Híbrida OLTP + OLAP + Vectorial:** Combina persistencia transaccional en Supabase, esquema estrella (Kimball), arquitectura Medallón en Azure ADLS Gen2 y recuperación híbrida **BM25 + Qdrant 384D**.

```mermaid
flowchart TB
    CU["+1 Vista de Casos de Uso\n(Actores: DevSecOps, Gerente, Auditor SBS, Agente, MCP)"]
    VL["Vista Lógica\n(MVC, Servicios FAIR/SAST/RAG, Star Schema DWH)"]
    VP["Vista de Procesos\n(Pipeline SAST, ETL Medallón 02:00 UTC, RAG RRF+MMR)"]
    VI["Vista de Implementación\n(Paquetes app.*, Dockerfiles, 11 Workflows CI/CD)"]
    VD["Vista de Despliegue\n(Azure Container Apps, ACR, ADLS Gen2, Supabase Pro)"]

    CU --> VL
    CU --> VP
    VL --> VI
    VP --> VD
    VI --> VD
```

### 1.2 Alcance
El SAD cubre todos los subsistemas de **AnzenCore**: `app/dashboard/` (MVC + 21 servicios analíticos), `app/api/` (FastAPI), `app/dwh/` (Star Schema y ETL), `app/mcp/` (servidor JSON-RPC 2.0), `mobile/agent/` (Agente Android) e `infra/terraform/` (módulos Azure + Infracost).

### 1.3 Definiciones, siglas y abreviaturas
- **ADLS Gen2:** *Azure Data Lake Storage Gen2* con Namespace Jerárquico (Bronze/Silver/Gold).
- **ACR:** *Azure Container Registry*.
- **DWH:** *Data Warehouse* (Modelo Estrella).
- **MCP:** *Model Context Protocol* (`JSON-RPC 2.0` sobre `stdio`).
- **MMR:** *Maximal Marginal Relevance* (diversificación de resultados RAG).
- **RRF:** *Reciprocal Rank Fusion* ($k=60$) para fusión léxica + vectorial.
- **WRI:** *Weighted Risk Index* (Índice de Riesgo Ponderado).

### 1.4 Organización del documento
El documento se organiza en: Objetivos y Restricciones Arquitectónicas (Sección 2), las 5 vistas del modelo 4+1 con diagramas Mermaid y referencias PlantUML en `diagramas/` (Sección 3) y los escenarios medibles de Atributos de Calidad (Sección 4).

---

## 2. Objetivos y Restricciones Arquitectónicas

### 2.1 Priorización de requerimientos

#### Requerimientos Funcionales
| ID | Descripción | Prioridad |
|---|---|---|
| **RF-02 / RF-03** | Motor SAST de `.apk` y clasificación determinista OWASP MASVS v2 / CWE / CVSS v3.1 (22 tipologías). | P0 - Crítica |
| **RF-04** | Evaluador automático de reglas Fintech **SBS N° 504-2021** (`FINTECH-01..05`). | P0 - Crítica |
| **RF-07 / RF-10** | Cuantificación **FAIR + Monte Carlo (10k) + ROSI** y carga ETL idempotente a Star Schema. | P0 - Crítica |
| **RF-08 / RF-09** | 4 Dashboards BI (Gerencia, Negocio/CMI, Técnico, Decisiones) y 7 Reportes Temporales. | P1 - Alta |
| **RF-12 / RF-13** | Asistente RAG Híbrido (Qdrant 384D) + Exportación PDF + API REST FastAPI + Servidor MCP. | P1 - Alta |
| **RF-06 / RF-11 / RF-14** | Comparador de Versiones APK, Matriz ODS (`map_categoria_ods`) y Costos IaC FinOps. | P2 - Media |

#### Requerimientos No Funcionales – Atributos de Calidad
| ID | Descripción | Prioridad |
|---|---|---|
| **RNF-01 (Seguridad)** | Hashing `PBKDF2-HMAC-SHA256` (260k iter.), Bearer JWT, RLS en Supabase, Semgrep/Snyk/SonarCloud. | P0 - Crítica |
| **RNF-03 (Confiabilidad)** | Alta disponibilidad `>= 99.9%`, Chaos Testing automatizado e idempotencia ETL (`SHA-256`). | P1 - Alta |
| **RNF-02 (Rendimiento)** | Escaneo SAST `< 10 s`, caché TTL 30s en Streamlit, rate limiting `slowapi` en FastAPI. | P1 - Alta |
| **RNF-05 (Precisión IA)** | Benchmark RAG con `Recall@5 = 1.00`, `MRR = 0.8333` e `intent_accuracy = 1.00`. | P1 - Alta |
| **RNF-06 / RNF-07** | Mantenibilidad MVC + cobertura `pytest`/`behave`/`mutmut` y FinOps `<= $65 USD/mes`. | P2 - Media |

### 2.2 Restricciones
- Lenguaje principal **Python 3.12**; persistencia operacional y DWH en **Supabase PostgreSQL**.
- Despliegue oficial mediante **Terraform / OpenTofu** en **Azure Container Apps** (región `eastus`).
- Los secretos nunca se almacenan en el repositorio Git.

---

## 3. Representación de la Arquitectura del Sistema

### 3.1 Vista de Casos de Uso
Representa las interacciones clave de los 5 actores principales (`Analista DevSecOps`, `Gerente / CISO`, `Auditor SBS`, `Agente Móvil Android` y `Cliente MCP`) con los 12 casos de uso centrales del sistema.

**Diagrama General de Casos de Uso** ([02_casos_de_uso.mmd](diagramas/02_casos_de_uso.mmd) | [02_casos_de_uso.puml](diagramas/02_casos_de_uso.puml)):
```mermaid
flowchart LR
    DEV["Analista DevSecOps"] --> CU1(["CU-01: Autenticación PBKDF2"])
    DEV --> CU2(["CU-02: Análisis SAST de APK"])
    DEV --> CU3(["CU-03: Comparador Versiones APK"])
    GER["Gerente / CISO"] --> CU5(["CU-05: Simulación FAIR & Monte Carlo"])
    GER --> CU6(["CU-06: Priorización ROSI"])
    GER --> CU7(["CU-07: 4 Dashboards BI & 7 Reportes"])
    GER --> CU8(["CU-08: Asistente RAG & PDF Ejecutivo"])
    GER --> CU9(["CU-09: Costos IaC FinOps"])
    AUD["Auditor SBS"] --> CU4(["CU-04: Dictamen SBS N° 504-2021"])
    AUD --> CU10(["CU-10: Matriz ODS Agenda 2030"])
    MOB["Agente Móvil"] --> CU11(["CU-11: Ingesta API REST"])
    MCP["Cliente MCP"] --> CU12(["CU-12: Herramientas MCP stdio"])
```

**Diagramas Individuales por Caso de Uso (`diagramas/casos_de_uso/`):**

##### CU-01: Autenticarse y Gestionar Sesión ([.mmd](diagramas/casos_de_uso/CU-01_autenticacion.mmd) | [.puml](diagramas/casos_de_uso/CU-01_autenticacion.puml))
```mermaid
flowchart LR
    DEV["Analista DevSecOps"] --> CU01(["CU-01: Autenticarse y Gestionar Sesión (PBKDF2)"])
    GER["Gerente / CISO"] --> CU01
    AUD["Auditor SBS"] --> CU01
    CU01 -.->|"extend"| OBS(["Observatorio Público Pre-Login"])
```

##### CU-02: Subir y Analizar APK ([.mmd](diagramas/casos_de_uso/CU-02_analizar_apk.mmd) | [.puml](diagramas/casos_de_uso/CU-02_analizar_apk.puml))
```mermaid
flowchart LR
    DEV["Analista DevSecOps"] --> CU02(["CU-02: Subir y Analizar APK (SAST + OWASP MASVS v2)"])
    CU02 -.->|"include"| CU04(["CU-04: Evaluar Reglas SBS N° 504-2021"])
    CU05(["CU-05: Simular Riesgo FAIR + Monte Carlo"]) -.->|"extend"| CU02
```

##### CU-03: Comparar Versiones de APK ([.mmd](diagramas/casos_de_uso/CU-03_comparar_versiones_apk.mmd) | [.puml](diagramas/casos_de_uso/CU-03_comparar_versiones_apk.puml))
```mermaid
flowchart LR
    DEV["Analista DevSecOps"] --> CU03(["CU-03: Comparar Versiones de APK (Diff Seguridad)"])
    EXP(["Exportar Informe Comparativo Markdown"]) -.->|"extend"| CU03
```

##### CU-04: Evaluar Cumplimiento Normativo SBS N° 504-2021 ([.mmd](diagramas/casos_de_uso/CU-04_cumplimiento_sbs.mmd) | [.puml](diagramas/casos_de_uso/CU-04_cumplimiento_sbs.puml))
```mermaid
flowchart LR
    AUD["Auditor SBS"] --> CU04(["CU-04: Evaluar Cumplimiento Normativo SBS N° 504-2021"])
    DEV["Analista DevSecOps"] --> CU04
    CU04 -.->|"include"| DICT(["Emitir Dictamen APROBADO / CONDICIONADO / RECHAZADO"])
```

##### CU-05: Simular Riesgo Financiero FAIR + Monte Carlo ([.mmd](diagramas/casos_de_uso/CU-05_simular_fair_montecarlo.mmd) | [.puml](diagramas/casos_de_uso/CU-05_simular_fair_montecarlo.puml))
```mermaid
flowchart LR
    GER["Gerente / CISO"] --> CU05(["CU-05: Simular Riesgo Financiero (FAIR + Monte Carlo)"])
    CU05 -.->|"include"| PERT(["Calcular Percentiles P10 / P50 / P90 (10,000 iter)"])
```

##### CU-06: Priorizar Backlog por Retorno ROSI ([.mmd](diagramas/casos_de_uso/CU-06_priorizar_rosi.mmd) | [.puml](diagramas/casos_de_uso/CU-06_priorizar_rosi.puml))
```mermaid
flowchart LR
    GER["Gerente / CISO"] --> CU06(["CU-06: Priorizar Backlog por Retorno ROSI"])
    DEV["Analista DevSecOps"] --> CU06
    INAC(["Calcular Costo de Inacción a 30 días"]) -.->|"extend"| CU06
```

##### CU-07: Visualizar 4 Dashboards BI y 7 Reportes Temporales ([.mmd](diagramas/casos_de_uso/CU-07_dashboards_reportes_bi.mmd) | [.puml](diagramas/casos_de_uso/CU-07_dashboards_reportes_bi.puml))
```mermaid
flowchart LR
    GER["Gerente / CISO"] --> CU07(["CU-07: Visualizar 4 Dashboards BI y 7 Reportes Temporales"])
    AUD["Auditor SBS"] --> CU07
    CU07 -.->|"include"| FIL(["Filtrar por Año / Mes / Día (dim_tiempo)"])
```

##### CU-08: Consultar Asistente RAG Híbrido y Exportar PDF ([.mmd](diagramas/casos_de_uso/CU-08_asistente_rag_pdf.mmd) | [.puml](diagramas/casos_de_uso/CU-08_asistente_rag_pdf.puml))
```mermaid
flowchart LR
    GER["Gerente / CISO"] --> CU08(["CU-08: Consultar Asistente RAG Híbrido (BM25 + Qdrant)"])
    DEV["Analista DevSecOps"] --> CU08
    PDF(["Exportar Reporte Ejecutivo PDF (ReportLab)"]) -.->|"extend"| CU08
```

##### CU-09: Consultar Costos Cloud FinOps ([.mmd](diagramas/casos_de_uso/CU-09_costos_iac_finops.mmd) | [.puml](diagramas/casos_de_uso/CU-09_costos_iac_finops.puml))
```mermaid
flowchart LR
    GER["Gerente / CISO"] --> CU09(["CU-09: Consultar Costos Cloud FinOps (Terraform / Infracost)"])
    CU09 -.->|"include"| CMP(["Comparar Ambientes dev / staging / prod vs AKS/IaaS"])
```

##### CU-10: Evaluar Alineación ODS ([.mmd](diagramas/casos_de_uso/CU-10_alineacion_ods.mmd) | [.puml](diagramas/casos_de_uso/CU-10_alineacion_ods.puml))
```mermaid
flowchart LR
    GER["Gerente / CISO"] --> CU10(["CU-10: Evaluar Alineación ODS (map_categoria_ods)"])
    AUD["Auditor SBS"] --> CU10
    CU10 -.->|"include"| IND(["Calcular Indicador % Apps MASVS L1"])
```

##### CU-11: Enviar Telemetría y Hallazgos vía API REST ([.mmd](diagramas/casos_de_uso/CU-11_ingesta_api_rest.mmd) | [.puml](diagramas/casos_de_uso/CU-11_ingesta_api_rest.puml))
```mermaid
flowchart LR
    MOB["Agente Móvil Android"] --> CU11(["CU-11: Enviar Telemetría y Hallazgos vía API REST"])
    CU11 -.->|"include"| JWT(["Validar Bearer JWT y Rate Limit (slowapi)"])
```

##### CU-12: Invocar Herramientas MCP ([.mmd](diagramas/casos_de_uso/CU-12_herramientas_mcp.mmd) | [.puml](diagramas/casos_de_uso/CU-12_herramientas_mcp.puml))
```mermaid
flowchart LR
    MCP["Cliente IA / MCP (Claude, Cursor, Antigravity)"] --> CU12(["CU-12: Invocar Herramientas MCP (JSON-RPC 2.0 stdio)"])
    CU12 -.->|"include"| CU08(["CU-08: Consultar RAG / Generar PDF"])
```

### 3.2 Vista Lógica

#### 3.2.1 Diagrama de Subsistemas (Paquetes)
*(Archivo fuente: [diagramas/09_diagrama_paquetes.mmd](diagramas/09_diagrama_paquetes.mmd)).*

```mermaid
flowchart TB
    subgraph APP["Paquete Raíz: app"]
        COMMON["app.common\n(constants.py, severity.py)"]
        DASH["app.dashboard\n(models, controllers, views, services, config)"]
        API["app.api\n(main.py, auth.py, limiter.py, routes, schemas)"]
        DWH["app.dwh\n(etl_pipeline.py, schema_dwh.sql)"]
        MCP["app.mcp\n(server.py - JSON-RPC 2.0)"]
    end
    DASH --> COMMON
    API --> COMMON
    API --> DASH
    DWH --> DASH
    MCP --> DASH
```

#### 3.2.2 Diagrama de Secuencia (Vista de Diseño — Análisis APK + FAIR + ETL)
*(Archivos fuente: [diagramas/05_secuencia_analisis_apk.mmd](diagramas/05_secuencia_analisis_apk.mmd) y [diagramas/05_secuencia_analisis_apk.puml](diagramas/05_secuencia_analisis_apk.puml)).*

```mermaid
sequenceDiagram
    autonumber
    actor U as Analista DevSecOps
    participant UI as DashboardView
    participant CTL as DashboardController
    participant SAST as ApkAnalyzer + Clasificador
    participant SBS as EvaluadorReglasFintech
    participant FIN as FAIR + MonteCarlo + ROSI
    participant ETL as ETLAutomatizado
    participant DB as Supabase + Star Schema

    U->>UI: Carga .APK
    UI->>CTL: procesar_escaneo_apk(bytes)
    CTL->>SAST: analizar_apk(bytes)
    SAST-->>CTL: Hallazgos CWE / MASVS v2 / CVSS v3.1
    CTL->>SBS: evaluar(hallazgos)
    SBS-->>CTL: Dictamen SBS N° 504-2021
    CTL->>FIN: simular_escenarios_apk(hallazgos, 10000)
    FIN-->>CTL: SLE, ALE (P10/P50/P90), ROSI%
    CTL->>ETL: upsert_dimensional(datos)
    ETL->>DB: ON CONFLICT DO UPDATE + Snapshot JSON
    DB-->>CTL: OK
    CTL-->>UI: Actualiza 4 Dashboards BI
```

#### 3.2.3 Diagramas de Secuencia Individuales por Caso de Uso (`CU-01` a `CU-12`)

##### Secuencia CU-01: Autenticación PBKDF2 ([.mmd](diagramas/secuencias/SEC-01_autenticacion.mmd) | [.puml](diagramas/secuencias/SEC-01_autenticacion.puml))
```mermaid
sequenceDiagram
    autonumber
    actor U as Usuario
    participant UI as DashboardView
    participant CTL as DashboardController
    participant MOD as SupabaseModel
    participant DB as Supabase PostgreSQL
    U->>UI: Ingresa correo y contraseña
    UI->>CTL: autenticar_usuario(email, password)
    CTL->>MOD: obtener_usuario_por_email(email)
    MOD->>DB: SELECT * FROM usuarios WHERE email = ?
    DB-->>MOD: Registro (salt + hash PBKDF2)
    MOD-->>CTL: Datos usuario
    CTL->>CTL: Verifica PBKDF2-HMAC-SHA256 (260,000 iter)
    CTL-->>UI: Sesión autenticada / Error de acceso
    UI-->>U: Acceso a Suite BI AnzenCore
```

##### Secuencia CU-02: Análisis SAST de APK ([.mmd](diagramas/secuencias/SEC-02_analizar_apk.mmd) | [.puml](diagramas/secuencias/SEC-02_analizar_apk.puml))
```mermaid
sequenceDiagram
    autonumber
    actor D as Analista DevSecOps
    participant UI as DashboardView
    participant CTL as DashboardController
    participant APK as ApkAnalyzer
    participant CLS as ClasificadorOwaspCvss
    participant MET as SecurityMetricsService
    participant DB as Supabase PostgreSQL
    D->>UI: Sube binario .APK
    UI->>CTL: analizar_y_registrar_apk(bytes, filename)
    CTL->>APK: analizar_apk(bytes)
    APK-->>CTL: Metadatos + hallazgos + permisos
    CTL->>CLS: clasificar_hallazgos(hallazgos)
    CLS-->>CTL: CWE + OWASP Mobile 2024 + MASVS v2 + CVSS v3.1
    CTL->>MET: calcular_metricas(hallazgos)
    MET-->>CTL: Security Score (0-100), Nota (A+-F), WRI
    CTL->>DB: INSERT apk_scans, apk_findings, apk_permissions
    DB-->>CTL: Confirmación scan_id
    CTL-->>UI: Renderiza reporte SAST
```

##### Secuencia CU-03: Comparador de Versiones APK ([.mmd](diagramas/secuencias/SEC-03_comparar_versiones_apk.mmd) | [.puml](diagramas/secuencias/SEC-03_comparar_versiones_apk.puml))
```mermaid
sequenceDiagram
    autonumber
    actor D as Analista DevSecOps
    participant UI as DashboardView
    participant CMP as ApkVersionComparator
    participant APK as ApkAnalyzer
    participant MET as SecurityMetricsService
    participant DB as Supabase PostgreSQL
    D->>UI: Selecciona versión A y versión B
    UI->>CMP: comparar_versiones(A, B)
    CMP->>DB: Consulta scans históricos (si aplica)
    CMP->>APK: Analiza APK nuevo al vuelo (si aplica)
    CMP->>MET: Calcula Δ Security Score, Δ CVSS, Δ WRI, Δ SLA
    CMP->>CMP: Clasifica Resueltos / Nuevos / Persistentes
    CMP-->>UI: Resultado comparativo + Informe Markdown
```

##### Secuencia CU-04: Cumplimiento SBS N° 504-2021 ([.mmd](diagramas/secuencias/SEC-04_cumplimiento_sbs.mmd) | [.puml](diagramas/secuencias/SEC-04_cumplimiento_sbs.puml))
```mermaid
sequenceDiagram
    autonumber
    actor A as Auditor SBS / Analista
    participant UI as DashboardView
    participant SBS as EvaluadorReglasFintech
    participant CFG as reglas_fintech.py
    participant DB as Supabase DWH
    A->>UI: Solicita evaluación normativa de APK
    UI->>SBS: evaluar_cumplimiento(hallazgos)
    SBS->>CFG: Carga reglas FINTECH-01..05
    CFG-->>SBS: Umbrales bloqueantes y condicionantes
    SBS->>DB: Registra dictamen_sbs en DIM_APLICACION_APK
    SBS-->>UI: APROBADO / CONDICIONADO / RECHAZADO
```

##### Secuencia CU-05: Simulación FAIR + Monte Carlo ([.mmd](diagramas/secuencias/SEC-05_simular_fair_montecarlo.mmd) | [.puml](diagramas/secuencias/SEC-05_simular_fair_montecarlo.puml))
```mermaid
sequenceDiagram
    autonumber
    actor G as Gerente / CISO
    participant UI as Dash Gerencia
    participant FAIR as ModeloFinancieroFAIR
    participant MC as SimuladorMonteCarlo
    participant DB as Supabase DWH
    G->>UI: Solicita simulación financiera
    UI->>FAIR: calcular_sle_y_aro(hallazgos, uit=5350)
    FAIR-->>UI: SLE (6 componentes PEN) + ARO
    UI->>MC: simular_escenarios_apk(hallazgos, 10000)
    MC-->>UI: Percentiles ALE P10 / P50 / P90 (Beta-PERT)
    UI->>DB: Persiste en FACT_HALLAZGOS_FINANCIEROS
    UI-->>G: Tarjetas P10/P50/P90 y Semáforo de Riesgo
```

##### Secuencia CU-06: Priorización ROSI ([.mmd](diagramas/secuencias/SEC-06_priorizar_rosi.mmd) | [.puml](diagramas/secuencias/SEC-06_priorizar_rosi.puml))
```mermaid
sequenceDiagram
    autonumber
    actor G as Gerente / DevSecOps
    participant UI as Panel de Decisiones
    participant ROSI as CalculadoraROSI
    participant ADV as AnaliticaAvanzada
    participant DB as Supabase DWH
    G->>UI: Abre Panel de Decisiones
    UI->>ROSI: priorizar_backlog(hallazgos, tarifa=95)
    ROSI-->>UI: Top 3 Acciones + Matriz ROSI (Soles Salvados)
    UI->>ADV: proyectar_costo_inaccion(prioridad_1, 30d)
    ADV-->>UI: Curva de inflación del costo
    G->>UI: Aprueba presupuesto
    UI->>DB: Registra aprobación
```

##### Secuencia CU-07: 4 Dashboards BI y 7 Reportes Temporales ([.mmd](diagramas/secuencias/SEC-07_dashboards_reportes_bi.mmd) | [.puml](diagramas/secuencias/SEC-07_dashboards_reportes_bi.puml))
```mermaid
sequenceDiagram
    autonumber
    actor U as Gerente / Auditor SBS
    participant UI as DashboardView
    participant DWH as DWHClient (Vistas Gold)
    participant REP as ReportesTiempoService
    participant ADV as AnaliticaAvanzada
    participant DB as Supabase PostgreSQL
    U->>UI: Selecciona Dashboard y filtros (Año, Mes, Día)
    UI->>DWH: consultar_vistas_gold(filtros)
    DWH->>DB: SELECT vw_gold_* (TTL 30s)
    DB-->>DWH: Datos agregados
    UI->>REP: generar_7_reportes_temporales(anio, mes, dia)
    REP-->>UI: Series temporales
    UI->>ADV: ejecutar_4_pilares(datos)
    ADV-->>UI: Regresión 6m, Z-Score, Kill Chain, Inacción
```

##### Secuencia CU-08: Asistente RAG Híbrido y PDF ([.mmd](diagramas/secuencias/SEC-08_asistente_rag_pdf.mmd) | [.puml](diagramas/secuencias/SEC-08_asistente_rag_pdf.puml))
```mermaid
sequenceDiagram
    autonumber
    actor U as Usuario
    participant UI as Chat RAG / FastAPI
    participant RAG as RagAssistantService
    participant BM as Okapi BM25
    participant QD as QdrantVectorStore (384D)
    participant PDF as ReportExportService
    U->>UI: Envía pregunta en lenguaje natural
    UI->>RAG: consultar(pregunta, top_k=5, historial)
    RAG->>BM: buscar_bm25(consulta)
    RAG->>QD: buscar_similitud_384d(vector)
    BM-->>RAG: Chunks léxicos
    QD-->>RAG: Chunks semánticos
    RAG->>RAG: Fusión RRF (k=60) + Reranking MMR
    RAG->>PDF: generar_pdf(datos) (si solicita PDF)
    RAG-->>UI: Respuesta grounded [doc_id] / PDF ReportLab
```

##### Secuencia CU-09: Costos Cloud FinOps ([.mmd](diagramas/secuencias/SEC-09_costos_iac_finops.mmd) | [.puml](diagramas/secuencias/SEC-09_costos_iac_finops.puml))
```mermaid
sequenceDiagram
    autonumber
    actor G as Gerente / CISO
    participant UI as Módulo FinOps (Streamlit)
    participant IAC as IaCCostService
    participant FS as cost-report.json
    G->>UI: Abre pestaña Costos IaC (FinOps)
    UI->>IAC: obtener_reporte_costos()
    IAC->>FS: Lee infracost.yml, usage y cost-report.json
    FS-->>IAC: Costos dev ($5.25), staging ($14.63), prod ($59.85)
    IAC-->>UI: Tabla USD/PEN (TC=3.75) y ahorro vs AKS/IaaS
```

##### Secuencia CU-10: Alineación ODS ([.mmd](diagramas/secuencias/SEC-10_alineacion_ods.mmd) | [.puml](diagramas/secuencias/SEC-10_alineacion_ods.puml))
```mermaid
sequenceDiagram
    autonumber
    actor U as Gerente / Auditor SBS
    participant UI as Dash Negocio (ODS)
    participant ODS as MapeadorODS
    participant DB as Supabase (map_categoria_ods)
    U->>UI: Selecciona sector (Fintech / Salud / Educación)
    UI->>ODS: evaluar_alineacion_ods(sector, hallazgos)
    ODS->>DB: Consulta map_categoria_ods
    DB-->>ODS: Controles MASVS v2 mapeados
    ODS-->>UI: ODS 9, 16 + Sectorial (8/3/4) + % Apps MASVS L1
```

##### Secuencia CU-11: Ingesta API REST ([.mmd](diagramas/secuencias/SEC-11_ingesta_api_rest.mmd) | [.puml](diagramas/secuencias/SEC-11_ingesta_api_rest.puml))
```mermaid
sequenceDiagram
    autonumber
    actor M as Agente Móvil / CI-CD
    participant API as FastAPI Gateway
    participant LIM as SlowAPI Limiter
    participant AUTH as Bearer JWT Auth
    participant SVC as Report / Analysis Service
    participant DB as Supabase PostgreSQL
    M->>API: POST /api/v1/reports o /api/analizar
    API->>LIM: Verifica rate limit (10/min o 5/min)
    API->>AUTH: Valida Bearer JWT
    API->>SVC: Valida payload Pydantic y procesa
    SVC->>DB: Registra hallazgos
    DB-->>SVC: OK
    SVC-->>API: JSON 200/201
```

##### Secuencia CU-12: Herramientas MCP (`stdio`) ([.mmd](diagramas/secuencias/SEC-12_herramientas_mcp.mmd) | [.puml](diagramas/secuencias/SEC-12_herramientas_mcp.puml))
```mermaid
sequenceDiagram
    autonumber
    actor C as Cliente IA / MCP
    participant MCP as app.mcp.server (stdio JSON-RPC 2.0)
    participant RAG as RagAssistantService
    participant BI as Servicios BI / FinOps / ODS
    participant PDF as ReportExportService
    C->>MCP: tools/list & resources/list
    MCP-->>C: 7 herramientas + 4 recursos anzencore://*
    C->>MCP: tools/call (nombre, args)
    MCP->>RAG: Consulta RAG / PDF (si aplica)
    MCP->>BI: Consulta BI / FinOps / ODS (si aplica)
    MCP->>PDF: Genera PDF (si aplica)
    MCP-->>C: Respuesta JSON-RPC 2.0
```

#### 3.2.4 Diagrama de Clases y Objetos
*(Archivo fuente: [diagramas/09_diagrama_clases_servicios.puml](diagramas/09_diagrama_clases_servicios.puml)).*

```mermaid
classDiagram
    class DashboardController {
        +procesar_escaneo_apk(file_bytes, filename)
        +obtener_resumen_ejecutivo(filtros)
        +comparar_versiones(apk_a, apk_b)
    }
    class ApkAnalyzer {
        +analizar_apk(file_bytes) dict
        +extraer_manifest(zip_ref) dict
        +detectar_secretos(texto) list
        +evaluar_permisos(permisos) list
    }
    class ClasificadorOwaspCvss {
        +clasificar_hallazgo(finding_type) dict
        +calcular_cvss_v31(vector) float
    }
    class EvaluadorReglasFintech {
        +evaluar(hallazgos) dict
        +emitir_dictamen_sbs() str
    }
    class ModeloFinancieroFAIR {
        +calcular_sle(componentes) float
        +calcular_ale(sle, aro) float
    }
    class SimuladorMonteCarlo {
        +simular_escenarios_apk(hallazgos, n) dict
        +beta_pert(min, mode, max) float
    }
    class CalculadoraROSI {
        +calcular_rosi(ale_inicial, efectividad, costo) float
        +priorizar_backlog(hallazgos) list
    }
    class RagAssistantService {
        +consultar(pregunta, top_k, historial) dict
        +indexar_corpus() int
        +evaluar_benchmark() dict
    }
    class IaCCostService {
        +analizar_ambientes() dict
        +generar_reporte_finops() dict
    }

    DashboardController --> ApkAnalyzer
    DashboardController --> ClasificadorOwaspCvss
    DashboardController --> EvaluadorReglasFintech
    DashboardController --> ModeloFinancieroFAIR
    DashboardController --> SimuladorMonteCarlo
    DashboardController --> CalculadoraROSI
    DashboardController --> RagAssistantService
    DashboardController --> IaCCostService
```

**Diagrama de Objetos (Instancias en Tiempo de Ejecución - Escaneo APK):**
```mermaid
flowchart LR
    OBJ1["ctl : DashboardController"] --> OBJ2["apk : ApkAnalyzer"]
    OBJ1 --> OBJ3["cls : ClasificadorOwaspCvss"]
    OBJ1 --> OBJ4["sbs : EvaluadorReglasFintech"]
    OBJ1 --> OBJ5["mc : SimuladorMonteCarlo (n=10000)"]
    OBJ1 --> OBJ6["rosi : CalculadoraROSI"]
    OBJ1 --> OBJ7["rag : RagAssistantService"]
    OBJ1 --> OBJ8["iac : IaCCostService"]
```

#### 3.2.5 Diagrama de Base de Datos (OLTP + Star Schema DWH + ODS)
La base de datos en **Supabase PostgreSQL** comprende 8 tablas operacionales OLTP (`usuarios`, `vulnerabilidades`, `apk_scans`, `apk_findings`, `apk_artifacts`, `apk_permissions`, `apk_components`, `report_exports`) y el **Data Warehouse Dimensional en Estrella** (`database/dwh/schema_dwh.sql`) con 3 vistas Gold (`vw_gold_executive_kpis`, `vw_gold_monthly_trends`, `vw_gold_top_owasp_categories`) y la tabla `map_categoria_ods`:

*(Ver archivo completo: [diagramas/04_modelo_dimensional_estrella.mmd](diagramas/04_modelo_dimensional_estrella.mmd) y [diagramas/04_modelo_dimensional_estrella.puml](diagramas/04_modelo_dimensional_estrella.puml)).*

```mermaid
erDiagram
    FACT_HALLAZGOS_FINANCIEROS ||--o{ DIM_TIEMPO : "id_tiempo"
    FACT_HALLAZGOS_FINANCIEROS ||--o{ DIM_APLICACION_APK : "scan_id"
    FACT_HALLAZGOS_FINANCIEROS ||--o{ DIM_TAXONOMIA_SEGURIDAD : "id_taxonomia"
    FACT_HALLAZGOS_FINANCIEROS ||--o{ DIM_REGLA_FINTECH : "id_regla_fintech"
    FACT_HALLAZGOS_FINANCIEROS ||--o{ MAP_CATEGORIA_ODS : "id_mapeo_ods"

    FACT_HALLAZGOS_FINANCIEROS {
        varchar id_hecho PK
        int id_tiempo FK
        uuid scan_id FK
        varchar id_taxonomia FK
        varchar id_regla_fintech FK
        varchar id_mapeo_ods FK
        numeric cvss_base_score
        numeric sle_esperado_pen
        numeric ale_p10_pen
        numeric ale_p50_pen
        numeric ale_p90_pen
        numeric costo_remediacion_pen
        numeric perdida_evitada_pen
        numeric rosi_porcentaje
        numeric soles_salvados_ratio
    }

    DIM_TIEMPO {
        int id_tiempo PK
        date fecha
        int anio
        int trimestre
        int mes
        varchar mes_nombre
        int dia
    }

    DIM_APLICACION_APK {
        uuid scan_id PK
        varchar file_name
        varchar package_name
        varchar version_name
        varchar file_hash_sha256
        varchar dictamen_sbs
        varchar severity_max
        int findings_count
    }

    DIM_TAXONOMIA_SEGURIDAD {
        varchar id_taxonomia PK
        varchar finding_type
        varchar cwe_id
        varchar owasp_mobile_2024
        varchar masvs_v2_category
        varchar masvs_v2_control
        varchar masvs_level
        varchar cvss_vector
    }

    DIM_REGLA_FINTECH {
        varchar codigo_regla PK
        varchar nombre_regla
        varchar prioridad
        boolean es_bloqueante
        varchar articulo_sbs
    }

    MAP_CATEGORIA_ODS {
        varchar id_mapeo PK
        varchar categoria_masvs
        varchar control_masvs
        varchar nivel_masvs
        varchar sector
        varchar ods_primario
        varchar ods_secundario
        varchar ods_sectorial
        numeric peso_sostenibilidad
    }
```

### 3.3 Vista de Implementación (Vista de Desarrollo)

#### 3.3.1 Diagrama de Arquitectura Software (Capas y Componentes)
*(Archivo fuente: [diagramas/01_arquitectura_global.mmd](diagramas/01_arquitectura_global.mmd) y [diagramas/01_arquitectura_global.puml](diagramas/01_arquitectura_global.puml)).*

```mermaid
flowchart TB
    subgraph CLIENTS["Clientes"]
        WEB["Browser Streamlit (:8501)"]
        MOB["Agente Móvil Android"]
        MCP_C["Clientes MCP (Claude/Cursor/Antigravity)"]
    end
    subgraph APP["Contenedores AnzenCore"]
        ST["Dashboard MVC (Streamlit)"]
        API["API Gateway (FastAPI :8000)"]
        SVC["21 Servicios Analíticos (SAST, FAIR, ROSI, BI, RAG, FinOps)"]
        MCP_S["Servidor MCP (stdio JSON-RPC 2.0)"]
    end
    subgraph STORE["Persistencia y Lakehouse"]
        SUPA["Supabase PostgreSQL (OLTP + Star Schema)"]
        QD["QdrantVectorStore 384D"]
        ADLS["Azure ADLS Gen2 (Bronze/Silver/Gold)"]
    end

    WEB --> ST --> SVC
    MOB --> API --> SVC
    MCP_C --> MCP_S --> SVC
    SVC --> SUPA
    SVC --> QD
    SUPA <--> ADLS
```

#### 3.3.2 Diagrama de Arquitectura del Sistema (Diagrama de Componentes)
*(Archivos fuente: [diagramas/10_diagrama_componentes.puml](diagramas/10_diagrama_componentes.puml) y [diagramas/10_diagrama_componentes.mmd](diagramas/10_diagrama_componentes.mmd)).*

```mermaid
flowchart TB
    subgraph CLIENTS["Componentes Clientes"]
        C1["«component»\nBrowser Web"]
        C2["«component»\nAgente Móvil Android"]
        C3["«component»\nClientes MCP Externos"]
    end

    subgraph PRES["Presentación (Streamlit MVC)"]
        P1["«component»\nDashboardView"]
        P2["«component»\nDashboardController"]
        P3["«component»\nSupabaseModel"]
    end

    subgraph GATEWAY["API & MCP"]
        G1["«component»\nFastAPI Gateway (JWT + SlowAPI)"]
        G2["«component»\nServidor MCP (stdio)"]
        G3["«component»\nReportExportService (PDF)"]
    end

    subgraph CORE["Dominio y Analítica"]
        S1["«component»\nMotor SAST & SBS"]
        S2["«component»\nMotor FAIR / Monte Carlo / ROSI"]
        S3["«component»\nMotor RAG Híbrido"]
        S4["«component»\nMotor FinOps & ODS"]
    end

    subgraph DATA["Persistencia y Lakehouse"]
        D1["«component»\nETLAutomatizado & DWHClient"]
        D2[("Supabase PostgreSQL")]
        D3[("QdrantVectorStore 384D")]
        D4[("Azure ADLS Gen2")]
    end

    C1 -->|"HTTPS :8501"| P1
    P1 --> P2
    P2 --> P3
    P2 --> S1 & S2 & S3 & S4
    C2 -->|"REST :8000"| G1
    G1 --> S1 & S3 & G3
    C3 -->|"JSON-RPC 2.0"| G2
    G2 --> S3 & S4 & G3
    P3 --> D2
    S1 & S2 --> D1
    D1 --> D2 & D4
    S3 --> D3 & D2
```

### 3.4 Vista de Procesos

#### 3.4.1 Diagrama de Procesos del Sistema (ETL Medallón + Orquestación)
El sistema ejecuta dos flujos de procesos pesados:
1. **Proceso Reactivo (On-Demand):** Escaneo SAST de APK -> Clasificación -> Monte Carlo (10k) -> Upsert DWH -> Indexación Qdrant.
2. **Proceso Batch Programado (`02:00 UTC`):** Orquestado por `.github/workflows/etl-cron.yml`, **Azure Event Grid** y **Azure Data Factory** sobre las capas **Bronze -> Silver (Parquet Snappy) -> Gold**.

*(Archivo fuente: [diagramas/03_arquitectura_lakehouse_medallion.mmd](diagramas/03_arquitectura_lakehouse_medallion.mmd)).*

```mermaid
flowchart LR
    subgraph SOURCES["Fuentes de Datos"]
        S1["Binarios .APK Android"]
        S2["Scans SAST y Comparador APK"]
        S3["Reportes Agente Móvil e IaC FinOps"]
    end

    subgraph BRONZE["Capa Bronze - ADLS Gen2 (Raw)"]
        B1["Contenedor bronze: APKs y JSON crudos"]
        B2["Manifiestos XML y registros sin alterar"]
    end

    subgraph ORCH["Orquestación Event-Driven y Batch"]
        EG["Azure Event Grid (evgt-anzencore-storage-prod)"]
        ADF["Azure Data Factory (adf-anzencore-prod)"]
        CRON["GitHub Actions ETL Cron (02:00 UTC)"]
    end

    subgraph SILVER["Capa Silver - Curada y Enriquecida"]
        SV1["Contenedor silver: Parquet Snappy deduplicado"]
        SV2["CWE + OWASP Mobile 2024 + MASVS v2 + CVSS v3.1 + SBS 504-2021"]
    end

    subgraph GOLD["Capa Gold - DWH, Lakehouse y Vector Index"]
        G1["Contenedor gold + data/etl_snapshots/ultimo_lote_etl_dwh.json"]
        G2["Esquema Estrella PostgreSQL + Vistas vw_gold_* + FAIR/ROSI/ODS"]
        G3["Sincronización Semántica QdrantVectorStore 384D"]
    end

    subgraph BI["Consumo Analítico, IA y MCP"]
        D1["Streamlit: 4 Dashboards BI + 7 Reportes Tiempo"]
        D2["Asistente RAG Híbrido + Exportador PDF ReportLab"]
        D3["API FastAPI /api/v1/chat* + Servidor MCP stdio"]
    end

    S1 --> B1
    S2 --> B2
    S3 --> B2
    B1 -.->|"BlobCreated"| EG
    EG -.->|"Trigger"| ADF
    CRON -->|"etl_automatizado.py"| ADF
    ADF -->|"etl_pipeline.py"| SV1
    SV1 --> SV2
    SV2 --> G1
    SV2 --> G2
    G2 --> G3
    G2 --> D1
    G3 --> D2
    G2 --> D2
    G3 --> D3
```

### 3.5 Vista de Despliegue (Vista Física)

#### 3.5.1 Diagrama de Despliegue Cloud
La plataforma se aprovisiona mediante **Terraform/OpenTofu** (`infra/terraform/environments/prod`) en **Microsoft Azure (`eastus`)** con **Azure Container Apps** (Consumption Plan), **Azure Container Registry**, **Azure Monitor Log Analytics**, **Azure Blob Storage** y **Supabase PostgreSQL Pro**, auditada por **Infracost** (`$59.85 USD/mes`).

*(Archivos fuente: [diagramas/07_despliegue_cloud_azure.mmd](diagramas/07_despliegue_cloud_azure.mmd) y [diagramas/07_despliegue_cloud_azure.puml](diagramas/07_despliegue_cloud_azure.puml)).*

```mermaid
flowchart TB
    subgraph DEV["Entorno Desarrollo y CI/CD (GitHub Actions)"]
        GH["GitHub Repo + 11 Workflows CI/CD\n(ci, security, sonarcloud, terraform, infracost, deploy)"]
        TF["Terraform / OpenTofu + Infracost FinOps\n(infra/terraform/environments/prod)"]
        GH --> TF
    end

    subgraph AZURE["Microsoft Azure - eastus (rg-anzencore-prod)"]
        ACR["Azure Container Registry (ACR Basic)\nImágenes: anzencore-dashboard & anzencore-api"]
        subgraph CAE["Azure Container Apps Environment (Consumption)"]
            CA_DASH["Container App: anzencore-dashboard\n(0.5 vCPU, 1.0 GiB RAM, 1-2 réplicas)\nStreamlit :8501"]
            CA_API["Container App: anzencore-api\n(0.5 vCPU, 1.0 GiB RAM, 1-2 réplicas)\nFastAPI :8000"]
        end
        LOG["Azure Monitor Log Analytics\n(PerGB2018 - Retención 30 días)"]
        BLOB["Azure Blob Storage (Standard LRS)\nStatic Website MkDocs + ADLS Gen2 Medallón"]
        CA_DASH --> LOG
        CA_API --> LOG
        ACR --> CA_DASH
        ACR --> CA_API
    end

    subgraph EXT["Servicios Administrados Externos"]
        SUPA["Supabase PostgreSQL (Pro Plan 8 GB)\nOLTP + Star Schema DWH + RLS"]
        QD["QdrantVectorStore 384D\n(Local Disk / HTTP :6333)"]
    end

    TF -->|"Aprovisiona IaC"| AZURE
    CA_DASH --> SUPA
    CA_API --> SUPA
    CA_DASH --> QD
    CA_API --> QD
```

---

## 4. Atributos de Calidad del Software

| Atributo de Calidad | Escenario de Estímulo y Respuesta Medible | Táctica Arquitectónica Aplicada |
|---|---|---|
| **Funcionalidad** | Dado un binario `.apk` Android, el sistema identifica secretos, permisos, fallas TLS/Pinning y reglas SBS `FINTECH-01..05` con 0 falsos negativos en las 22 tipologías registradas. | Matriz determinista `ClasificadorOwaspCvss` + `EvaluadorReglasFintech` + pruebas unitarias y BDD (`behave`). |
| **Usabilidad** | Un usuario gerencial o técnico accede al Observatorio Público sin fricción o consulta estadísticas del último mes en lenguaje natural obteniendo un PDF ejecutivo en 1 clic. | Streamlit MVC con temas Dark/Light, rutas `?section=`, 4 Dashboards por perfil y RAG Híbrido + ReportLab. |
| **Confiabilidad** | Ante fallos simulados de red o base de datos, el sistema mantiene integridad sin duplicar registros en el DWH ni perder disponibilidad. | Upsert idempotente `SHA-256`, fallback SQLite Cosine en Qdrant, y pruebas automatizadas de **Chaos Testing**. |
| **Rendimiento** | El análisis SAST de un APK finaliza en `< 10 s`, el dashboard responde en `< 1 s` con caché activa y la API resiste ráfagas sin saturación. | Caché TTL de 30s en Streamlit, vistas materializadas/Gold en SQL y rate limiting `slowapi` en FastAPI. |
| **Mantenibilidad** | Al agregar una nueva regla Fintech o fuente RAG, el cambio queda aislado sin romper la UI ni la API. | Patrón MVC estricto, inyección de servicios, `pytest --cov=app`, `mutmut`, `SonarCloud` y `Semgrep`. |
| **Seguridad y FinOps** | Protección de credenciales y control de costos cloud en cada cambio de infraestructura. | `PBKDF2-HMAC-SHA256` (260k iter.), Bearer JWT, RLS Supabase, `Snyk`, `Terraform` e `Infracost` en CI/CD. |
