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

**Documento de Especificación de Requerimientos de Software (SRS)**

**Versión *1.0***

| CONTROL DE VERSIONES | | | | | |
|---|---|---|---|---|---|
| **Versión** | **Hecha por** | **Revisada por** | **Aprobada por** | **Fecha** | **Motivo** |
| 1.0 | Perez Peralta, F.; Cortez Mamani, J.; Arocutipa Arocutipa, G. | Mag. Ing. Patrick Cuadros Quiroga | Mag. Ing. Patrick Cuadros Quiroga | 14/12/2026 | Versión Final Completa del SRS |

---

# **ÍNDICE GENERAL**

1. [Introducción](#introducción)
2. [I. Generalidades de la Empresa](#i-generalidades-de-la-empresa)
3. [II. Visionamiento de la Empresa](#ii-visionamiento-de-la-empresa)
4. [III. Análisis de Procesos](#iii-análisis-de-procesos)
5. [IV. Especificación de Requerimientos de Software](#iv-especificación-de-requerimientos-de-software)
6. [V. Fase de Desarrollo (Modelado Conceptual y Lógico)](#v-fase-de-desarrollo)
7. [Conclusiones, Recomendaciones, Bibliografía y Webgrafía](#conclusiones)

---

## Introducción

El presente documento de **Especificación de Requerimientos de Software (SRS)** define de manera detallada los requerimientos funcionales, no funcionales, reglas de negocio, procesos, casos de uso, diagramas lógicos y modelos de interacción del sistema **AnzenCore v1.0**, plataforma de análisis estático de vulnerabilidades móviles (`.apk`) e Inteligencia de Negocios orientada al sector **Fintech y Banca Móvil del Perú**.

---

## I. Generalidades de la Empresa

### 1. Nombre de la Empresa / Entidad Promotora
**AnzenCore Security & BI Lab** (Proyecto de Investigación Aplicada — Grupo 6, Escuela Profesional de Ingeniería de Sistemas, **Universidad Privada de Tacna - UPT**), orientado a entidades del **Sector Fintech y Banca Móvil del Perú**.

### 2. Visión
Consolidarse como la plataforma referente en el ecosistema Fintech latinoamericano para la convergencia entre **ciberseguridad móvil (DevSecOps)** e **Inteligencia de Negocios financiera**, transformando cada hallazgo técnico en decisiones estratégicas medibles, sostenibles y alineadas a la regulación vigente.

### 3. Misión
Proveer a las organizaciones financieras y equipos de ingeniería una herramienta automatizada, precisa y accesible económicamente que analice aplicaciones móviles Android (`.apk`), cuantifique el riesgo cibernético en términos monetarios reales (**FAIR, Monte Carlo, ROSI**) y garantice el cumplimiento de **OWASP MASVS v2.0**, **SBS N° 504-2021** y los **Objetivos de Desarrollo Sostenible (ODS)**.

### 4. Organigrama

```mermaid
flowchart TB
    DIR["Dirección / Gerencia General\n(Comité de Riesgos)"] --> CISO["CISO / Oficial de Seguridad\nde la Información"]
    DIR --> CUM["Oficial de Cumplimiento\n(Auditoría SBS N° 504-2021)"]
    CISO --> DEVSEC["Área DevSecOps & AppSec\n(Análisis SAST / Comparador APK)"]
    CISO --> BI["Área de Inteligencia de Negocios\n(DWH Star Schema / FAIR / ROSI)"]
    DEVSEC --> MOB["Desarrollo Móvil Android\n(Remediación y Parches)"]
    BI --> IA["Ingeniería de Datos & IA\n(Lakehouse Medallón / RAG / MCP)"]
```

---

## II. Visionamiento de la Empresa

### 1. Descripción del Problema
Las entidades financieras que operan aplicaciones móviles Android enfrentan la desconexión entre los reportes técnicos de seguridad (listas de CWE/CVSS sin contexto económico) y la necesidad de la Gerencia de conocer la pérdida anual esperada ($\text{ALE}$), el retorno de inversión en seguridad ($\text{ROSI}$) y el cumplimiento bloqueante de la **Resolución SBS N° 504-2021**.

### 2. Objetivos de Negocios
- **ON-01:** Reducir en al menos **70%** el tiempo de auditoría técnica y elaboración de reportes ejecutivos de seguridad móvil.
- **ON-02:** Evitar sanciones regulatorias de hasta **100 UIT (S/. 535,000 PEN)** mediante la validación automatizada de controles críticos **SBS N° 504-2021**.
- **ON-03:** Optimizar la asignación presupuestaria de ingeniería priorizando parches con mayor **ROSI** (soles salvados por sol invertido).
- **ON-04:** Mantener costos operativos de infraestructura cloud por debajo de **$65 USD/mes** mediante arquitectura serverless FinOps.

### 3. Objetivos de Diseño
- **OD-01:** Implementar arquitectura modular **MVC** en Streamlit desacoplada de la **API REST FastAPI** y del **Servidor MCP**.
- **OD-02:** Diseñar un **Data Warehouse en Estrella** (Kimball) en Supabase PostgreSQL integrado con una arquitectura **Medallón (Bronze, Silver, Gold)** en Azure ADLS Gen2.
- **OD-03:** Proveer un **Asistente RAG Híbrido** (BM25 + Qdrant 384D + RRF + MMR) con respuestas grounded y generación directa de PDF ejecutivos.

### 4. Alcance del proyecto
Incluye: análisis estático SAST de binarios `.apk`, comparador de versiones APK, clasificación OWASP Mobile 2024 / MASVS v2.0 / CWE / CVSS v3.1, evaluación normativa SBS (`FINTECH-01..05`), cuantificación FAIR + Monte Carlo (10,000 iteraciones) + ROSI, 4 Dashboards BI, 7 Reportes Temporales, matriz ODS (`map_categoria_ods`), API REST FastAPI, Agente Móvil Android, Servidor MCP y despliegue IaC en Azure con Terraform/Infracost.

### 5. Viabilidad del Sistema
De acuerdo con el Informe de Factibilidad (`FD01`), el sistema es viable técnica, económica (VAN = S/. 161,228.33, TIR = 279.6%, B/C = 4.66), operativa, legal, social y ambientalmente.

### 6. Información obtenida del Levantamiento de Información
A partir del análisis del código fuente (`app/`), esquemas SQL (`database/dwh/schema_dwh.sql`), normativa SBS N° 504-2021 y reportes Infracost (`infra/terraform/cost-report.json`), se identificaron **22 tipologías de vulnerabilidades móviles**, **5 reglas Fintech bloqueantes/no bloqueantes**, **5 dimensiones + 2 tablas de hechos principales** en el DWH, **7 herramientas MCP** y **8 endpoints REST**.

---

## III. Análisis de Procesos

### a) Diagrama del Proceso Actual – Diagrama de Actividades
En el proceso tradicional, el análisis SAST, la evaluación normativa y la justificación financiera ante gerencia se realizan manualmente en silos desconectados.

```mermaid
flowchart TB
    A1(["Inicio: Recepción de APK"]) --> A2["Ejecución manual de herramientas SAST aisladas"]
    A2 --> A3["Exportación de cientos de hallazgos CWE/CVSS sin contexto"]
    A3 --> A4["Consolidación manual en hojas Excel / Word"]
    A4 --> A5["Revisión gerencial sin cálculo de ALE ni ROSI"]
    A5 --> A6(["Fin: Priorización subjetiva y alto riesgo regulatorio"])
```

### b) Diagrama del Proceso Propuesto – Diagrama de Actividades Inicial
Con **AnzenCore**, todo el flujo se automatiza de extremo a extremo desde la carga del APK hasta la decisión gerencial y actualización del Lakehouse:

```mermaid
flowchart TB
    P1(["Inicio: Carga de APK en Dashboard / API / Agente Móvil"]) --> P2["Descompilación e Ingeniería Inversa SAST (apk_analyzer.py)"]
    P2 --> P3["Clasificación OWASP MASVS v2 / CWE / CVSS v3.1"]
    P3 --> P4["Evaluación Automática Reglas SBS N° 504-2021 (FINTECH-01..05)"]
    P4 --> P5["Simulación FAIR + Monte Carlo (10,000 iter) + Cálculo ROSI"]
    P5 --> P6["Carga ETL Idempotente a Star Schema DWH + Qdrant 384D"]
    P6 --> P7["Visualización en 4 Dashboards BI, 7 Reportes, RAG/PDF y ODS"]
    P7 --> P8(["Fin: Decisión Ejecutiva Basada en Evidencia"])
```

*(Ver también [diagramas/08_flujo_proceso_actual_vs_propuesto.mmd](diagramas/08_flujo_proceso_actual_vs_propuesto.mmd)).*

---

## IV. Especificación de Requerimientos de Software

### a) Cuadro de Requerimientos Funcionales Iniciales

| ID | Requerimiento Funcional Inicial | Módulo |
|---|---|---|
| **RF-01** | Permitir registro y autenticación de usuarios con hashing seguro. | Autenticación / MVC |
| **RF-02** | Permitir la carga de archivos `.apk` y ejecutar análisis estático de seguridad. | Escáner SAST |
| **RF-03** | Almacenar resultados de escaneos y hallazgos en Supabase PostgreSQL. | Persistencia OLTP |
| **RF-04** | Mostrar historial de escaneos y exportar reportes básicos (CSV/JSON/PDF). | Historial / Exportación |
| **RF-05** | Proveer endpoints API REST para recibir reportes de escaneo desde agente móvil. | API FastAPI |

### b) Cuadro de Requerimientos No Funcionales

| ID | Categoría | Requerimiento No Funcional | Métrica Objetivo |
|---|---|---|---|
| **RNF-01** | **Seguridad** | Contraseñas almacenadas con `PBKDF2-HMAC-SHA256` (260,000 iteraciones) y API protegida con Bearer JWT. | 100% cumplimiento SonarQube `S5344` |
| **RNF-02** | **Rendimiento** | Análisis SAST de un APK estándar y respuesta de consultas BI cacheadas (TTL 30s). | `< 10 s` por APK / `< 1 s` en caché BI |
| **RNF-03** | **Disponibilidad** | Operación continua en Azure Container Apps con autoescalado y pruebas Chaos Testing. | `>= 99.9%` uptime mensual |
| **RNF-04** | **Escalabilidad / Rate Limit** | Control de tráfico mediante `slowapi` (`5/min` análisis, `20/min` chat, `10/min` PDF/reports). | 0 caídas por ráfagas de peticiones |
| **RNF-05** | **Precisión IA (RAG)** | Recuperación híbrida BM25 + Qdrant 384D + RRF + MMR sin alucinaciones fuera de dominio. | `Recall@5 >= 0.95` (actual `1.00`) |
| **RNF-06** | **Mantenibilidad** | Arquitectura MVC limpia, cobertura de pruebas unitarias/integración/BDD y linting CI/CD. | Cobertura continua + Sonar/Semgrep/Snyk |
| **RNF-07** | **Eficiencia Cloud (FinOps)** | Infraestructura declarativa Terraform/OpenTofu auditada con Infracost. | `<= $65 USD/mes` en `prod` |

### c) Cuadro de Requerimientos Funcionales Finales

| ID | Requerimiento Funcional Final | Prioridad | Módulo / Archivo Principal |
|---|---|---|---|
| **RF-01** | Gestión de sesiones, Observatorio Público pre-login y temas Dark/Light con rutas `?section=`. | Alta | `dashboard_view.py`, `styles.py` |
| **RF-02** | Análisis SAST profundo de `.apk` (secretos AWS/Firebase/Stripe/JWT, `META-INF/`, permisos, SQLite, WebView, TLS, Pinning, Root/Frida). | Crítica | `apk_analyzer.py` |
| **RF-03** | Clasificación determinista de 22 tipologías a CWE, OWASP Mobile 2024, MASVS v2.0 y CVSS v3.1. | Crítica | `clasificador_owasp_cvss.py` |
| **RF-04** | Evaluación normativa automática contra **Resolución SBS N° 504-2021** (`FINTECH-01..05`) con dictamen de pase a producción. | Crítica | `reglas_fintech.py` |
| **RF-05** | Cálculo de **Security Score (0–100)**, calificación (`A+`–`F`), **WRI** y esfuerzo SLA. | Alta | `security_metrics_service.py` |
| **RF-06** | Comparación de versiones APK (Historial vs. Historial, Historial vs. Nuevo, 2 APKs al vuelo) con delta de métricas y export Markdown. | Media | `apk_version_comparator.py` |
| **RF-07** | Cuantificación financiera **FAIR** (6 componentes SLE en PEN), simulación **Monte Carlo (10,000 iteraciones Beta-PERT)** y **ROSI**. | Crítica | `modelo_financiero_fair.py`, `simulacion_escenarios.py`, `calculadora_rosi.py` |
| **RF-08** | 4 Dashboards BI (Gerencia, Negocio/CMI, Técnico, Decisiones) respaldados por 4 algoritmos avanzados (Forecasting, Z-Score, Grafos Kill Chain, Costo Inacción). | Alta | `dashboard_view.py`, `analitica_avanzada.py` |
| **RF-09** | 7 Reportes BI Temporales filtrables por Año, Mes y Día (`dim_tiempo`). | Alta | `reportes_tiempo_service.py` |
| **RF-10** | Pipeline ETL automatizado diario (`02:00 UTC`) y reactivo hacia Star Schema DWH (`schema_dwh.sql`) + snapshot JSON. | Crítica | `etl_automatizado.py`, `etl_pipeline.py`, `dwh_client.py` |
| **RF-11** | Mapeo de sostenibilidad **ODS (Agenda 2030)** en tabla `map_categoria_ods` e indicador propio `% apps MASVS L1`. | Media | `mapeador_ods.py` |
| **RF-12** | Asistente Conversacional **RAG Híbrido** (BM25 + Qdrant 384D + RRF + MMR) con memoria multi-turno y exportación automática de PDF ejecutivo (`ReportLab`). | Alta | `rag_assistant_service.py`, `qdrant_vector_store.py`, `report_export_service.py` |
| **RF-13** | Exposición de **API REST FastAPI** (8 endpoints) y **Servidor MCP (`stdio` JSON-RPC 2.0)** con 7 herramientas y 4 recursos. | Alta | `app/api/main.py`, `app/mcp/server.py` |
| **RF-14** | Análisis y visualización de costos cloud **FinOps (Terraform / Infracost)** por ambiente (`dev`, `staging`, `prod`). | Media | `iac_cost_service.py` |

### d) Reglas de Negocio

| Código | Regla de Negocio |
|---|---|
| **RN-01 (`FINTECH-01`)** | **Secretos / Llaves API Hardcodeadas (`CWE-798`):** Regla **BLOQUEANTE** (`RECHAZADO` inmediato). Toda app financiera con credenciales expuestas incumple SBS N° 504-2021. |
| **RN-02 (`FINTECH-02`)** | **Ausencia de Certificate Pinning / Evasión TLS (`CWE-295`):** Regla **BLOQUEANTE** (`RECHAZADO`). Obligatoria para proteger canales transaccionales móviles. |
| **RN-03 (`FINTECH-03`)** | **Ausencia de Detección de Root y Hooking (`CWE-919`):** Regla **CONDICIONANTE** (`APROBADO CONDICIONADO` con SLA de remediación). |
| **RN-04 (`FINTECH-04`)** | **Falta de Ofuscación de Bytecode R8/ProGuard (`CWE-693`):** Regla **NO BLOQUEANTE** (observación técnica para endurecimiento MASVS-R). |
| **RN-05 (`FINTECH-05`)** | **Almacenamiento Local de Datos sin Cifrar (`CWE-312`):** Regla **BLOQUEANTE** (`RECHAZADO`). Protege datos personales según Ley N° 29733 y SBS. |
| **RN-06 (Idempotencia ETL)** | Todo registro cargado al Data Warehouse debe usar clave determinista `SHA-256` (`ON CONFLICT DO UPDATE`), garantizando 0 duplicados. |
| **RN-07 (Priorización ROSI)** | El backlog de mitigación se ordena descendentemente por el ratio **Soles Salvados por cada S/. 1.00 Invertido**. |
| **RN-08 (Semáforo de Riesgo)** | `< S/. 80,000` Verde (Tolerable), `S/. 80,000 – S/. 300,000` Amarillo (Moderado), `> S/. 300,000` Rojo (Crítico Bloqueante). |
| **RN-09 (Alineación ODS)** | Toda evaluación activa fija **ODS 9 y ODS 16**, asignando dinámicamente **ODS 8** (Fintech), **ODS 3** (Salud) u **ODS 4** (Educación). |

---

## V. Fase de Desarrollo

### 1. Perfiles de Usuario
- **Analista DevSecOps:** Operador técnico de escaneos, comparativas APK y remediación.
- **Gerente / CISO:** Decisor financiero que consume Dashboards BI, Monte Carlo, ROSI y reportes PDF vía RAG.
- **Auditor SBS:** Validador de cumplimiento regulatorio (`FINTECH-01..05`) y sostenibilidad ODS.
- **Agente Móvil / Cliente MCP:** Consumidor automatizado vía REST API o JSON-RPC 2.0.

### 2. Modelo Conceptual

#### a) Diagrama de Paquetes
```mermaid
flowchart TB
    subgraph APP["Paquete Raíz: app"]
        COMMON["app.common\n(constants, severity)"]
        DASH["app.dashboard\n(models, controllers, views, services, config)"]
        API["app.api\n(main, auth, limiter, routes, schemas, services)"]
        DWH["app.dwh\n(etl_pipeline, schema_dwh)"]
        MCP["app.mcp\n(server JSON-RPC 2.0)"]
    end
    DASH --> COMMON
    API --> COMMON
    API --> DASH
    DWH --> DASH
    MCP --> DASH
```

#### b) Diagramas de Casos de Uso (General e Individuales por Caso de Uso)

**Diagrama General de Casos de Uso:** *(Ver [diagramas/02_casos_de_uso.puml](diagramas/02_casos_de_uso.puml) y [diagramas/02_casos_de_uso.mmd](diagramas/02_casos_de_uso.mmd)).*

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

A continuación se presenta cada **Caso de Uso con su diagrama individual por separado** (disponibles también en `diagramas/casos_de_uso/` en formatos `.mmd` y `.puml`):

##### CU-01: Autenticarse y Gestionar Sesión (`PBKDF2`)
*(Archivos: [CU-01_autenticacion.mmd](diagramas/casos_de_uso/CU-01_autenticacion.mmd) | [CU-01_autenticacion.puml](diagramas/casos_de_uso/CU-01_autenticacion.puml))*
```mermaid
flowchart LR
    DEV["Analista DevSecOps"] --> CU01(["CU-01: Autenticarse y Gestionar Sesión (PBKDF2)"])
    GER["Gerente / CISO"] --> CU01
    AUD["Auditor SBS"] --> CU01
    CU01 -.->|"extend"| OBS(["Observatorio Público Pre-Login"])
```

##### CU-02: Subir y Analizar APK (`SAST + OWASP MASVS v2`)
*(Archivos: [CU-02_analizar_apk.mmd](diagramas/casos_de_uso/CU-02_analizar_apk.mmd) | [CU-02_analizar_apk.puml](diagramas/casos_de_uso/CU-02_analizar_apk.puml))*
```mermaid
flowchart LR
    DEV["Analista DevSecOps"] --> CU02(["CU-02: Subir y Analizar APK (SAST + OWASP MASVS v2)"])
    CU02 -.->|"include"| CU04(["CU-04: Evaluar Reglas SBS N° 504-2021"])
    CU05(["CU-05: Simular Riesgo FAIR + Monte Carlo"]) -.->|"extend"| CU02
```

##### CU-03: Comparar Versiones de APK
*(Archivos: [CU-03_comparar_versiones_apk.mmd](diagramas/casos_de_uso/CU-03_comparar_versiones_apk.mmd) | [CU-03_comparar_versiones_apk.puml](diagramas/casos_de_uso/CU-03_comparar_versiones_apk.puml))*
```mermaid
flowchart LR
    DEV["Analista DevSecOps"] --> CU03(["CU-03: Comparar Versiones de APK (Diff Seguridad)"])
    EXP(["Exportar Informe Comparativo Markdown"]) -.->|"extend"| CU03
```

##### CU-04: Evaluar Cumplimiento Normativo `SBS N° 504-2021`
*(Archivos: [CU-04_cumplimiento_sbs.mmd](diagramas/casos_de_uso/CU-04_cumplimiento_sbs.mmd) | [CU-04_cumplimiento_sbs.puml](diagramas/casos_de_uso/CU-04_cumplimiento_sbs.puml))*
```mermaid
flowchart LR
    AUD["Auditor SBS"] --> CU04(["CU-04: Evaluar Cumplimiento Normativo SBS N° 504-2021"])
    DEV["Analista DevSecOps"] --> CU04
    CU04 -.->|"include"| DICT(["Emitir Dictamen APROBADO / CONDICIONADO / RECHAZADO"])
```

##### CU-05: Simular Riesgo Financiero (`FAIR + Monte Carlo`)
*(Archivos: [CU-05_simular_fair_montecarlo.mmd](diagramas/casos_de_uso/CU-05_simular_fair_montecarlo.mmd) | [CU-05_simular_fair_montecarlo.puml](diagramas/casos_de_uso/CU-05_simular_fair_montecarlo.puml))*
```mermaid
flowchart LR
    GER["Gerente / CISO"] --> CU05(["CU-05: Simular Riesgo Financiero (FAIR + Monte Carlo)"])
    CU05 -.->|"include"| PERT(["Calcular Percentiles P10 / P50 / P90 (10,000 iter)"])
```

##### CU-06: Priorizar Backlog por Retorno `ROSI`
*(Archivos: [CU-06_priorizar_rosi.mmd](diagramas/casos_de_uso/CU-06_priorizar_rosi.mmd) | [CU-06_priorizar_rosi.puml](diagramas/casos_de_uso/CU-06_priorizar_rosi.puml))*
```mermaid
flowchart LR
    GER["Gerente / CISO"] --> CU06(["CU-06: Priorizar Backlog por Retorno ROSI"])
    DEV["Analista DevSecOps"] --> CU06
    INAC(["Calcular Costo de Inacción a 30 días"]) -.->|"extend"| CU06
```

##### CU-07: Visualizar 4 Dashboards BI y 7 Reportes Temporales
*(Archivos: [CU-07_dashboards_reportes_bi.mmd](diagramas/casos_de_uso/CU-07_dashboards_reportes_bi.mmd) | [CU-07_dashboards_reportes_bi.puml](diagramas/casos_de_uso/CU-07_dashboards_reportes_bi.puml))*
```mermaid
flowchart LR
    GER["Gerente / CISO"] --> CU07(["CU-07: Visualizar 4 Dashboards BI y 7 Reportes Temporales"])
    AUD["Auditor SBS"] --> CU07
    CU07 -.->|"include"| FIL(["Filtrar por Año / Mes / Día (dim_tiempo)"])
```

##### CU-08: Consultar Asistente RAG Híbrido y Exportar PDF
*(Archivos: [CU-08_asistente_rag_pdf.mmd](diagramas/casos_de_uso/CU-08_asistente_rag_pdf.mmd) | [CU-08_asistente_rag_pdf.puml](diagramas/casos_de_uso/CU-08_asistente_rag_pdf.puml))*
```mermaid
flowchart LR
    GER["Gerente / CISO"] --> CU08(["CU-08: Consultar Asistente RAG Híbrido (BM25 + Qdrant)"])
    DEV["Analista DevSecOps"] --> CU08
    PDF(["Exportar Reporte Ejecutivo PDF (ReportLab)"]) -.->|"extend"| CU08
```

##### CU-09: Consultar Costos Cloud FinOps (`Terraform / Infracost`)
*(Archivos: [CU-09_costos_iac_finops.mmd](diagramas/casos_de_uso/CU-09_costos_iac_finops.mmd) | [CU-09_costos_iac_finops.puml](diagramas/casos_de_uso/CU-09_costos_iac_finops.puml))*
```mermaid
flowchart LR
    GER["Gerente / CISO"] --> CU09(["CU-09: Consultar Costos Cloud FinOps (Terraform / Infracost)"])
    CU09 -.->|"include"| CMP(["Comparar Ambientes dev / staging / prod vs AKS/IaaS"])
```

##### CU-10: Evaluar Alineación ODS (`map_categoria_ods`)
*(Archivos: [CU-10_alineacion_ods.mmd](diagramas/casos_de_uso/CU-10_alineacion_ods.mmd) | [CU-10_alineacion_ods.puml](diagramas/casos_de_uso/CU-10_alineacion_ods.puml))*
```mermaid
flowchart LR
    GER["Gerente / CISO"] --> CU10(["CU-10: Evaluar Alineación ODS (map_categoria_ods)"])
    AUD["Auditor SBS"] --> CU10
    CU10 -.->|"include"| IND(["Calcular Indicador % Apps MASVS L1"])
```

##### CU-11: Enviar Telemetría y Hallazgos vía API REST
*(Archivos: [CU-11_ingesta_api_rest.mmd](diagramas/casos_de_uso/CU-11_ingesta_api_rest.mmd) | [CU-11_ingesta_api_rest.puml](diagramas/casos_de_uso/CU-11_ingesta_api_rest.puml))*
```mermaid
flowchart LR
    MOB["Agente Móvil Android"] --> CU11(["CU-11: Enviar Telemetría y Hallazgos vía API REST"])
    CU11 -.->|"include"| JWT(["Validar Bearer JWT y Rate Limit (slowapi)"])
```

##### CU-12: Invocar Herramientas MCP (`JSON-RPC 2.0`)
*(Archivos: [CU-12_herramientas_mcp.mmd](diagramas/casos_de_uso/CU-12_herramientas_mcp.mmd) | [CU-12_herramientas_mcp.puml](diagramas/casos_de_uso/CU-12_herramientas_mcp.puml))*
```mermaid
flowchart LR
    MCP["Cliente IA / MCP (Claude, Cursor, Antigravity)"] --> CU12(["CU-12: Invocar Herramientas MCP (JSON-RPC 2.0 stdio)"])
    CU12 -.->|"include"| CU08(["CU-08: Consultar RAG / Generar PDF"])
```

#### c) Escenarios de Caso de Uso (Narrativa y Diagrama Detallado por Escenario)

##### Escenario CU-01: Autenticarse y Gestionar Sesión (`PBKDF2`)
- **Actores:** Analista DevSecOps, Gerente / CISO, Auditor SBS.
- **Precondiciones:** Usuario registrado en la tabla `usuarios` de Supabase (o acceso anónimo al Observatorio Público).
- **Flujo Principal:** 1) Ingresa correo y contraseña en `DashboardView`. 2) `DashboardController` consulta `SupabaseModel`. 3) Verifica el hash `PBKDF2-HMAC-SHA256` (260,000 iteraciones). 4) Habilita los módulos correspondientes al rol.
- **Flujo Alternativo:** Si selecciona *Observatorio Público*, accede en modo solo lectura pre-login; si las credenciales fallan, se rechaza el acceso sin revelar detalles internos.
```mermaid
flowchart TB
    S1(["Inicio: Acceso a AnzenCore"]) --> D1{"¿Modo de acceso?"}
    D1 -->|"Observatorio Público"| O1["Cargar métricas sectoriales agregadas (Pre-Login)"]
    D1 -->|"Inicio de Sesión"| I1["Ingresar email y password en DashboardView"]
    I1 --> I2["Consultar registro en SupabaseModel (tabla usuarios)"]
    I2 --> D2{"¿Hash PBKDF2-HMAC-SHA256\n(260k iter) válido?"}
    D2 -->|"Sí"| OK["Crear sesión autenticada y habilitar Suite BI según rol"]
    D2 -->|"No"| ERR["Mostrar error genérico y registrar intento"]
    O1 --> FIN(["Fin"])
    OK --> FIN
    ERR --> FIN
```

##### Escenario CU-02: Subir y Analizar APK (`SAST + OWASP MASVS v2`)
- **Actor Principal:** Analista DevSecOps.
- **Precondiciones:** Sesión autenticada en Streamlit o token Bearer JWT válido en `/api/analizar`.
- **Flujo Principal:** 1) Carga archivo `.apk`. 2) `ApkAnalyzer` descomprime ZIP, parsea `AndroidManifest.xml`, verifica certificados `META-INF/` y escanea `classes.dex`/`.so`. 3) `ClasificadorOwaspCvss` mapea 22 tipologías a `CWE`, `OWASP Mobile 2024`, `MASVS v2` y `CVSS v3.1`. 4) `SecurityMetricsService` calcula Security Score (0–100) y WRI. 5) Persiste en Supabase y dispara carga al DWH.
- **Flujo Alternativo:** Si el archivo no es un ZIP/APK válido, se detiene el proceso y se informa el error de formato.
```mermaid
flowchart TB
    S2(["Inicio: Carga de archivo .APK"]) --> V1{"¿Binario ZIP/APK\nválido?"}
    V1 -->|"No"| E1["Notificar archivo corrupto o formato inválido"]
    V1 -->|"Sí"| A1["ApkAnalyzer: Extraer Manifest, META-INF, permisos y classes.dex"]
    A1 --> A2["Detectar secretos, SQLite, WebView, TLS, Pinning y Root/Frida"]
    A2 --> A3["ClasificadorOwaspCvss: Mapear CWE, MASVS v2 y CVSS v3.1"]
    A3 --> A4["SecurityMetricsService: Calcular Security Score (0-100) y WRI"]
    A4 --> A5["Persistir en Supabase OLTP + Upsert Star Schema DWH"]
    A5 --> FIN2(["Fin: Reporte SAST disponible"])
    E1 --> FIN2
```

##### Escenario CU-03: Comparar Versiones de APK (`Diff Seguridad`)
- **Actor Principal:** Analista DevSecOps.
- **Precondiciones:** Al menos un escaneo previo en historial o dos binarios `.apk` disponibles.
- **Flujo Principal:** 1) Selecciona modo (`Historial vs. Historial`, `Historial vs. Nuevo APK` o `2 APKs al vuelo`). 2) `ApkVersionComparator` obtiene hallazgos de Versión A y Versión B. 3) Clasifica hallazgos en `Resueltos`, `Nuevos` y `Persistentes`. 4) Calcula `Δ Security Score`, `Δ CVSS`, `Δ WRI`, `Δ Esfuerzo SLA` y diff de permisos. 5) Genera informe comparativo descargable en Markdown.
```mermaid
flowchart TB
    S3(["Inicio: Abrir Comparador de Versiones APK"]) --> M1{"¿Modo de comparación?"}
    M1 -->|"Historial vs Historial"| H1["Consultar scan_A y scan_B en Supabase"]
    M1 -->|"Historial vs Nuevo APK"| H2["Consultar scan_A + ejecutar ApkAnalyzer en APK_B"]
    M1 -->|"2 APKs al vuelo"| H3["Ejecutar ApkAnalyzer en APK_A y APK_B"]
    H1 & H2 & H3 --> C1["Clasificar hallazgos: Resueltos / Nuevos / Persistentes"]
    C1 --> C2["Calcular Δ Security Score, Δ CVSS, Δ WRI y Δ SLA"]
    C2 --> D1{"¿Descargar informe?"}
    D1 -->|"Sí"| MD["Exportar comparativa en formato Markdown (.md)"]
    D1 -->|"No"| FIN3(["Fin: Visualización en pantalla"])
    MD --> FIN3
```

##### Escenario CU-04: Evaluar Cumplimiento Normativo `SBS N° 504-2021`
- **Actores:** Auditor SBS, Analista DevSecOps.
- **Precondiciones:** Hallazgos técnicos extraídos del APK.
- **Flujo Principal:** 1) `EvaluadorReglasFintech` carga reglas `FINTECH-01` a `FINTECH-05`. 2) Evalúa si existen hallazgos bloqueantes (`FINTECH-01` secretos, `FINTECH-02` pinning, `FINTECH-05` cifrado local) o condicionantes (`FINTECH-03` root/hooking). 3) Emite dictamen `RECHAZADO`, `APROBADO CONDICIONADO` o `APROBADO`. 4) Registra el dictamen en `DIM_APLICACION_APK`.
```mermaid
flowchart TB
    S4(["Inicio: Hallazgos del APK"]) --> R1["EvaluadorReglasFintech: Cargar FINTECH-01..05 (SBS N° 504-2021)"]
    R1 --> D1{"¿Falla FINTECH-01, 02 o 05\n(Reglas Bloqueantes)?"}
    D1 -->|"Sí"| B1["Dictamen: RECHAZADO (Bloqueo de Pase a Producción)"]
    D1 -->|"No"| D2{"¿Falla FINTECH-03\n(Detección Root/Frida)?"}
    D2 -->|"Sí"| B2["Dictamen: APROBADO CONDICIONADO (Con SLA)"]
    D2 -->|"No"| B3["Dictamen: APROBADO (Cumple controles críticos SBS)"]
    B1 & B2 & B3 --> P1["Actualizar dictamen_sbs en DIM_APLICACION_APK"]
    P1 --> FIN4(["Fin"])
```

##### Escenario CU-05: Simular Riesgo Financiero (`FAIR + Monte Carlo`)
- **Actor Principal:** Gerente / CISO.
- **Precondiciones:** APK analizado con hallazgos clasificados.
- **Flujo Principal:** 1) `ModeloFinancieroFAIR` calcula SLE en 6 componentes en PEN (UIT 2026 = S/. 5,350) y ARO base. 2) `SimuladorMonteCarlo` fija semilla reproducible y ejecuta 10,000 iteraciones con distribución Beta-PERT ($\lambda=4$). 3) Extrae percentiles `P10` (optimista), `P50` (esperado) y `P90` (catastrófico). 4) Evalúa Semáforo de Riesgo Global (`< 80k` Verde, `80k-300k` Amarillo, `> 300k` Rojo).
```mermaid
flowchart TB
    S5(["Inicio: Selección de APK / Portafolio"]) --> F1["ModeloFinancieroFAIR: Calcular SLE (6 rubros PEN) + ARO"]
    F1 --> F2["SimuladorMonteCarlo: Generar semilla reproducible"]
    F2 --> F3["Ejecutar 10,000 iteraciones Beta-PERT (λ=4)"]
    F3 --> F4["Extraer percentiles ALE P10, P50 y P90"]
    F4 --> D1{"¿ALE P50 según apetito\nde riesgo?"}
    D1 -->|"< S/. 80,000"| G1["Semáforo VERDE (Tolerable)"]
    D1 -->|"S/. 80k - 300k"| G2["Semáforo AMARILLO (Moderado)"]
    D1 -->|"> S/. 300,000"| G3["Semáforo ROJO (Crítico Bloqueante)"]
    G1 & G2 & G3 --> P1["Guardar en FACT_HALLAZGOS_FINANCIEROS"]
    P1 --> FIN5(["Fin"])
```

##### Escenario CU-06: Priorizar Backlog por Retorno `ROSI`
- **Actores:** Gerente / CISO, Analista DevSecOps.
- **Precondiciones:** Escenarios ALE calculados y tarifas configuradas (DevSecOps S/. 95/h).
- **Flujo Principal:** 1) `CalculadoraROSI` calcula costo de remediación por hallazgo, pérdida evitada ($\Delta\text{ALE}$) y porcentaje ROSI. 2) Ordena descendentemente por **Soles Salvados por cada S/. 1.00 Invertido**. 3) `AnaliticaAvanzada` proyecta el Costo de Inacción a 30 días para la prioridad #1. 4) El Gerente aprueba la inversión presupuestaria.
```mermaid
flowchart TB
    S6(["Inicio: Abrir Panel de Decisiones"]) --> C1["CalculadoraROSI: Calcular Costo Parche, ΔALE y ROSI%"]
    C1 --> C2["Ordenar backlog por Soles Salvados / S/. 1.00 Invertido"]
    C2 --> C3["AnaliticaAvanzada: Proyectar Costo de Inacción (30 días)"]
    C3 --> D1{"¿Gerencia aprueba\npresupuesto?"}
    D1 -->|"Sí"| A1["Registrar aprobación de mitigación en DWH"]
    D1 -->|"No"| A2["Mantener en cola de riesgo aceptado/postergado"]
    A1 & A2 --> FIN6(["Fin"])
```

##### Escenario CU-07: Visualizar 4 Dashboards BI y 7 Reportes Temporales
- **Actores:** Gerente / CISO, Auditor SBS.
- **Precondiciones:** Datos consolidados en el Star Schema y vistas Gold.
- **Flujo Principal:** 1) Selecciona Dashboard (`Gerencia`, `Negocio/CMI`, `Técnico`, `Decisiones`) y filtros temporales (`Año`, `Mes`, `Día` en `dim_tiempo`). 2) `DWHClient` consulta vistas `vw_gold_*` (caché TTL 30s). 3) `ReportesTiempoService` genera los 7 reportes temporales. 4) `AnaliticaAvanzada` ejecuta los 4 pilares (Forecasting, Z-Score, Grafos Kill Chain, Costo Inacción).
```mermaid
flowchart TB
    S7(["Inicio: Seleccionar Dashboard BI o Reporte Temporal"]) --> F1["Aplicar filtros Año / Mes / Día (dim_tiempo)"]
    F1 --> D1{"¿Datos en caché\nTTL 30s?"}
    D1 -->|"Sí"| C1["Recuperar snapshot en memoria"]
    D1 -->|"No"| C2["DWHClient: Consultar vistas vw_gold_* en Supabase"]
    C1 & C2 --> R1["ReportesTiempoService + AnaliticaAvanzada (4 Pilares)"]
    R1 --> R2["Renderizar gráficos Plotly, Radar MASVS, CMI y Kill Chain"]
    R2 --> FIN7(["Fin"])
```

##### Escenario CU-08: Consultar Asistente RAG Híbrido y Exportar PDF
- **Actores:** Gerente / CISO, Analista DevSecOps.
- **Precondiciones:** Índice RAG y colección `anzencore_rag_docs` en Qdrant sincronizados.
- **Flujo Principal:** 1) Formula consulta en lenguaje natural. 2) `RagAssistantService` contextualiza el historial multi-turno y detecta intenciones/filtros. 3) Ejecuta búsqueda paralela `Okapi BM25` + `QdrantVectorStore 384D`. 4) Aplica fusión `RRF (k=60)` y reranking `MMR`. 5) Si detecta solicitud de PDF, `ReportExportService` genera el PDF ejecutivo con `ReportLab`; caso contrario devuelve respuesta grounded con citas `[doc_id]`.
```mermaid
flowchart TB
    S8(["Inicio: Pregunta en Lenguaje Natural"]) --> R1["Contextualizar historial multi-turno y detectar filtros"]
    R1 --> D1{"¿Consulta dentro\ndel dominio?"}
    D1 -->|"No"| OUT["Responder fuera_de_dominio sin alucinar"]
    D1 -->|"Sí"| P1["Búsqueda Híbrida: Okapi BM25 + Qdrant 384D"]
    P1 --> P2["Fusión RRF (k=60) + Reranking MMR"]
    P2 --> D2{"¿Solicita reporte\nejecutivo PDF?"}
    D2 -->|"Sí"| PDF["ReportExportService: Generar PDF ReportLab"]
    D2 -->|"No"| TXT["Devolver respuesta grounded con citas [doc_id]"]
    OUT & PDF & TXT --> FIN8(["Fin"])
```

##### Escenario CU-09: Consultar Costos Cloud FinOps (`Terraform / Infracost`)
- **Actor Principal:** Gerente / CISO.
- **Precondiciones:** Descriptores `infracost.yml`, `infracost-usage.yml` y `cost-report.json` disponibles.
- **Flujo Principal:** 1) Accede al módulo *Costos IaC (FinOps)*. 2) `IaCCostService` lee los costos por recurso de `dev` (\$5.25), `staging` (\$14.63) y `prod` (\$59.85). 3) Convierte a PEN (`TC = 3.75`) y calcula ahorro frente a AKS (64.5%) e IaaS (75.6%).
```mermaid
flowchart TB
    S9(["Inicio: Abrir módulo Costos IaC (FinOps)"]) --> I1["IaCCostService: Leer infracost.yml y cost-report.json"]
    I1 --> I2["Calcular totales por ambiente (dev, staging, prod) en USD y PEN"]
    I2 --> I3["Comparar vs Cluster AKS ($168.40) y VMs IaaS ($245.00)"]
    I3 --> I4["Renderizar tablas de recursos Terraform y métricas de ahorro"]
    I4 --> FIN9(["Fin"])
```

##### Escenario CU-10: Evaluar Alineación ODS (`map_categoria_ods`)
- **Actores:** Gerente / CISO, Auditor SBS.
- **Precondiciones:** Tabla `map_categoria_ods` poblada y controles MASVS v2 evaluados.
- **Flujo Principal:** 1) Selecciona sector económico (`Fintech`, `Salud` o `Educación`). 2) `MapeadorODS` fija **ODS 9** y **ODS 16** y asigna el ODS sectorial (**ODS 8**, **ODS 3** u **ODS 4**). 3) Calcula el indicador propio `% de apps del sector que cumplen MASVS L1` y muestra la brecha frente a la meta (85%).
```mermaid
flowchart TB
    S10(["Inicio: Abrir pestaña Sostenibilidad ODS"]) --> O1["Seleccionar sector: Fintech / Salud / Educación"]
    O1 --> O2["MapeadorODS: Consultar tabla map_categoria_ods"]
    O2 --> O3["Fijar ODS 9 y ODS 16 + asignar ODS sectorial (8 / 3 / 4)"]
    O3 --> O4["Calcular indicador '% apps del sector que cumplen MASVS L1'"]
    O4 --> FIN10(["Fin: Mostrar matriz ODS y brecha vs meta 85%"])
```

##### Escenario CU-11: Enviar Telemetría y Hallazgos vía API REST
- **Actor Principal:** Agente Móvil Android / Pipeline CI-CD.
- **Precondiciones:** Token Bearer JWT válido y conectividad HTTPS hacia FastAPI.
- **Flujo Principal:** 1) Envía petición `POST /api/v1/reports` o `POST /api/analizar`. 2) `SlowAPI` verifica límite de tasa (`10/min` o `5/min`). 3) Middleware valida Bearer JWT. 4) Esquemas `Pydantic` validan el payload y registran resultados en Supabase.
```mermaid
flowchart TB
    S11(["Inicio: Petición HTTPS a FastAPI"]) --> L1{"¿Dentro del límite\nSlowAPI?"}
    L1 -->|"No"| E429["HTTP 429 Too Many Requests"]
    L1 -->|"Sí"| A1{"¿Bearer JWT\nválido?"}
    A1 -->|"No"| E401["HTTP 401 Unauthorized"]
    A1 -->|"Sí"| P1["Validar payload Pydantic y procesar reporte / análisis APK"]
    P1 --> P2["Guardar en Supabase y responder HTTP 200/201"]
    E429 & E401 & P2 --> FIN11(["Fin"])
```

##### Escenario CU-12: Invocar Herramientas MCP (`stdio`)
- **Actor Principal:** Cliente IA / MCP (Claude Desktop, Cursor, VS Code, Antigravity).
- **Precondiciones:** Servidor `python -m app.mcp.server` iniciado por el cliente MCP.
- **Flujo Principal:** 1) Cliente solicita `tools/list` y `resources/list`. 2) Invoca `tools/call` sobre una de las 7 herramientas (`consultar_rag`, `consultar_reportes_temporales`, `consultar_metricas_seguridad`, `consultar_costos_iac`, `consultar_cumplimiento_ods`, `generar_reporte_pdf`, `consultar_reporte_apks`). 3) `app.mcp.server` ejecuta el servicio correspondiente y responde por `stdout` en formato `JSON-RPC 2.0`.
```mermaid
flowchart TB
    S12(["Inicio: Cliente MCP conecta por stdio"]) --> M1["Handshake JSON-RPC 2.0: tools/list & resources/list"]
    M1 --> M2["Cliente invoca tools/call (nombre_herramienta, params)"]
    M2 --> D1{"¿Tipo de herramienta?"}
    D1 -->|"RAG / PDF"| H1["Ejecutar RagAssistantService / ReportExportService"]
    D1 -->|"BI / FinOps / ODS"| H2["Ejecutar ReportesTiempo / IaCCost / MapeadorODS"]
    H1 & H2 --> R1["Serializar resultado JSON-RPC 2.0 y enviar por stdout"]
    R1 --> FIN12(["Fin"])
```

### 3. Modelo Lógico

#### a) Análisis de Objetos (Patrón BCE: Boundary – Control – Entity)
- **Objetos Frontera (*Boundary*):** `DashboardView` (`render_dash_gerencia`, `render_dash_negocio`, `render_dash_tecnico`, `render_dash_decisiones`), Endpoints `FastAPI` (`health`, `reports`, `chat`, `analizar`), `McpServer` (`stdio`).
- **Objetos Control (*Control*):** `DashboardController`, `ApkAnalyzer`, `ApkVersionComparator`, `ClasificadorOwaspCvss`, `EvaluadorReglasFintech`, `ModeloFinancieroFAIR`, `SimuladorMonteCarlo`, `CalculadoraROSI`, `AnaliticaAvanzada`, `RagAssistantService`, `IaCCostService`, `ETLAutomatizado`.
- **Objetos Entidad (*Entity*):** `SupabaseModel`, `ApkScan`, `ApkFinding`, `FactHallazgoFinanciero`, `DimTiempo`, `DimAplicacion`, `DimTaxonomia`, `DimReglaFintech`, `MapCategoriaODS`, `QdrantVectorStore`.

```mermaid
flowchart LR
    subgraph BOUNDARY["Objetos Frontera (Boundary)"]
        B1["DashboardView (Streamlit)"]
        B2["FastAPI Routers"]
        B3["McpServer (stdio)"]
    end

    subgraph CONTROL["Objetos Control (Control)"]
        C1["DashboardController"]
        C2["ApkAnalyzer & Clasificador"]
        C3["EvaluadorReglasFintech"]
        C4["FAIR / MonteCarlo / ROSI"]
        C5["RagAssistantService"]
        C6["ETLAutomatizado & IaCCost"]
    end

    subgraph ENTITY["Objetos Entidad (Entity)"]
        E1["SupabaseModel (OLTP)"]
        E2["FactHallazgoFinanciero"]
        E3["Dimensiones Star Schema + ODS"]
        E4["QdrantVectorStore 384D"]
    end

    B1 --> C1
    B2 --> C2 & C5
    B3 --> C5 & C6
    C1 --> C2 & C3 & C4 & C5 & C6
    C2 & C3 --> E1
    C4 & C6 --> E2 & E3
    C5 --> E4 & E2
```

#### b) Diagramas de Actividades con Objetos (Por Flujo Principal)

##### Actividad 1: Análisis SAST, Evaluación SBS, Simulación FAIR/ROSI y Carga DWH
```mermaid
flowchart TB
    O1(["DashboardView: Recibe archivo .APK"]) --> O2["DashboardController: Valida sesión y delega análisis"]
    O2 --> O3["ApkAnalyzer: Extrae Manifest, certificados y classes.dex"]
    O3 --> O4["ClasificadorOwaspCvss: Asigna CWE, MASVS v2 y CVSS v3.1"]
    O4 --> O5["EvaluadorReglasFintech: Evalúa SBS N° 504-2021 (FINTECH-01..05)"]
    O5 --> O6["ModeloFinancieroFAIR + SimuladorMonteCarlo: Calcula SLE y ALE (P10/P50/P90)"]
    O6 --> O7["CalculadoraROSI: Prioriza backlog por Soles Salvados"]
    O7 --> O8["ETLAutomatizado + SupabaseModel: Upsert Star Schema + Qdrant 384D"]
    O8 --> O9(["DashboardView: Renderiza 4 Dashboards BI y PDF"])
```

##### Actividad 2: Comparación de Versiones APK (`ApkVersionComparator`)
```mermaid
flowchart TB
    V1(["DashboardView: Selecciona Versión A y Versión B"]) --> V2["ApkVersionComparator: Obtiene hallazgos de SupabaseModel o ApkAnalyzer"]
    V2 --> V3["ApkVersionComparator: Ejecuta diff de hallazgos y permisos peligrosos"]
    V3 --> V4["SecurityMetricsService: Calcula Δ Security Score, Δ CVSS, Δ WRI y Δ SLA"]
    V4 --> V5(["DashboardView: Muestra Resueltos/Nuevos/Persistentes y descarga .md"])
```

##### Actividad 3: Consulta Conversacional RAG Híbrido y Exportación PDF
```mermaid
flowchart TB
    R1(["DashboardView / FastAPI / MCP: Recibe pregunta"]) --> R2["RagAssistantService: Contextualiza historial e intenciones"]
    R2 --> R3["Okapi BM25 + QdrantVectorStore: Recuperación léxica y vectorial 384D"]
    R3 --> R4["RagAssistantService: Fusión RRF (k=60) + Reranking MMR"]
    R4 --> D1{"¿Exportar PDF?"}
    D1 -->|"Sí"| R5["ReportExportService: Genera PDF ejecutivo ReportLab"]
    D1 -->|"No"| R6["RagAssistantService: Formatea respuesta grounded con citas [doc_id]"]
    R5 & R6 --> R7(["Cliente: Recibe respuesta o descarga PDF"])
```

##### Actividad 4: Pipeline ETL Nocturno y Arquitectura Medallón (`02:00 UTC`)
```mermaid
flowchart TB
    E1(["GitHub Actions Cron / Azure Event Grid: Dispara ETL"]) --> E2["ETLAutomatizado: Extrae APKs, JSON crudos y manifiestos (Capa Bronze)"]
    E2 --> E3["ETLAutomatizado: Limpia, deduplica y enriquece Parquet Snappy (Capa Silver)"]
    E3 --> E4["DWHClient + MapeadorODS: Upsert idempotente SHA-256 en Star Schema (Capa Gold)"]
    E4 --> E5(["QdrantVectorStore: Sincroniza snapshot JSON y embeddings 384D"])
```

#### c) Diagramas de Secuencia (Uno por cada Caso de Uso)
Todos los diagramas de secuencia individuales se encuentran en `diagramas/secuencias/` en formatos `.mmd` y `.puml`:

##### Secuencia CU-01: Autenticarse y Gestionar Sesión (`PBKDF2`)
*(Archivos: [SEC-01_autenticacion.mmd](diagramas/secuencias/SEC-01_autenticacion.mmd) | [SEC-01_autenticacion.puml](diagramas/secuencias/SEC-01_autenticacion.puml))*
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

##### Secuencia CU-02: Subir y Analizar APK (`SAST + OWASP MASVS v2`)
*(Archivos: [SEC-02_analizar_apk.mmd](diagramas/secuencias/SEC-02_analizar_apk.mmd) | [SEC-02_analizar_apk.puml](diagramas/secuencias/SEC-02_analizar_apk.puml))*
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

    D->>UI: Sube archivo binario .APK
    UI->>CTL: analizar_y_registrar_apk(bytes, filename)
    CTL->>APK: analizar_apk(bytes)
    APK-->>CTL: Metadatos + hallazgos crudos + permisos
    CTL->>CLS: clasificar_hallazgos(hallazgos)
    CLS-->>CTL: CWE + OWASP Mobile 2024 + MASVS v2 + CVSS v3.1
    CTL->>MET: calcular_metricas(hallazgos)
    MET-->>CTL: Security Score (0-100), Nota (A+-F), WRI
    CTL->>DB: INSERT apk_scans, apk_findings, apk_permissions
    DB-->>CTL: Confirmación scan_id
    CTL-->>UI: Renderiza reporte SAST
    UI-->>D: Visualización de hallazgos
```

##### Secuencia CU-03: Comparar Versiones de APK
*(Archivos: [SEC-03_comparar_versiones_apk.mmd](diagramas/secuencias/SEC-03_comparar_versiones_apk.mmd) | [SEC-03_comparar_versiones_apk.puml](diagramas/secuencias/SEC-03_comparar_versiones_apk.puml))*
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
    UI-->>D: Muestra evolución y descarga .md
```

##### Secuencia CU-04: Evaluar Cumplimiento Normativo `SBS N° 504-2021`
*(Archivos: [SEC-04_cumplimiento_sbs.mmd](diagramas/secuencias/SEC-04_cumplimiento_sbs.mmd) | [SEC-04_cumplimiento_sbs.puml](diagramas/secuencias/SEC-04_cumplimiento_sbs.puml))*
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
    UI-->>A: Semáforo normativo y detalle SBS
```

##### Secuencia CU-05: Simular Riesgo Financiero (`FAIR + Monte Carlo`)
*(Archivos: [SEC-05_simular_fair_montecarlo.mmd](diagramas/secuencias/SEC-05_simular_fair_montecarlo.mmd) | [SEC-05_simular_fair_montecarlo.puml](diagramas/secuencias/SEC-05_simular_fair_montecarlo.puml))*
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

##### Secuencia CU-06: Priorizar Backlog por Retorno `ROSI`
*(Archivos: [SEC-06_priorizar_rosi.mmd](diagramas/secuencias/SEC-06_priorizar_rosi.mmd) | [SEC-06_priorizar_rosi.puml](diagramas/secuencias/SEC-06_priorizar_rosi.puml))*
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
    UI-->>G: Confirmación
```

##### Secuencia CU-07: Visualizar 4 Dashboards BI y 7 Reportes Temporales
*(Archivos: [SEC-07_dashboards_reportes_bi.mmd](diagramas/secuencias/SEC-07_dashboards_reportes_bi.mmd) | [SEC-07_dashboards_reportes_bi.puml](diagramas/secuencias/SEC-07_dashboards_reportes_bi.puml))*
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
    UI-->>U: Renderiza gráficos Plotly y CMI
```

##### Secuencia CU-08: Consultar Asistente RAG Híbrido y Exportar PDF
*(Archivos: [SEC-08_asistente_rag_pdf.mmd](diagramas/secuencias/SEC-08_asistente_rag_pdf.mmd) | [SEC-08_asistente_rag_pdf.puml](diagramas/secuencias/SEC-08_asistente_rag_pdf.puml))*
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
    UI-->>U: Entrega resultado
```

##### Secuencia CU-09: Consultar Costos Cloud FinOps (`Terraform / Infracost`)
*(Archivos: [SEC-09_costos_iac_finops.mmd](diagramas/secuencias/SEC-09_costos_iac_finops.mmd) | [SEC-09_costos_iac_finops.puml](diagramas/secuencias/SEC-09_costos_iac_finops.puml))*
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
    UI-->>G: Visualización FinOps
```

##### Secuencia CU-10: Evaluar Alineación ODS (`map_categoria_ods`)
*(Archivos: [SEC-10_alineacion_ods.mmd](diagramas/secuencias/SEC-10_alineacion_ods.mmd) | [SEC-10_alineacion_ods.puml](diagramas/secuencias/SEC-10_alineacion_ods.puml))*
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
    UI-->>U: Renderiza matriz ODS
```

##### Secuencia CU-11: Enviar Telemetría y Hallazgos vía API REST
*(Archivos: [SEC-11_ingesta_api_rest.mmd](diagramas/secuencias/SEC-11_ingesta_api_rest.mmd) | [SEC-11_ingesta_api_rest.puml](diagramas/secuencias/SEC-11_ingesta_api_rest.puml))*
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
    API-->>M: Confirmación
```

##### Secuencia CU-12: Invocar Herramientas MCP (`stdio`)
*(Archivos: [SEC-12_herramientas_mcp.mmd](diagramas/secuencias/SEC-12_herramientas_mcp.mmd) | [SEC-12_herramientas_mcp.puml](diagramas/secuencias/SEC-12_herramientas_mcp.puml))*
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

#### d) Diagramas de Clases (Capa MVC/Servicios y Modelo de Entidades DWH)
*(Archivo PlantUML: [diagramas/09_diagrama_clases_servicios.puml](diagramas/09_diagrama_clases_servicios.puml)).*

**1. Diagrama de Clases de Aplicación y Servicios:**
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

**2. Diagrama de Clases de Entidades y Modelo Dimensional (DWH + ODS):**
```mermaid
classDiagram
    class FactHallazgoFinanciero {
        +varchar id_hecho
        +int id_tiempo
        +uuid scan_id
        +numeric cvss_base_score
        +numeric sle_esperado_pen
        +numeric ale_p10_pen
        +numeric ale_p50_pen
        +numeric ale_p90_pen
        +numeric rosi_porcentaje
    }
    class DimTiempo {
        +int id_tiempo
        +date fecha
        +int anio
        +int mes
        +int dia
    }
    class DimAplicacionApk {
        +uuid scan_id
        +varchar package_name
        +varchar version_name
        +varchar file_hash_sha256
        +varchar dictamen_sbs
    }
    class DimTaxonomiaSeguridad {
        +varchar id_taxonomia
        +varchar cwe_id
        +varchar owasp_mobile_2024
        +varchar masvs_v2_control
    }
    class DimReglaFintech {
        +varchar codigo_regla
        +boolean es_bloqueante
        +varchar articulo_sbs
    }
    class MapCategoriaODS {
        +varchar id_mapeo
        +varchar sector
        +varchar ods_primario
        +varchar ods_secundario
        +varchar ods_sectorial
    }

    FactHallazgoFinanciero --> DimTiempo
    FactHallazgoFinanciero --> DimAplicacionApk
    FactHallazgoFinanciero --> DimTaxonomiaSeguridad
    FactHallazgoFinanciero --> DimReglaFintech
    FactHallazgoFinanciero --> MapCategoriaODS
```

---

## Conclusiones
El SRS de **AnzenCore v1.0** formaliza de manera trazable los 14 requerimientos funcionales finales, 7 requerimientos no funcionales cuantificables, 9 reglas de negocio críticas (incluyendo `FINTECH-01..05` de la SBS) y los modelos conceptuales y lógicos que sustentan el desarrollo completo del sistema.

## Recomendaciones
1. Validar continuamente las reglas de negocio y casos de uso mediante la suite automatizada (`pytest`, `behave` BDD y `Playwright` UI) en cada pull request.
2. Mantener sincronizado el corpus vectorial de Qdrant (`POST /api/v1/chat/qdrant/sync`) cada vez que se incorporen nuevas reglas o reportes al Data Warehouse.

## Bibliografía y Webgrafía
- IEEE Std 830-1998. *IEEE Recommended Practice for Software Requirements Specifications*.
- OWASP Foundation. *OWASP MASVS v2.0 & Mobile Top 10 (2024)*. https://mas.owasp.org/
- Superintendencia de Banca, Seguros y AFP. *Resolución SBS N° 504-2021*.
- FastAPI & Streamlit Official Documentation. https://fastapi.tiangolo.com/ | https://docs.streamlit.io/
