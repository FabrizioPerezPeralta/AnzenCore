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

**Documento de Visión**

**Versión *1.0***

| CONTROL DE VERSIONES | | | | | |
|---|---|---|---|---|---|
| **Versión** | **Hecha por** | **Revisada por** | **Aprobada por** | **Fecha** | **Motivo** |
| 1.0 | Perez Peralta, F.; Cortez Mamani, J.; Arocutipa Arocutipa, G. | Mag. Ing. Patrick Cuadros Quiroga | Mag. Ing. Patrick Cuadros Quiroga | 14/12/2026 | Versión Final Completa del Documento de Visión |

---

# **ÍNDICE GENERAL**

1. [Introducción](#1-introducción)
   - [1.1 Propósito](#11-propósito)
   - [1.2 Alcance](#12-alcance)
   - [1.3 Definiciones, Siglas y Abreviaturas](#13-definiciones-siglas-y-abreviaturas)
   - [1.4 Referencias](#14-referencias)
   - [1.5 Visión General](#15-visión-general)
2. [Posicionamiento](#2-posicionamiento)
   - [2.1 Oportunidad de negocio](#21-oportunidad-de-negocio)
   - [2.2 Definición del problema](#22-definición-del-problema)
3. [Descripción de los Interesados y Usuarios](#3-descripción-de-los-interesados-y-usuarios)
   - [3.1 Resumen de los interesados](#31-resumen-de-los-interesados)
   - [3.2 Resumen de los usuarios](#32-resumen-de-los-usuarios)
   - [3.3 Entorno de usuario](#33-entorno-de-usuario)
   - [3.4 Perfiles de los interesados](#34-perfiles-de-los-interesados)
   - [3.5 Perfiles de los Usuarios](#35-perfiles-de-los-usuarios)
   - [3.6 Necesidades de los interesados y usuarios](#36-necesidades-de-los-interesados-y-usuarios)
4. [Vista General del Producto](#4-vista-general-del-producto)
   - [4.1 Perspectiva del producto](#41-perspectiva-del-producto)
   - [4.2 Resumen de capacidades](#42-resumen-de-capacidades)
   - [4.3 Suposiciones y dependencias](#43-suposiciones-y-dependencias)
   - [4.4 Costos y precios](#44-costos-y-precios)
   - [4.5 Licenciamiento e instalación](#45-licenciamiento-e-instalación)
5. [Características del Producto](#5-características-del-producto)
6. [Restricciones](#6-restricciones)
7. [Rangos de Calidad](#7-rangos-de-calidad)
8. [Precedencia y Prioridad](#8-precedencia-y-prioridad)
9. [Otros Requerimientos del Producto](#9-otros-requerimientos-del-producto)
   - [a) Estándares aplicables](#a-estándares-aplicables)
   - [b) Estándares legales](#b-estándares-legales)
   - [c) Estándares de comunicación](#c-estándares-de-comunicación)
   - [d) Estándares de cumplimiento de la plataforma](#d-estándares-de-cumplimiento-de-la-plataforma)
   - [e) Estándares de calidad y seguridad](#e-estándares-de-calidad-y-seguridad)
10. [Conclusiones](#10-conclusiones)
11. [Recomendaciones](#11-recomendaciones)
12. [Bibliografía y Webgrafía](#12-bibliografía-y-webgrafía)

---

## 1. Introducción

### 1.1 Propósito
El propósito de este Documento de Visión es recopilar, analizar y definir las necesidades de alto nivel, objetivos estratégicos y características fundamentales de **AnzenCore v1.0**, una plataforma de **Análisis de Vulnerabilidades Móviles (SAST) e Inteligencia de Negocios (BI)** orientada a aplicaciones Android (`.apk`), con foco principal en el sector **Banca Móvil y Fintech del Perú**. Establece un entendimiento común entre los interesados de negocio, el equipo de ciberseguridad y el equipo de ingeniería.

### 1.2 Alcance
**AnzenCore** abarca el ciclo completo desde la ingesta de un binario `.apk` (o telemetría de agente móvil) hasta la toma de decisiones ejecutivas:
- **Análisis Estático e Ingeniería Inversa (SAST):** Descompilación de `AndroidManifest.xml`, certificados `META-INF/`, `classes.dex`, librerías `.so`, detección de secretos, permisos peligrosos, fallas de criptografía/red/almacenamiento y comparador de versiones APK.
- **Clasificación y Cumplimiento Normativo:** Mapeo a **OWASP Mobile Top 10 (2024)**, **OWASP MASVS v2.0**, **CWE**, **CVSS v3.1** y reglas regulatorias **SBS N° 504-2021** (`FINTECH-01` a `FINTECH-05`).
- **Inteligencia de Negocios y Cuantificación Financiera:** Data Warehouse en estrella en Supabase PostgreSQL, Arquitectura Medallón en Azure ADLS Gen2, modelo **FAIR**, simulación **Monte Carlo (10,000 iteraciones Beta-PERT)**, **ROSI**, 4 Dashboards BI, 7 Reportes Temporales y matriz **ODS Agenda 2030**.
- **IA Conversacional y Protocolos Abiertos:** Asistente **RAG Híbrido** (Okapi BM25 + Qdrant 384D + RRF + MMR) con exportación automática a PDF y servidor **MCP (Model Context Protocol)** sobre `stdio`.

### 1.3 Definiciones, Siglas y Abreviaturas
- **ALE (*Annualized Loss Expectancy*):** Pérdida Anualizada Esperada ($\text{SLE} \times \text{ARO}$).
- **APK (*Android Package*):** Formato de paquete binario de aplicaciones Android.
- **BI (*Business Intelligence*):** Inteligencia de Negocios.
- **CMI (*Cuadro de Mando Integral*):** Balanced Scorecard con 4 perspectivas estratégicas.
- **CVSS v3.1:** *Common Vulnerability Scoring System*, escala estándar de severidad $[0.0, 10.0]$.
- **CWE:** *Common Weakness Enumeration*, catálogo estándar de debilidades de software.
- **DWH:** *Data Warehouse* (esquema dimensional en estrella bajo metodología Ralph Kimball).
- **FAIR:** *Factor Analysis of Information Risk*, estándar cuantitativo de riesgo cibernético.
- **FinOps:** Práctica de gestión financiera en la nube (auditada con Terraform + Infracost).
- **MASVS v2.0:** *OWASP Mobile Application Security Verification Standard*.
- **MCP:** *Model Context Protocol* (JSON-RPC 2.0 sobre `stdio`).
- **ODS:** Objetivos de Desarrollo Sostenible (Agenda 2030 ONU).
- **RAG:** *Retrieval-Augmented Generation* (Generación Aumentada por Recuperación).
- **ROSI:** *Return on Security Investment* (Retorno sobre la Inversión en Seguridad).
- **SAST:** *Static Application Security Testing* (Análisis Estático de Seguridad).
- **SBS:** Superintendencia de Banca, Seguros y AFP del Perú (Resolución SBS N° 504-2021).
- **SLE (*Single Loss Expectancy*):** Pérdida Esperada por un Evento Único.

### 1.4 Referencias
- Informe de Factibilidad del Proyecto (`FD01_Informe_de_Factibilidad.md`).
- Especificación de Requerimientos de Software (`FD03_Especificacion_de_Requerimientos_SRS.md`).
- Documento de Arquitectura de Software (`FD04_Arquitectura_de_Software_SAD.md`).
- Resolución SBS N° 504-2021 (*Reglamento para la Gestión de la Seguridad de la Información y la Ciberseguridad*).
- OWASP Mobile Application Security Verification Standard (MASVS v2.0) y OWASP Mobile Top 10 (2024).
- Documentación técnica del repositorio (`docs/tecnico/dwh.md`, `docs/tecnico/api.md`, `docs/tecnico/mcp_rag.md`, `docs/arquitectura/REPORTE_COSTOS_IAC.md`).

### 1.5 Visión General
El documento detalla la oportunidad de negocio y el problema que resuelve AnzenCore, los perfiles de interesados y usuarios, la perspectiva global del producto, sus capacidades clave, restricciones, atributos de calidad, prioridades y estándares legales/técnicos aplicables.

---

## 2. Posicionamiento

### 2.1 Oportunidad de negocio
El crecimiento acelerado de billeteras digitales, neobancos y aplicaciones Fintech en el Perú ha convertido al canal móvil Android en el principal vector de ataque. Las organizaciones necesitan no solo detectar vulnerabilidades técnicas antes de publicar en Google Play Store, sino **cuantificar financieramente su exposición al riesgo** para justificar presupuestos de ciberseguridad ante el Directorio, cumplir con la **SBS** y demostrar sostenibilidad (**ODS 8, 9 y 16**). **AnzenCore** cubre exactamente ese vacío combinando SAST móvil, BI financiero y IA generativa grounded en un único producto cloud-native de bajo costo operativo (`$59.85 USD/mes`).

### 2.2 Definición del problema

| Elemento | Descripción |
|---|---|
| **El problema de** | Desconexión entre los reportes técnicos de vulnerabilidades móviles (CWE/CVSS) y la toma de decisiones financieras, regulatorias y estratégicas de la alta dirección. |
| **Afecta a** | Gerentes Generales, CISOs, Oficiales de Cumplimiento SBS, Equipos DevSecOps y Desarrolladores Android en empresas Fintech y organizaciones con apps móviles. |
| **Cuyo impacto es** | Exposición a multas de hasta **100 UIT (S/. 535,000 PEN)** por incumplimiento de la **Resolución SBS N° 504-2021**, fraude transaccional, pérdida de clientes (*churn*) y remediación ineficiente del backlog técnico. |
| **Una solución exitosa sería** | **AnzenCore v1.0**, plataforma que automatiza el análisis SAST de APKs, valida reglas SBS, cuantifica pérdidas esperadas mediante **FAIR + Monte Carlo (10,000 iteraciones)**, prioriza parches por **ROSI**, ofrece 4 Dashboards BI, 7 Reportes Temporales y un Asistente RAG/MCP con exportación PDF ejecutiva. |

---

## 3. Descripción de los Interesados y Usuarios

### 3.1 Resumen de los interesados

| Nombre | Descripción | Responsabilidades |
|---|---|---|
| **Gerencia General / Directorio** | Alta dirección tomadora de decisiones presupuestarias. | Aprobar inversiones de mitigación según ROSI, monitorear apetito de riesgo (Semáforo ALE) y cumplimiento ODS. |
| **Oficial de Cumplimiento / Auditor SBS** | Responsable de gobernanza regulatoria. | Verificar dictámenes `APROBADO / CONDICIONADO / RECHAZADO` bajo Resolución SBS N° 504-2021. |
| **Docente / Patrocinador Académico** | Mag. Ing. Patrick Cuadros Quiroga (UPT). | Supervisar alcance, rigor analítico BI, arquitectura y entregables del curso SI-885. |
| **Equipo de Desarrollo AnzenCore** | Perez Peralta, Cortez Mamani, Arocutipa Arocutipa. | Diseñar, implementar, probar, documentar y desplegar el sistema con Terraform/DevSecOps. |

### 3.2 Resumen de los usuarios

| Usuario | Descripción |
|---|---|
| **Analista DevSecOps / Pentester** | Sube APKs, ejecuta análisis SAST, compara versiones (`Resueltos/Nuevos/Persistentes`) y prioriza el backlog por ROI. |
| **CISO / Gerente de Seguridad** | Consulta Dashboards de Gerencia y Negocio/CMI, simula escenarios Monte Carlo y descarga reportes ejecutivos PDF vía RAG. |
| **Desarrollador Android** | Revisa detalles técnicos CWE/MASVS, remediaciones sugeridas y valida parches antes del release. |
| **Agente Móvil / Sistema CI-CD** | Envía reportes y APKs automáticamente mediante `POST /api/v1/reports` y `POST /api/analizar`. |
| **Cliente IA / MCP** | Consume métricas, reportes temporales y costos FinOps desde Claude Desktop, Cursor, VS Code o Antigravity vía `app.mcp.server`. |

### 3.3 Entorno de usuario
Los usuarios interactúan principalmente vía navegador web moderno (Chrome, Edge, Firefox) sobre el **Dashboard Streamlit** (`:8501`, responsivo con temas Dark/Light), vía peticiones HTTPS REST hacia **FastAPI** (`:8000`) o mediante clientes **MCP** (`stdio`). El sistema opera 24/7 en **Azure Container Apps** conectado a **Supabase PostgreSQL**.

### 3.4 Perfiles de los interesados
- **Gerente / Director:** Requiere métricas monetarias en Soles (`PEN`), semáforos ejecutivos (`< S/. 80k` Verde, `S/. 80k–300k` Amarillo, `> S/. 300k` Rojo), proyecciones de deuda técnica a 6 meses y reportes PDF listos para comité.
- **Auditor Regulatorio:** Requiere trazabilidad inmutable de escaneos (`SHA-256`), evidencia de cumplimiento `MASVS L1/L2` y dictámenes normativos `FINTECH-01..05`.

### 3.5 Perfiles de los Usuarios
- **Analista DevSecOps:** Conocimientos en seguridad móvil Android, OWASP MASVS y CVSS; necesita velocidad en el análisis SAST, diff entre versiones de APK y exportación estructurada.
- **Gerente / CISO:** Enfoque estratégico y financiero; utiliza los 4 Dashboards BI, los 7 Reportes Temporales filtrables por Año/Mes/Día y el chat RAG en lenguaje natural.

### 3.6 Necesidades de los interesados y usuarios

| Necesidad | Prioridad | Solución en AnzenCore |
|---|---|---|
| Traducir vulnerabilidades móviles a impacto económico real (PEN) | Alta | Modelo FAIR + Simulación Monte Carlo (10,000 iteraciones Beta-PERT). |
| Validar pase a producción Fintech según norma peruana | Alta | Motor `EvaluadorReglasFintech` (`FINTECH-01..05`, SBS N° 504-2021). |
| Priorizar qué corregir primero con presupuesto limitado | Alta | Calculadora ROSI (Soles salvados por cada S/. 1.00 invertido). |
| Consultar estadísticas históricas en lenguaje natural y PDF | Media | Asistente RAG Híbrido (BM25 + Qdrant 384D + RRF + MMR) + ReportLab PDF. |
| Verificar si una nueva versión de APK corrigió fallas | Media | Comparador de Versiones APK (`Δ Security Score`, `Δ CVSS`, `Δ WRI`). |
| Controlar el costo cloud de la plataforma | Media | FinOps con Terraform + Infracost (`$59.85 USD/mes` en `prod`). |

---

## 4. Vista General del Producto

### 4.1 Perspectiva del producto
**AnzenCore** es una plataforma autocontenida y modular que integra cuatro planos tecnológicos: Presentación (Streamlit MVC), Integración (FastAPI + MCP), Analítica/SAST (Servicios Python de seguridad, finanzas BI e IA) y Persistencia Híbrida (Supabase PostgreSQL Star Schema + Azure ADLS Gen2 Medallón + Qdrant 384D).

```mermaid
flowchart LR
    A["Entrada: APK / URL / Agente Móvil"] --> B["Motor SAST + OWASP MASVS v2 + SBS 504-2021"]
    B --> C["Motor Cuantitativo: FAIR + Monte Carlo 10k + ROSI"]
    C --> D["ETL Idempotente -> Star Schema + ADLS Medallón + Qdrant 384D"]
    D --> E["Consumo: 4 Dashboards BI + 7 Reportes + RAG/PDF + MCP"]
```

### 4.2 Resumen de capacidades
- **Escaneo SAST Profundo (`apk_analyzer.py`):** Detección de secretos (AWS, Firebase, Stripe, GitHub PAT, JWT, RSA), certificados debug en `META-INF/`, `minSdkVersion` obsoleto, 18+ permisos peligrosos, SQLite injection, WebView XSS/`file://`, `DexClassLoader`, evasión TLS, falta de Certificate Pinning y ausencia de detección Root/Frida.
- **Security Score (0–100) y Calificación (`A+`–`F`):** Índice de Riesgo Ponderado (WRI), densidad de hallazgos y esfuerzo estimado SLA.
- **4 Dashboards BI + 4 Pilares Algorítmicos:** Gerencia (Regresión Compuesta), Negocio/CMI (Z-Score Gaussiano + Radar MASVS + ODS), Técnico (Teoría de Grafos Kill Chain) y Decisiones (Costo de Inacción + Matriz ROSI).
- **7 Reportes Temporales:** Filtrables por Año, Mes y Día (`dim_tiempo`).
- **Comparador de Versiones APK:** Historial vs. Historial, Historial vs. Nuevo APK, o 2 APKs al vuelo.
- **Asistente RAG Híbrido + PDF + Servidor MCP:** 7 herramientas MCP y 4 recursos MCP.
- **Módulo FinOps IaC:** Lectura y análisis de costos Terraform/Infracost en USD y PEN.

### 4.3 Suposiciones y dependencias
- Disponibilidad de Python 3.12+ y conectividad hacia Supabase PostgreSQL.
- Variables de entorno configuradas (`SUPABASE_URL`, `SUPABASE_KEY`, y opcionalmente `GEMINI_API_KEY` / `OPENAI_API_KEY` para tool calling agéntico en RAG).
- Los binarios `.apk` analizados son archivos Android válidos (formato ZIP/DEX/AXML).

### 4.4 Costos y precios
Según el estudio de factibilidad (`FD01`) y los reportes de **Infracost**:
- **Inversión de Desarrollo (CAPEX 4 meses):** S/. 27,658.20 PEN.
- **Costo Operativo Cloud en Producción (OPEX):** **$59.85 USD/mes (S/. 224.44 PEN/mes)**, equivalente a **S/. 2,693.28 PEN/año** (`prod`), con ambientes previos en `$5.25 USD/mes` (`dev`) y `$14.63 USD/mes` (`staging`).

### 4.5 Licenciamiento e instalación
El código fuente del sistema utiliza dependencias open-source permisivas (MIT, Apache 2.0, BSD). Puede instalarse localmente mediante entorno virtual Python (`pip install -r requirements.txt`), contenedores Docker (`Dockerfile.dashboard`, `Dockerfile.api`) o desplegarse en la nube mediante `terraform apply` en `infra/terraform/environments/prod`.

---

## 5. Características del Producto

1. **Observatorio Público Pre-Login:** Permite explorar métricas agregadas y postura sectorial sin requerir credenciales previas.
2. **Autenticación Segura:** Hashing `PBKDF2-HMAC-SHA256` con 260,000 iteraciones y Bearer JWT en API.
3. **Motor SAST + Clasificador OWASP/CVSS:** 22 tipologías mapeadas determinísticamente a `CWE`, `OWASP Mobile 2024`, `MASVS v2.0` y `CVSS v3.1`.
4. **Validador Normativo SBS N° 504-2021:** Reglas bloqueantes y no bloqueantes (`FINTECH-01` a `FINTECH-05`).
5. **Simulador FAIR & Monte Carlo:** 10,000 iteraciones Beta-PERT con percentiles `P10`, `P50`, `P90` y semilla reproducible.
6. **Calculadora ROSI:** Priorización automática de remediación por soles salvados por sol invertido.
7. **Comparador de Versiones APK:** Detección de hallazgos `Resueltos`, `Nuevos` y `Persistentes` + descarga en Markdown.
8. **Data Warehouse Estrella + Lakehouse Medallón:** 5 dimensiones, tablas de hechos y 3 vistas Gold (`vw_gold_*`).
9. **Asistente RAG Híbrido + Qdrant Local + PDF ReportLab + MCP:** Búsqueda léxica + vectorial 384D con citas verificables y benchmark `Recall@5 = 1.00`.
10. **Alineación ODS (`map_categoria_ods`):** Mapeo a ODS 9, ODS 16 y ODS sectorial (8 Fintech / 3 Salud / 4 Educación) con indicador propio `% de apps del sector que cumplen MASVS L1`.

---

## 6. Restricciones
- El análisis estático (`SAST`) no ejecuta código en tiempo real sobre un emulador Android (el módulo DAST Cloud-Native con Docker-Android + Frida/Mitmproxy está planificado para fases posteriores).
- El despliegue oficial en producción se realiza exclusivamente mediante **Terraform hacia Azure Container Apps** (no Streamlit Cloud).
- Las credenciales y secretos no se versionan en el repositorio Git (se gestionan vía `.streamlit/secrets.toml` y GitHub/Azure Secrets).
- El análisis de mutación (`mutmut`) requiere entorno Linux/WSL o Ubuntu en CI/CD.

---

## 7. Rangos de Calidad
- **Disponibilidad:** SLA objetivo de **99.9%** en Azure Container Apps + Supabase Pro.
- **Rendimiento:** Análisis SAST de un APK estándar en `< 10 segundos`; caché TTL de `30 segundos` en consultas BI; `rate limiting` configurado en API (`5/min` en `/api/analizar`, `20/min` en `/api/v1/chat`, `10/min` en `/api/v1/reports` y `/api/v1/chat/pdf`).
- **Calidad de Recuperación IA (RAG):** `Recall@5 = 1.00` (100%), `MRR = 0.8333` e `intent_accuracy = 1.00` sobre el benchmark oficial (`tests/eval/rag_eval_cases.json`).
- **Calidad de Código y Seguridad:** Validación continua con `pytest` (unitarias, integración, BDD con `behave`, interfaz con `playwright`), `SonarCloud`, `Semgrep` (reglas MASVS), `Snyk` y `Chaos Testing`.

---

## 8. Precedencia y Prioridad

| Prioridad | Módulo / Característica | Justificación |
|---|---|---|
| **P0 (Crítica)** | Motor SAST APK + Clasificador OWASP/CVSS + Reglas SBS 504-2021 | Núcleo funcional de detección y cumplimiento normativo. |
| **P0 (Crítica)** | Data Warehouse Star Schema + ETL Idempotente + Autenticación PBKDF2/JWT | Base de persistencia analítica y seguridad de acceso. |
| **P1 (Alta)** | Modelo FAIR + Monte Carlo + ROSI + 4 Dashboards BI + 7 Reportes Temporales | Propuesta de valor diferenciadora de Inteligencia de Negocios. |
| **P1 (Alta)** | Despliegue Cloud Terraform + Infracost FinOps + CI/CD DevSecOps | Automatización, reproducibilidad y control financiero cloud. |
| **P2 (Media)** | Asistente RAG Híbrido (Qdrant 384D) + Exportador PDF + Servidor MCP | Productividad ejecutiva, lenguaje natural e interoperabilidad IA. |
| **P2 (Media)** | Comparador de Versiones APK + Matriz ODS (`map_categoria_ods`) | Seguimiento de remediación continua y sostenibilidad Agenda 2030. |

---

## 9. Otros Requerimientos del Producto

### a) Estándares aplicables
- **OWASP MASVS v2.0** (*Mobile Application Security Verification Standard*) y **OWASP Mobile Top 10 (2024)**.
- **CVSS v3.1** (FIRST.org) y **CWE** (MITRE).
- **FAIR** (*Factor Analysis of Information Risk*) y Metodología **Ralph Kimball** para Data Warehousing.

### b) Estándares legales
- **Resolución SBS N° 504-2021** (Perú): Reglamento para la Gestión de la Seguridad de la Información y la Ciberseguridad.
- **Circular SBS G-140-2009**: Gestión de la Continuidad del Negocio.
- **Ley N° 29733**: Ley de Protección de Datos Personales del Perú y su reglamento.
- **PCI-DSS v4.0**: Seguridad de datos en aplicaciones con procesamiento de pagos.

### c) Estándares de comunicación
- **HTTPS / TLS 1.2+** para toda comunicación cliente-servidor y conexión con Supabase.
- **REST / JSON** con especificación **OpenAPI 3.x** en FastAPI.
- **JSON-RPC 2.0 sobre `stdio`** (especificación **MCP 2024-11-05**).

### d) Estándares de cumplimiento de la plataforma
- Contenedores OCI compatibles con Docker y **Azure Container Apps**.
- Infraestructura declarativa compatible con **Terraform >= 1.6.0** y **OpenTofu >= 1.6.0**.
- Etiquetado FinOps obligatorio (`cost_center = "CC-FINTECH-SEC-06"`).

### e) Estándares de calidad y seguridad
- Hashing criptográfico `PBKDF2-HMAC-SHA256` (260,000 iteraciones, regla SonarQube `S5344`).
- Pruebas unitarias, de integración, BDD (`behave`), interfaz (`Playwright`), mutación (`mutmut`) y resiliencia (*Chaos Engineering*).
- Análisis estático y de dependencias en CI/CD con **SonarCloud**, **Semgrep** y **Snyk**.

---

## 10. Conclusiones
El Documento de Visión consolida a **AnzenCore v1.0** como una solución innovadora que cierra la brecha entre la ingeniería de seguridad móvil y la Inteligencia de Negocios financiera. Al combinar análisis estático SAST, estándares OWASP MASVS v2.0, normativa SBS N° 504-2021, simulación estocástica FAIR/Monte Carlo/ROSI, arquitectura Lakehouse Medallón y un asistente RAG/MCP sobre infraestructura serverless auditada por Infracost, el sistema ofrece un valor tangible y medible para la toma de decisiones gerenciales.

## 11. Recomendaciones
1. Mantener actualizada la matriz de tipologías de `clasificador_owasp_cvss.py` y `reglas_fintech.py` ante futuras actualizaciones de OWASP MASVS o resoluciones de la SBS.
2. Integrar el Quality Gate de **AnzenCore** en los pipelines de liberación de aplicaciones móviles empresariales antes de su publicación en tiendas oficiales.
3. Incorporar en la siguiente versión mayor (`v2.0`) el módulo **DAST Cloud-Native** con contenedores Android efímeros y hooks de Frida/Mitmproxy.

## 12. Bibliografía y Webgrafía
- OWASP Foundation. (2024). *OWASP Mobile Application Security Verification Standard (MASVS v2.0)* y *OWASP Mobile Top 10*. https://mas.owasp.org/
- FIRST.org. (2019). *Common Vulnerability Scoring System v3.1: Specification Document*. https://www.first.org/cvss/v3.1/specification-document
- Freund, J., & Jones, J. (2014). *Measuring and Managing Information Risk: A FAIR Approach*. Butterworth-Heinemann.
- Kimball, R., & Ross, M. (2013). *The Data Warehouse Toolkit: The Definitive Guide to Dimensional Modeling* (3rd ed.). Wiley.
- Superintendencia de Banca, Seguros y AFP (SBS). (2021). *Resolución SBS N° 504-2021*. Lima, Perú.
- Microsoft Azure Documentation. *Azure Container Apps & Azure Data Lake Storage Gen2*. https://learn.microsoft.com/azure/
- Infracost Documentation. *Cloud Cost Estimates for Terraform*. https://www.infracost.io/docs/
