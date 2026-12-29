<img src="media/logo-upt.png" style="width:1.088in;height:1.46256in" alt="Logo Universidad Privada de Tacna" />

**UNIVERSIDAD PRIVADA DE TACNA**

**FACULTAD DE INGENIERÍA**

**Escuela Profesional de Ingeniería de Sistemas**

**Informe Final**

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

**Informe Final del Proyecto**

**Versión *1.0***

| CONTROL DE VERSIONES | | | | | |
|---|---|---|---|---|---|
| **Versión** | **Hecha por** | **Revisada por** | **Aprobada por** | **Fecha** | **Motivo** |
| 1.0 | Perez Peralta, F.; Cortez Mamani, J.; Arocutipa Arocutipa, G. | Mag. Ing. Patrick Cuadros Quiroga | Mag. Ing. Patrick Cuadros Quiroga | 14/12/2026 | Versión Final Completa del Proyecto |

---

# **ÍNDICE GENERAL**

1. [Antecedentes](#1-antecedentes)
2. [Planteamiento del Problema](#2-planteamiento-del-problema)
   - [2.1 Problema](#21-problema)
   - [2.2 Justificación](#22-justificación)
   - [2.3 Alcance](#23-alcance)
3. [Objetivos](#3-objetivos)
4. [Marco Teórico](#4-marco-teórico)
5. [Desarrollo de la Solución](#5-desarrollo-de-la-solución)
   - [5.1 Análisis de Factibilidad](#51-análisis-de-factibilidad)
   - [5.2 Tecnología de Desarrollo](#52-tecnología-de-desarrollo)
   - [5.3 Metodología de Implementación](#53-metodología-de-implementación)
   - [5.4 Resultados Cuantitativos y Experimentales](#54-resultados-cuantitativos-y-experimentales)
6. [Cronograma](#6-cronograma)
7. [Presupuesto](#7-presupuesto)
8. [Conclusiones](#8-conclusiones)
9. [Recomendaciones](#9-recomendaciones)
10. [Bibliografía](#10-bibliografía)
11. [Anexos](#11-anexos)

---

## 1. Antecedentes
En el ecosistema digital peruano, las aplicaciones móviles Android (`.apk`) de banca minorista, billeteras digitales y Fintech han experimentado una adopción masiva. Sin embargo, los métodos tradicionales de auditoría de seguridad móvil se limitan a ejecutar escáneres estáticos (SAST) que entregan listados técnicos desconectados del impacto financiero y regulatorio, dificultando la toma de decisiones de la Alta Dirección.

**AnzenCore** surge como una respuesta integral desde la Escuela Profesional de Ingeniería de Sistemas de la Universidad Privada de Tacna (curso Inteligencia de Negocios SI-885) para unir la **ciberseguridad móvil ofensiva/defensiva** con la **Inteligencia de Negocios cuantitativa**.

---

## 2. Planteamiento del Problema

### 2.1 Problema
¿De qué manera la implementación de una plataforma de Inteligencia de Negocios basada en análisis estático de APKs, el modelo cuantitativo **FAIR**, simulación estocástica **Monte Carlo** y el estándar **OWASP MASVS v2.0** mejora la toma de decisiones gerenciales, financieras y técnicas en la mitigación del riesgo cibernético móvil del sector Fintech?

### 2.2 Justificación
- **Económica:** Traduce vulnerabilidades técnicas en Pérdida Anual Esperada ($\text{ALE}$) y Retorno sobre la Inversión en Seguridad ($\text{ROSI}$), evitando desperdicio presupuestario.
- **Regulatoria:** Automatiza la verificación de controles de la **Resolución SBS N° 504-2021** y la **Ley N° 29733**, previniendo multas de hasta **100 UIT (S/. 535,000 PEN)**.
- **Tecnológica y Sostenible:** Integra Data Warehouse en Estrella, Arquitectura Medallón en Azure, RAG Híbrido con Qdrant, servidor MCP y alineación con los **ODS 8, 9 y 16**.

### 2.3 Alcance
El sistema abarca la ingesta y deofuscación SAST de APKs (`apk_analyzer.py`), comparador de versiones (`apk_version_comparator.py`), clasificación OWASP MASVS v2 / CWE / CVSS v3.1, evaluación SBS (`FINTECH-01..05`), simulación FAIR/Monte Carlo/ROSI, 4 Dashboards BI, 7 Reportes Temporales, API REST FastAPI, Agente Móvil Android, Asistente RAG/PDF, Servidor MCP e infraestructura IaC Terraform/Infracost en Azure.

---

## 3. Objetivos

### Objetivo General
Implementar **AnzenCore v1.0**, una plataforma integral de análisis de vulnerabilidades móviles (`.apk`) e Inteligencia de Negocios que transforme hallazgos técnicos en indicadores financieros (**SLE, ALE, ROSI**), proyecciones estocásticas (**Monte Carlo P10/P50/P90**), cumplimiento regulatorio (**SBS N° 504-2021**) y sostenibilidad (**ODS**), desplegada sobre arquitectura serverless automatizada.

### Objetivos Específicos
1. Diseñar un **Data Warehouse en Estrella** (Kimball) en Supabase PostgreSQL integrado con una **Arquitectura Medallón (Bronze/Silver/Gold)** en Azure ADLS Gen2.
2. Implementar un motor determinista SAST de 22 tipologías bajo **OWASP MASVS v2.0**, **OWASP Mobile 2024**, **CWE** y **CVSS v3.1** junto con reglas Fintech bloqueantes.
3. Construir el motor cuantitativo **FAIR + Monte Carlo (10,000 iteraciones Beta-PERT) + ROSI** y 4 pilares algorítmicos avanzados (Forecasting, Z-Score, Teoría de Grafos Kill Chain, Costo de Inacción).
4. Desarrollar un **Asistente RAG Híbrido** (Okapi BM25 + Qdrant 384D + RRF + MMR) con exportación PDF y servidor **MCP**.
5. Automatizar el ciclo DevSecOps y FinOps mediante **Terraform**, **Infracost** y **11 workflows de GitHub Actions**.

---

## 4. Marco Teórico
- **OWASP MASVS v2.0 & Mobile Top 10 (2024):** Estándar de verificación de seguridad móvil organizado en 7 dominios (`STORAGE`, `CRYPTO`, `AUTH`, `NETWORK`, `PLATFORM`, `CODE`, `RESILIENCE`) y perfiles `L1`, `L2` y `MASVS-R`.
- **CVSS v3.1:** Cuantificación de severidad base $[0.0, 10.0]$ según vector de explotabilidad e impacto CIA.
- **Modelo FAIR & Simulación Monte Carlo:** Cálculo de $\text{SLE}$ en 6 rubros (Respuesta, Fraude, Multas SBS/ANPDP, Caída de Servicio, Churn, Reputación) y $\text{ALE} = \text{SLE} \times \text{ARO}$ modelado mediante distribuciones **Beta-PERT** en $N=10,000$ iteraciones para obtener percentiles $P_{10}$, $P_{50}$ y $P_{90}$.
- **ROSI (*Return on Security Investment*):** $\text{ROSI (\%)} = \left(\frac{\Delta\text{ALE} - \text{Costo}}{\text{Costo}}\right) \times 100$.
- **Metodología Ralph Kimball:** Modelado dimensional en estrella con grano atómico por hallazgo cuantificado y procesos ETL idempotentes.

---

## 5. Desarrollo de la Solución

### 5.1 Análisis de Factibilidad
Según el estudio detallado en `FD01_Informe_de_Factibilidad.md`:
- **Factibilidad Técnica:** 100% viable con Python 3.12, Streamlit MVC, FastAPI, Supabase, Azure Container Apps, ADLS Gen2 y Qdrant local.
- **Factibilidad Económica:** Inversión de desarrollo de **S/. 27,658.20 PEN** y costo cloud en producción auditado por **Infracost** de **$59.85 USD/mes (S/. 224.44 PEN/mes)**, logrando **VAN = S/. 161,228.33 PEN**, **TIR = 279.6%** y **B/C = 4.66**.
- **Factibilidad Operativa, Legal, Social y Ambiental:** Alineada a SBS N° 504-2021, Ley N° 29733, ODS 8/9/16 y arquitectura serverless de bajo impacto energético.

### 5.2 Tecnología de Desarrollo

| Capa | Tecnologías Utilizadas |
|---|---|
| **Frontend & Visualización BI** | Streamlit (MVC), Plotly, CSS Dark/Light (`styles.py`), rutas `?section=` |
| **Backend & API** | FastAPI, Uvicorn, Pydantic, SlowAPI, Bearer JWT, ReportLab (PDF) |
| **Motor SAST & Analítica** | Python 3.12, `zipfile`, parsing `AndroidManifest.xml`, `apk_analyzer.py`, `clasificador_owasp_cvss.py`, `modelo_financiero_fair.py`, `simulacion_escenarios.py`, `calculadora_rosi.py`, `analitica_avanzada.py` |
| **IA & Interoperabilidad** | `RagAssistantService` (Okapi BM25 + RRF + MMR), `QdrantVectorStore` (384D local/SQLite), Servidor MCP (`app/mcp/server.py` JSON-RPC 2.0 `stdio`) |
| **Datos & Lakehouse** | Supabase PostgreSQL (OLTP + Star Schema + Vistas Gold), Azure ADLS Gen2 (`bronze`, `silver`, `gold`), Parquet Snappy |
| **Cloud, IaC & DevSecOps** | Microsoft Azure Container Apps, ACR, Log Analytics, Blob Storage, Terraform / OpenTofu, Infracost v0.10, Docker, GitHub Actions (11 workflows), SonarCloud, Semgrep, Snyk, Pytest, Behave, Playwright, Mutmut |

### 5.3 Metodología de Implementación
El proyecto integró la metodología dimensional de **Ralph Kimball** con **DevSecOps** en 6 fases:
1. **Fase 1:** Reestructuración MVC, hashing `PBKDF2-HMAC-SHA256` (260k iteraciones) y motor `reglas_fintech.py` (SBS N° 504-2021).
2. **Fase 2:** Diseño del Star Schema (`schema_dwh.sql`) y pipeline ETL idempotente (`etl_automatizado.py`, `etl_pipeline.py`).
3. **Fase 3:** Clasificación determinista OWASP MASVS v2 / CWE / CVSS v3.1 (22 tipologías) y comparador de versiones APK.
4. **Fase 4:** Modelado FAIR, simulación Monte Carlo (10,000 iteraciones), calculadora ROSI y Chaos Testing.
5. **Fase 5:** 4 Dashboards BI, 7 Reportes Temporales, matriz `map_categoria_ods`, Asistente RAG Híbrido con Qdrant y Servidor MCP.
6. **Fase 6:** Infraestructura como Código (Terraform), auditoría FinOps (Infracost) y 11 pipelines CI/CD.

### 5.4 Resultados Cuantitativos y Experimentales

#### Simulación Monte Carlo (10,000 Iteraciones — Sector Fintech)
| Vulnerabilidad Móvil | Código / CWE | ALE P10 | ALE P50 (Esperado) | ALE P90 (Catastrófico) | SLE Promedio |
|---|---|---:|---:|---:|---:|
| **Credenciales Hardcodeadas** | `FINTECH-01` (`CWE-798`) | S/. 281,420.50 | **S/. 548,910.25** | **S/. 912,340.80** | S/. 1,345,120.00 |
| **Falta de Certificate Pinning** | `FINTECH-02` (`CWE-295`) | S/. 92,150.10 | **S/. 189,430.60** | **S/. 342,890.15** | S/. 541,230.00 |
| **Almacenamiento Local sin Cifrar** | `FINTECH-05` (`CWE-312`) | S/. 41,280.40 | **S/. 84,620.90** | **S/. 158,110.30** | S/. 282,070.00 |

#### Priorización Presupuestaria ROSI
- **Portafolio Consolidado (`FINTECH-01` a `FINTECH-05`):** Inversión total de **88 horas (S/. 8,360.00 PEN)** evita **S/. 712,102.50 PEN** en pérdidas anuales ($\Delta\text{ALE}$), logrando un **ROSI consolidado de 8,418.0%** (**S/. 85.18 salvados por cada S/. 1.00 invertido**).

#### Benchmark RAG Híbrido (`tests/eval/rag_eval_cases.json`)
- **Recall@5:** `1.00` (100%) | **MRR:** `0.8333` | **Precisión de Intención:** `1.00` (100%).

---

## 6. Cronograma

| Fase / Entregable | Mes 1 (Sem 1–4) | Mes 2 (Sem 5–8) | Mes 3 (Sem 9–12) | Mes 4 (Sem 13–16) |
|---|---|---|---|---|
| **Fase 1:** Levantamiento, Factibilidad (FD01), Visión (FD02) y Arquitectura MVC | ████████████ | | | |
| **Fase 2:** SRS (FD03), Star Schema DWH, ETL Medallón y Motor SAST | | ████████████ | | |
| **Fase 3:** SAD (FD04), FAIR/Monte Carlo/ROSI, 4 Dashboards BI y 7 Reportes | | | ████████████ | |
| **Fase 4:** RAG Híbrido (Qdrant), MCP, Terraform/Infracost, Pruebas y Cierre (FD05/FD06) | | | | ████████████ |

---

## 7. Presupuesto

| Concepto | Monto (S/. PEN) | Referencia |
|---|---:|---|
| Costos Generales (equipos, útiles, accesorios - 4 meses) | S/. 2,160.00 | `FD01` Sec. 4.2.1 |
| Costos Operativos durante el desarrollo (4 meses) | S/. 1,200.00 | `FD01` Sec. 4.2.2 |
| Costos de Ambiente Cloud desarrollo (`dev` + `staging` x 4 meses) | S/. 298.20 | `Infracost` (`FD01` Sec. 4.2.3) |
| Costos de Personal de Desarrollo (3 integrantes x 320 h) | S/. 24,000.00 | `FD01` Sec. 4.2.4 |
| **Total Inversión Desarrollo (CAPEX)** | **S/. 27,658.20** | **100% Financiado** |
| **Operación Cloud Producción (OPEX Anual Infracost `prod`)** | **S/. 2,693.28 / año** | `$59.85 USD/mes` |

---

## 8. Conclusiones
1. **AnzenCore v1.0** resuelve de forma efectiva la brecha entre la ciberseguridad técnica móvil y la toma de decisiones financieras en el sector Fintech peruano.
2. El modelo cuantitativo **FAIR + Monte Carlo (10,000 iteraciones) + ROSI** demuestra con rigor matemático el retorno de la remediación preventiva (hasta **S/. 182.88 salvados por cada S/. 1.00** en `FINTECH-01`).
3. La arquitectura **Serverless en Azure Container Apps + Supabase Pro** auditada con **Infracost** reduce hasta en **75.6%** los costos cloud frente a esquemas IaaS tradicionales.
4. La incorporación de **RAG Híbrido con Qdrant Local**, exportación ejecutiva PDF y servidor **MCP** posiciona a AnzenCore como una plataforma BI de nueva generación lista para interoperar con agentes de IA.

## 9. Recomendaciones
1. Integrar el validador `EvaluadorReglasFintech` como *Quality Gate* obligatorio en los pipelines de publicación hacia Google Play Store.
2. Ejecutar en la siguiente versión el módulo **DAST Cloud-Native** con contenedores Android efímeros y hooks de Frida/Mitmproxy.
3. Mantener la auditoría continua de costos **Infracost** en cada Pull Request que modifique `infra/terraform/`.

## 10. Bibliografía
- OWASP Foundation. (2024). *OWASP MASVS v2.0 & Mobile Top 10*.
- FIRST.org. (2019). *CVSS v3.1 Specification Document*.
- Freund, J., & Jones, J. (2014). *Measuring and Managing Information Risk: A FAIR Approach*.
- Kimball, R., & Ross, M. (2013). *The Data Warehouse Toolkit* (3rd ed.). Wiley.
- SBS Perú. (2021). *Resolución SBS N° 504-2021*.

## 11. Anexos
- **Anexo 01:** Informe de Factibilidad — [FD01_Informe_de_Factibilidad.md](FD01_Informe_de_Factibilidad.md)
- **Anexo 02:** Documento de Visión — [FD02_Documento_de_Vision.md](FD02_Documento_de_Vision.md)
- **Anexo 03:** Documento SRS — [FD03_Especificacion_de_Requerimientos_SRS.md](FD03_Especificacion_de_Requerimientos_SRS.md)
- **Anexo 04:** Documento SAD — [FD04_Arquitectura_de_Software_SAD.md](FD04_Arquitectura_de_Software_SAD.md)
- **Anexo 05:** Propuesta del Proyecto — [FD06_Propuesta_del_Proyecto.md](FD06_Propuesta_del_Proyecto.md)
- **Anexo 06:** Carpeta de Diagramas Mermaid y PlantUML — [diagramas/](diagramas/)
