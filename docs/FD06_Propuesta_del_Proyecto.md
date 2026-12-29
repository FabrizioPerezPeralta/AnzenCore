<img src="media/logo-upt.png" style="width:1.088in;height:1.46256in" alt="Logo Universidad Privada de Tacna" />

**UNIVERSIDAD PRIVADA DE TACNA**

**FACULTAD DE INGENIERÍA**

**Escuela Profesional de Ingeniería de Sistemas**

**Propuesta del Proyecto *AnzenCore - Analizador de Vulnerabilidades Móviles***

Curso: *Inteligencia de Negocios (SI-885)*

Docente: *Mag. Ing. Patrick Cuadros Quiroga*

Integrantes:

- **Perez Peralta, Fabrizio Salvador Elias (2023077476)**
- **Cortez Mamani, Julio Samuel (2023077283)**
- **Arocutipa Arocutipa, Gian Franco (2023076790)**

**Tacna – Perú**

**2026**

---

**Proyecto:** *AnzenCore - Analizador de Vulnerabilidades Móviles, Tacna – Perú, 2026*

**Presentado por:**
- Perez Peralta, Fabrizio Salvador Elias (2023077476)
- Cortez Mamani, Julio Samuel (2023077283)
- Arocutipa Arocutipa, Gian Franco (2023076790)

**Cargo:** *Estudiantes de Ingeniería de Sistemas — Equipo de Desarrollo Grupo 6 (SI-885)*

**Fecha:** *14 de diciembre de 2026*

| CONTROL DE VERSIONES | | | | | |
|---|---|---|---|---|---|
| **Versión** | **Hecha por** | **Revisada por** | **Aprobada por** | **Fecha** | **Motivo** |
| 1.0 | Perez Peralta, F.; Cortez Mamani, J.; Arocutipa Arocutipa, G. | Mag. Ing. Patrick Cuadros Quiroga | Mag. Ing. Patrick Cuadros Quiroga | 14/12/2026 | Versión Final Completa de la Propuesta |

---

# Tabla de Contenido

- [Resumen Ejecutivo](#resumen-ejecutivo)
- [I. Propuesta Narrativa](#i-propuesta-narrativa)
- [II. Presupuesto y Factibilidad](#ii-presupuesto)
- [Anexo 01 – Requerimientos del Sistema AnzenCore](#anexo-01--requerimientos-del-sistema-anzencore)

---

# **RESUMEN EJECUTIVO**

| Campo | Detalle |
|---|---|
| **Nombre del Proyecto propuesto** | **AnzenCore - Analizador de Vulnerabilidades Móviles y Plataforma BI, Tacna – Perú, 2026** |
| **Propósito del Proyecto y Resultados esperados** | El propósito del proyecto es implementar una plataforma integral de **Inteligencia de Negocios y análisis estático de seguridad móvil (SAST)** para aplicaciones Android (`.apk`), capaz de traducir hallazgos técnicos (**OWASP MASVS v2.0 / CWE / CVSS v3.1**) en impacto financiero cuantitativo (**FAIR, Monte Carlo, ROSI**) y cumplimiento regulatorio (**SBS N° 504-2021**).<br><br>**Resultados esperados:**<ul><li>Motor SAST automatizado con 22 tipologías móviles y comparador de versiones APK.</li><li>Data Warehouse en Estrella (Supabase) + Arquitectura Medallón (Azure ADLS Gen2).</li><li>4 Dashboards BI, 7 Reportes Temporales y Matriz ODS (`map_categoria_ods`).</li><li>Asistente RAG Híbrido (BM25 + Qdrant 384D) con exportación PDF y Servidor MCP.</li><li>Infraestructura Cloud Serverless Terraform + Infracost (`$59.85 USD/mes` en `prod`).</li></ul> |
| **Población Objetivo** | Entidades del sector **Fintech y Banca Móvil del Perú**, CISOs, Oficiales de Cumplimiento SBS, Equipos DevSecOps, Desarrolladores Android y Gerencia General. |
| **Monto de Inversión (En Soles)** | **S/. 27,658.20 PEN** (CAPEX Desarrollo 4 meses) + **S/. 2,693.28 PEN/año** (OPEX Cloud `prod` Infracost) |
| **Duración del Proyecto (En Meses)** | **4 Meses (16 semanas)** |

---

# **I. Propuesta Narrativa**

## 1. Planteamiento del Problema
En el ecosistema de **Banca Móvil y Fintech del Perú**, los escáneres de seguridad tradicionales reportan vulnerabilidades en lenguaje puramente técnico (`CWE`, `CVSS`) sin cuantificar cuánto dinero perdería la organización ante una brecha, cuál es el retorno financiero de remediar cada fallo ni si la aplicación cumple con la **Resolución SBS N° 504-2021** (cuyo incumplimiento expone a multas de hasta **100 UIT = S/. 535,000 PEN**).

## 2. Justificación del proyecto
**AnzenCore** cierra la brecha entre DevSecOps y la Alta Dirección al unificar en una sola plataforma: análisis estático de APKs, validación regulatoria SBS, modelado financiero **FAIR + Monte Carlo (10,000 iteraciones)**, priorización presupuestaria **ROSI**, analítica dimensional en estrella, asistente conversacional **RAG Híbrido** y gobernanza **FinOps** auditada por **Infracost**.

## 3. Objetivo general
Desarrollar e implementar **AnzenCore v1.0**, plataforma de análisis de vulnerabilidades móviles (`.apk`) e Inteligencia de Negocios en la nube para optimizar la toma de decisiones gerenciales, financieras y de cumplimiento normativo en aplicaciones móviles.

## 4. Beneficios
- **Financieros:** Priorización por **ROSI** (evitando hasta **S/. 712,102.50 PEN/año** en el portafolio Fintech evaluado con una inversión de parcheo de S/. 8,360.00 PEN) y ahorro cloud del **64.5%–75.6%** frente a AKS/VMs.
- **Operativos:** Reducción del **70%** en horas de auditoría manual y generación instantánea de reportes ejecutivos PDF mediante lenguaje natural.
- **Regulatorios y Sostenibles:** Validación automática de **SBS N° 504-2021**, **Ley N° 29733** y alineación con los **ODS 8, 9 y 16**.

## 5. Alcance
Incluye: Dashboard Streamlit MVC (Observatorio Público, 4 Dashboards BI, 7 Reportes Temporales, Comparador APK, FinOps IaC, Chat RAG), API REST FastAPI (8 endpoints), Agente Móvil Android (`AnzenCore_Agent.apk`), Servidor MCP (`JSON-RPC 2.0`), Data Warehouse Star Schema + Azure Medallón y 11 workflows DevSecOps.

## 6. Requerimientos del sistema
Ver **Anexo 01** y el documento completo `FD03_Especificacion_de_Requerimientos_SRS.md` (14 requerimientos funcionales, 7 no funcionales y 9 reglas de negocio).

## 7. Restricciones
- Análisis estático (SAST) sin ejecución dinámica en emulador local (DAST Cloud-Native planificado para `v2.0`).
- Despliegue oficial restringido a **Terraform + Azure Container Apps** (`eastus`).
- Gestión estricta de secretos fuera del código fuente.

## 8. Supuestos
- Disponibilidad de conectividad a Supabase PostgreSQL y servicios Azure.
- Los archivos `.apk` cargados corresponden a aplicaciones Android válidas y autorizadas para auditoría.

## 9. Resultados esperados
1. Plataforma web operativa con Security Score (0–100), calificación (`A+`–`F`) y dictamen SBS automático.
2. Cubo analítico temporal (`dim_tiempo`) con 7 reportes filtrables por Año, Mes y Día.
3. Asistente RAG Híbrido con `Recall@5 = 1.00`, `MRR = 0.8333` y exportación directa a PDF.
4. Despliegue reproducible en Azure validado por Infracost (`$59.85 USD/mes`).

## 10. Metodología de implementación
Combinación de la **Metodología Dimensional de Ralph Kimball** (para el Data Warehouse en estrella y procesos ETL) con **DevSecOps Ágil** en 4 meses (sprints semanales con integración continua, SonarCloud, Semgrep, Snyk, Chaos Testing y Terraform).

## 11. Actores claves
- **Patrocinador / Docente:** Mag. Ing. Patrick Cuadros Quiroga (UPT).
- **Equipo Ejecutor:** Perez Peralta, Fabrizio; Cortez Mamani, Julio; Arocutipa Arocutipa, Gian Franco.
- **Usuarios Finales:** Analistas DevSecOps, CISOs, Gerentes Generales, Auditores SBS y Desarrolladores Android.

## 12. Papel y responsabilidades del personal

| Integrante | Rol Principal | Responsabilidades Clave |
|---|---|---|
| **Perez Peralta, Fabrizio Salvador Elias** | Arquitecto Cloud / DevSecOps & Backend API | Diseño Terraform/OpenTofu, Infracost FinOps, FastAPI, Docker, 11 workflows CI/CD, seguridad JWT/PBKDF2. |
| **Cortez Mamani, Julio Samuel** | Ingeniero de Datos (DWH/ETL) & Motor BI/FAIR | Star Schema `schema_dwh.sql`, ETL Medallón (`etl_automatizado.py`), FAIR, Monte Carlo, ROSI, 4 pilares algorítmicos y ODS. |
| **Arocutipa Arocutipa, Gian Franco** | Especialista SAST Móvil, RAG/MCP & Frontend MVC | `apk_analyzer.py`, `apk_version_comparator.py`, Streamlit MVC, `RagAssistantService` + Qdrant 384D + Servidor MCP. |

## 13. Plan de monitoreo y evaluación
- **Calidad de Código y Pruebas:** Ejecución automática en cada commit de `pytest --cov=app`, `behave` (BDD), `playwright` (UI), `mutmut` (mutación), `SonarCloud`, `Semgrep` y `Snyk`.
- **Resiliencia y Costos:** `chaos-testing.yml` semanal/manual e `infracost.yml` en cada cambio de infraestructura.
- **Calidad IA:** Benchmark continuo sobre `tests/eval/rag_eval_cases.json` (`Recall@5`, `MRR`, `intent_accuracy`).

## 14. Cronograma del proyecto

| Mes | Semanas | Actividades Principales |
|---|---|---|
| **Mes 1** | Sem 1–4 | Levantamiento de requerimientos, Factibilidad (`FD01`), Visión (`FD02`), Arquitectura MVC y Supabase OLTP. |
| **Mes 2** | Sem 5–8 | SRS (`FD03`), Motor SAST `apk_analyzer.py`, Clasificador OWASP/CVSS, Reglas SBS y Star Schema DWH. |
| **Mes 3** | Sem 9–12 | SAD (`FD04`), FAIR + Monte Carlo + ROSI, 4 Dashboards BI, 7 Reportes Temporales y Matriz ODS. |
| **Mes 4** | Sem 13–16 | Asistente RAG Híbrido (Qdrant 384D) + PDF + MCP, Terraform + Infracost, Chaos Testing, Informe Final (`FD05`) y Propuesta (`FD06`). |

## 15. Hitos de entregables

| Hito | Entregable | Fecha Estimada | Estado |
|---|---|---|---|
| **H1** | `FD01` Factibilidad + `FD02` Visión + `FD06` Propuesta | Mes 1 | Completado |
| **H2** | `FD03` SRS + Motor SAST + Star Schema DWH + API v1 | Mes 2 | Completado |
| **H3** | `FD04` SAD + 4 Dashboards BI + Simulador Monte Carlo/ROSI | Mes 3 | Completado |
| **H4** | RAG/MCP + Terraform/Infracost + Suite de Pruebas + `FD05` Informe Final | Mes 4 | Completado |

---

# **II. Presupuesto**

## 1. Planteamiento de aplicación del presupuesto
El presupuesto cubre los 4 meses de desarrollo de la plataforma (recursos humanos, equipos, servicios operativos y ambientes cloud `dev` + `staging` en Azure). Para la operación continua en producción (`prod`), el gasto cloud se rige por el modelo FinOps serverless auditado con **Infracost**.

## 2. Presupuesto

| Rubro | Detalle | Monto (S/. PEN) |
|---|---|---:|
| **Costos Generales** | Uso de 3 laptops, útiles de oficina, periféricos (4 meses) | S/. 2,160.00 |
| **Costos Operativos** | Energía eléctrica, Internet fibra óptica, espacio de trabajo (4 meses) | S/. 1,200.00 |
| **Ambiente Cloud (Infracost)** | Ambientes `dev` ($5.25/mes) + `staging` ($14.63/mes) x 4 meses (TC S/. 3.75) | S/. 298.20 |
| **Personal de Desarrollo** | 3 especialistas x 320 horas c/u (960 h totales a S/. 25.00/h) | S/. 24,000.00 |
| **TOTAL PRESUPUESTO DESARROLLO** | **CAPEX Total del Proyecto** | **S/. 27,658.20** |
| **OPEX Anual Producción** | Azure Container Apps + ACR + Logs + Blob ($34.85) + Supabase Pro ($25.00) = $59.85/mes | **S/. 2,693.28 / año** |

## 3. Análisis de Factibilidad
El proyecto es **viable** en las seis dimensiones evaluadas en `FD01_Informe_de_Factibilidad.md`: Técnica, Económica, Operativa, Legal, Social y Ambiental.

## 4. Evaluación Financiera
Con un Costo de Oportunidad de Capital (**COK = 12%**) en un horizonte de 3 años:
- **Relación Beneficio / Costo (B/C):** **4.66** (`> 1`, se acepta).
- **Valor Actual Neto (VAN):** **S/. 161,228.33 PEN** (`> 0`, se acepta).
- **Tasa Interna de Retorno (TIR):** **279.6% anual** (`>> 12%`, altamente rentable).

---

# **Anexo 01 – Requerimientos del Sistema AnzenCore**

1. **RF-01:** Autenticación segura (`PBKDF2-HMAC-SHA256`, 260k iteraciones) y Observatorio Público pre-login.
2. **RF-02:** Análisis estático SAST profundo de archivos `.apk` (secretos, firma debug, permisos, SQLite, WebView, TLS, Pinning, Root/Frida).
3. **RF-03 / RF-04:** Clasificación OWASP MASVS v2.0 / CWE / CVSS v3.1 y dictamen regulatorio **SBS N° 504-2021** (`FINTECH-01..05`).
4. **RF-05 / RF-06:** Security Score (0–100), WRI y Comparador de Versiones APK (`Resueltos`, `Nuevos`, `Persistentes`).
5. **RF-07 / RF-08 / RF-09:** Motor **FAIR + Monte Carlo (10,000 iter) + ROSI**, 4 Dashboards BI y 7 Reportes Temporales (`dim_tiempo`).
6. **RF-10 / RF-11:** ETL idempotente a Star Schema + Lakehouse Medallón Azure y Matriz **ODS** (`map_categoria_ods`).
7. **RF-12 / RF-13 / RF-14:** Asistente **RAG Híbrido** (Qdrant 384D) + PDF ReportLab, API REST FastAPI, Servidor **MCP** y reporte FinOps **Infracost**.
