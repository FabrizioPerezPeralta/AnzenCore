<img src="media/logo-upt.png" style="width:1.088in;height:1.46256in" alt="Logo Universidad Privada de Tacna" />

# AnzenCore — Documentación Oficial del Proyecto (SI-885)

**Universidad Privada de Tacna (UPT)**  
**Facultad de Ingeniería — Escuela Profesional de Ingeniería de Sistemas**  
**Curso:** Inteligencia de Negocios (SI-885)  
**Docente:** Mag. Ing. Patrick Cuadros Quiroga  
**Proyecto:** AnzenCore - Analizador de Vulnerabilidades Móviles  

**Integrantes:**
- **Perez Peralta, Fabrizio Salvador Elias** (`2023077476`)
- **Cortez Mamani, Julio Samuel** (`2023077283`)
- **Arocutipa Arocutipa, Gian Franco** (`2023076790`)

---

## Documentos del Proyecto

| Código | Documento | Descripción | Enlace |
|---|---|---|---|
| **FD01** | **Informe de Factibilidad** | Estudio técnico, económico (con análisis **FinOps Infracost**), operativo, legal, social, ambiental y evaluación financiera (**B/C, VAN, TIR**). | [FD01_Informe_de_Factibilidad.md](FD01_Informe_de_Factibilidad.md) |
| **FD02** | **Documento de Visión** | Oportunidad de negocio, problema, perfiles de interesados/usuarios, capacidades del producto, restricciones y estándares. | [FD02_Documento_de_Vision.md](FD02_Documento_de_Vision.md) |
| **FD03** | **Especificación de Requerimientos (SRS)** | Procesos actual vs. propuesto, requerimientos funcionales/no funcionales, reglas de negocio (`FINTECH-01..05`), casos de uso y modelo lógico. | [FD03_Especificacion_de_Requerimientos_SRS.md](FD03_Especificacion_de_Requerimientos_SRS.md) |
| **FD04** | **Documento de Arquitectura (SAD)** | Arquitectura bajo modelo **4+1** (Casos de Uso, Lógica, Implementación, Procesos y Despliegue Cloud en Azure + Supabase) y atributos de calidad. | [FD04_Arquitectura_de_Software_SAD.md](FD04_Arquitectura_de_Software_SAD.md) |
| **FD05** | **Informe Final** | Antecedentes, marco teórico, metodología Kimball + DevSecOps, resultados experimentales (Monte Carlo, ROSI, RAG) y presupuesto. | [FD05_Informe_Final.md](FD05_Informe_Final.md) |
| **FD06** | **Propuesta del Proyecto** | Resumen ejecutivo, propuesta narrativa, roles del equipo, cronograma, hitos y evaluación financiera. | [FD06_Propuesta_del_Proyecto.md](FD06_Propuesta_del_Proyecto.md) |

---

## Carpeta de Diagramas (Mermaid y PlantUML)

Todos los diagramas arquitectónicos, de casos de uso, secuencia, clases, modelo dimensional y despliegue se encuentran en [`diagramas/`](diagramas/):

- `01_arquitectura_global.mmd` / `.puml` — Arquitectura Global del Sistema AnzenCore.
- `02_casos_de_uso.mmd` / `.puml` — Diagrama de Casos de Uso (`CU-01` a `CU-12`).
- `03_arquitectura_lakehouse_medallion.mmd` — Arquitectura Data Lakehouse Medallón (Bronze, Silver, Gold + ADLS Gen2).
- `04_modelo_dimensional_estrella.mmd` / `.puml` — Modelo Dimensional en Estrella (`Star Schema` + `MAP_CATEGORIA_ODS`).
- `05_secuencia_analisis_apk.mmd` / `.puml` — Secuencia de Análisis SAST + SBS + FAIR/Monte Carlo + ETL.
- `06_secuencia_rag_mcp.mmd` — Secuencia del Asistente RAG Híbrido (BM25 + Qdrant 384D + RRF + MMR + PDF/MCP).
- `07_despliegue_cloud_azure.mmd` / `.puml` — Despliegue Físico en Azure Container Apps + Supabase + GitHub Actions.
- `08_flujo_proceso_actual_vs_propuesto.mmd` — Flujo de Proceso Actual vs. Proceso Propuesto.
- `09_diagrama_clases_servicios.puml` — Diagrama de Clases de Servicios Principales.
- `09_diagrama_paquetes.mmd` — Diagrama de Paquetes (`app.*`).
- `10_diagrama_componentes.mmd` / `.puml` — Diagrama de Componentes UML del Sistema AnzenCore.
- [`diagramas/casos_de_uso/`](diagramas/casos_de_uso/) — **12 diagramas individuales de Casos de Uso** (`CU-01` a `CU-12`, en `.mmd` y `.puml`).
- [`diagramas/secuencias/`](diagramas/secuencias/) — **12 diagramas individuales de Secuencia** (`SEC-01` a `SEC-12`, uno por cada caso de uso, en `.mmd` y `.puml`).
