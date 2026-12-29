# Bienvenido a AnzenCore v1.0 (Security & BI Platform)

Portal central de documentación técnica, manuales e informes del proyecto **AnzenCore** (**Grupo 6 — Inteligencia de Negocios SI885 - 2026-II**).

## 📑 Acceso Directo a los Entregables del Proyecto (Punto 11)

* 📘 **[Informe Final del Proyecto de Inteligencia de Negocios](INFORME_PROYECTO_BI_ANZENCORE.md):** Planteamiento del problema, objetivos, marco teórico, metodología en 7 fases (Modelo Estrella, ETL, MASVS/CVSS, Chaos Testing, Monte Carlo/FAIR/ROSI, Dashboards/CMI/ODS y Cloud IaC), resultados experimentales y conclusiones.
* 🌱 **[Alineación con los ODS (`map_categoria_ods`) e Indicador Propio MASVS L1 (Punto 8)](INFORME_ODS_PUNTO_8.md):** Diseño de la tabla `map_categoria_ods` (ODS 9 y 16 transversales + ODS 8 en Fintech, ODS 3 en Salud y ODS 4 en Educación) y justificación del indicador `% de apps del sector que cumplen MASVS L1`.
* 👤 **[Manual de Usuario](manuales/MANUAL_USUARIO.md):** Guía ilustrada paso a paso del escáner APK ampliado, el **Comparador de Versiones APK**, los 4 Dashboards BI, los 7 Reportes con filtros de tiempo (Año/Mes/Día), métricas mejoradas y el Asistente RAG/MCP con generación de PDFs.
* 🛠️ **[Manual Técnico y de Arquitectura](manuales/MANUAL_TECNICO.md):** Especificación de la arquitectura MVC, motor SAST ampliado, comparador de versiones APK, motor de métricas avanzadas, fórmulas matemáticas BI, RAG híbrido RRF+MMR, esquema de base de datos en Supabase y despliegue con Terraform.
* 💬 **[Guía de Asistente RAG Híbrido, PDF y Servidor MCP](tecnico/mcp_rag.md):** Arquitectura del motor RAG híbrido (BM25 + vectorial + RRF + MMR + benchmark), endpoints `POST /api/v1/chat`, `POST /api/v1/chat/pdf`, `GET /api/v1/chat/stats` y configuración de clientes MCP (`python -m app.mcp.server`).
* 🎬 **[Guion Estructurado para el Video Demo](manuales/GUION_VIDEO_DEMO.md):** Secuencia minuto a minuto siguiendo el orden sugerido de los 7 bloques de evaluación.
