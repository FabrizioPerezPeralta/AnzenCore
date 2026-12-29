# Caracteristicas

- Registro e inicio de sesion seguro (PBKDF2-HMAC-SHA256).
- Dashboard Streamlit MVC con diseño moderno (glassmorphism, tarjetas KPI interactivas y pestañas estilizadas).
- Carga, **análisis SAST ampliado de APK** (secretos Stripe/GitHub/Slack/Azure/SendGrid, firma `META-INF/`, `minSdkVersion`, 18+ permisos peligrosos, 9 reglas SAST adicionales OWASP Mobile 2024 / MASVS v2), historial de escaneos y exportación de reportes PDF.
- **Comparador de Versiones APK:** Contraste versión a versión (Historial vs. Historial, Historial vs. Nuevo APK o 2 APKs al vuelo) con hallazgos resueltos, nuevos y persistentes, Δ Security Score, diff de permisos y reporte Markdown.
- **Métricas Avanzadas de Postura:** Security Score (0–100), calificación (`A+`–`F`), Índice de Riesgo Ponderado (WRI), CVSS v3.1 promedio/máximo y esfuerzo SLA en franjas horizontales ejecutivas.
- **Inteligencia de Negocios (BI):** 4 Dashboards (Gerencia, Negocio, Técnico, Decisiones) + **7 Reportes BI** con filtros de tiempo (**Año, Mes y Día**).
- **Asistente Conversacional RAG Híbrido, PDFs y Servidor MCP:** Consultas en lenguaje natural con búsqueda híbrida BM25 + vectorial (RRF + MMR), memoria multi-turno, streaming y **descarga automática de PDFs ejecutivos** desde Streamlit, API REST (`POST /api/v1/chat`, `POST /api/v1/chat/pdf`, `GET /api/v1/chat/stats`) y clientes MCP (`python -m app.mcp.server`).
- Auditoría regulatoria **Res. SBS N° 504-2021 / PCI-DSS**, alineación **ODS (Agenda 2030)** y costos **FinOps IaC (Terraform/Infracost)**.
- API FastAPI para integraciones, Supabase PostgreSQL y despliegue en Azure Container Apps con Terraform.
