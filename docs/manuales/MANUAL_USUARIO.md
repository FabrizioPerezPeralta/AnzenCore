# Manual de Usuario — AnzenCore v1.0 (Security & BI Dashboard)

**Plataforma de Análisis de Vulnerabilidades Móviles e Inteligencia de Negocios Financiera**

---

## 1. Introducción y Requisitos de Acceso

**AnzenCore** es una plataforma web interactiva que permite auditar archivos de aplicaciones móviles Android (`.apk`) mediante ingeniería inversa y transformar los hallazgos de seguridad en **indicadores financieros (FAIR / Monte Carlo / ROSI)**, **Cuadro de Mando Integral (CMI)** y **cumplimiento de Objetivos de Desarrollo Sostenible (ODS)**.

* **Navegadores soportados:** Google Chrome, Microsoft Edge, Mozilla Firefox o Safari (versión actualizada).
* **Recomendación de visualización:** Si utiliza Google Chrome, desactive el traductor automático de páginas para `localhost` o el dominio desplegado, ya que la plataforma se encuentra nativamente en español.

---

## 2. Inicio de Sesión y Registro de Analistas

1. Al abrir la plataforma, verá la pantalla de bienvenida dividida de **AnzenCore Security Management**.
2. **Para registrarse por primera vez:**
   - Haga clic en la pestaña **`✨ Registrarse`**.
   - Ingrese su nombre de usuario y una contraseña segura.
   - Haga clic en **`Crear Cuenta`**. El sistema confirmará el registro con cifrado `PBKDF2-HMAC-SHA256`.
3. **Para iniciar sesión:**
   - En la pestaña **`🔑 Ingresar`**, escriba su usuario y contraseña.
   - Presione **`Iniciar Sesión`**.

---

## 3. Navegación General del Sistema (Menú Lateral)

Una vez autenticado, el menú lateral izquierdo organiza el sistema en **4 categorías**:

1. **PANEL DE CONTROL:**
   - `🏠 Inicio`: Resumen ejecutivo de APKs analizados, hallazgos totales, usuarios online, tendencia de escaneos y descarga del agente móvil.
   - `📋 Historial APK`: Listado completo de binarios analizados y acceso al detalle técnico, normativo (Fintech SBS) y exportación PDF.
2. **📊 INTELIGENCIA DE NEGOCIO (Módulo BI):**
   - `📈 Dash. Gerencia`: Escenarios Monte Carlo (`P10`, `P50`, `P90`), franja de **Métricas Avanzadas** (**Security Score 0–100**, calificación `A+`–`F`, CVSS promedio/máximo, Índice WRI y esfuerzo SLA), Semáforo de Riesgo Global, Top 5 Inversión vs. Pérdida Evitada y Proyección de Deuda Técnica a 6 meses.
   - `💼 Dash. Negocio`: Gráfico Radar OWASP MASVS v2, Selector Sectorial ODS (`Fintech ODS 8`, `Salud ODS 3`, `Educación ODS 4`), Tabla `map_categoria_ods`, Indicador Propio `% Apps que cumplen MASVS L1`, Cuadro de Mando Integral y Campana de Gauss (*Benchmarking*).
   - `🛠️ Dash. Técnico`: Gráfico de Esfuerzo (horas) vs. CVSS, Backlog priorizado por ROI y Topología de Riesgo (*Grafo de Camino de Ataque*).
   - `⚖️ Panel Decisiones`: Top 3 inversiones prioritarias con botón de aprobación de presupuesto, curva de Costo de Inacción (30 días) y Matriz completa ROSI.
   - `📅 Reportes Tiempo (6+)`: **7 Reportes BI oficiales** filtrables por **Año, Mes, Día, Sector y Aplicación** con métricas avanzadas del período y descarga CSV individual.
   - `💬 Asistente RAG / MCP`: **Chatbot híbrido en lenguaje natural** con memoria multi-turno, streaming, descarga automática de **Reportes PDF ejecutivos** (ej. *"estadísticas del último mes"*), benchmark en vivo y guía de conexión directa para clientes **MCP** (Claude Desktop, Cursor, VS Code, Antigravity) y REST API.
   - `☁️ Costos IaC (FinOps)`: Análisis de costos cloud Terraform/OpenTofu/Infracost en `dev`, `staging` y `prod` (USD y PEN).
3. **ACCIONES:**
   - `📤 Escanear APK`: Carga y análisis SAST ampliado por ingeniería inversa de un archivo `.apk`.
   - `🔄 Comparar Versiones`: Comparativo entre dos versiones de un APK para verificar vulnerabilidades **resueltas**, **nuevas** y **persistentes**, evolución del **Security Score**, CVSS, WRI y permisos peligrosos.
   - `🔎 Escaneo Manual`: Diagnóstico heurístico auxiliar de URLs o direcciones IP.
4. **ADMINISTRACIÓN:**
   - `🤖 Agente Móvil`: Historial de reportes enviados desde dispositivos Android.
   - `📦 Calidad Repo`: Evaluación de métricas de código de repositorios públicos de GitHub.
   - `🌐 Comunidad`: Visualización en tiempo real de analistas activos en la plataforma.

---

## 4. Cómo Escanear una Aplicación Android (`.apk`)

1. En el menú lateral, seleccione **`📤 Escanear APK`**.
2. Arrastre su archivo `.apk` al recuadro de carga o haga clic en **`Browse files`** para seleccionarlo desde su equipo.
3. Presione el botón **`🔍 Analizar`**.
4. El motor de ingeniería inversa SAST ampliado extraerá automáticamente el `AndroidManifest.xml`, metadatos (`minSdkVersion`, `targetSdkVersion`, `versionName`), firma/certificados en `META-INF/` (detectando certificados de depuración o ausencia de firma), 18+ permisos peligrosos, componentes exportados, archivos DEX, secretos expuestos (AWS, Firebase, Stripe, GitHub PAT, Slack, Azure, SendGrid, JWT, RSA) y reglas de seguridad móvil (`insecure_storage`, `sensitive_logging`, `webview_file_access`, `insecure_intent`, `dynamic_code_loading`, `hardcoded_ip`, `clipboard_leak`, ausencia de Certificate Pinning y falta de detección de Root/Frida).
5. Al finalizar, verá el resumen del escaneo con 5 pestañas detalladas:
   - **`🔍 Hallazgos y MASVS`**: Explicación técnica, evidencia en código, clasificación `CWE`, `OWASP Mobile Top 10 2024`, control `MASVS v2`, vector `CVSS v3.1` y recomendación de parcheo.
   - **`🗂️ Artefactos`**: URLs, dominios, hashes y archivos sensibles detectados.
   - **`🏦 Sector Fintech`**: Dictamen de cumplimiento frente a las reglas `FINTECH-01` a `FINTECH-05` (**Resolución SBS N° 504-2021** y **PCI-DSS**).
   - **`💰 Impacto Financiero`**: Resumen rápido de pérdida anual esperada (FAIR) y tabla ROSI.
   - **`📤 Exportar`**: Botón **`📕 Descargar PDF`** para obtener el informe ejecutivo formal listo para auditoría.

---

## 5. Uso de los 4 Dashboards de Inteligencia de Negocios

En cualquiera de las 4 vistas bajo **📊 INTELIGENCIA DE NEGOCIO**:

1. **Seleccionar el APK a analizar:** En el selector superior **`🎯 Selecciona el APK a analizar`**, elija la aplicación cuyo perfil de riesgo desea estudiar. Todos los indicadores financieros y gráficos se recalcularán en vivo para ese binario.
2. **En `📈 Dash. Gerencia`:**
   - Revise las tarjetas de **Mejor Escenario (P10)**, **Riesgo Esperado (P50)** y **Peor Escenario (P90)** expresadas en Nuevos Soles (`S/.`).
   - Observe el **Semáforo de Riesgo Global** para determinar si la aplicación es apta para producción (Verde), requiere remediación preventiva (Amarillo) o es bloqueante (Rojo).
   - Analice la curva de **Proyección Algorítmica de Deuda Técnica (6 Meses)**.
3. **En `💼 Dash. Negocio`:**
   - Utilice el selector **`🌱 Configuración Sectorial ODS`** para elegir entre **Fintech (`ODS 8`)**, **Salud (`ODS 3`)** o **Educación (`ODS 4`)**.
   - Revise el **Indicador Propio (`% Apps del Sector que cumplen MASVS L1`)**, los controles L1 cumplidos por el APK y la tabla interactiva **`map_categoria_ods`**.
   - Consulte el **Cuadro de Mando Integral (CMI)** y la ubicación de su aplicación en la **Campana de Gauss de Benchmarking Sectorial**.
4. **En `🛠️ Dash. Técnico`:**
   - Identifique en la tabla de **Backlog Priorizado por ROI** qué vulnerabilidades debe atender primero el equipo de desarrollo y visualice la **Topología del Camino de Ataque**.
5. **En `⚖️ Panel Decisiones`:**
   - Revise las **Top 3 Acciones de Mayor Impacto Económico**, despliegue el análisis de consecuencias y haga clic en **`✅ Aprobar Presupuesto`** para simular la derivación del ticket a TI.
   - Observe la gráfica de **Costo de Inacción (30 días)** que muestra cuánto se encarece el riesgo por cada día de demora.

---

## 6. Reportes con Filtros de Tiempo (7 Reportes BI) y Asistente RAG / MCP

### 6.1. Centro de Reportes Temporales (`📅 Reportes Tiempo (6+)`)
1. Utilice los filtros superiores de `dim_tiempo` (**Año**, **Mes**, **Día**), **Sector** y **Aplicación** para acotar el período de estudio.
2. Revise la franja de **métricas mejoradas del período** (*Security Score, Calificación A+–F, CVSS Promedio/Máx., Índice WRI*) y los 4 KPIs ejecutivos.
3. Navegue por las **7 pestañas de reportes** (`RPT-01` Riesgo ALE, `RPT-02` Rentabilidad ROSI, `RPT-03` OWASP MASVS & CVSS, `RPT-04` Auditoría SBS 504-2021, `RPT-05` Sostenibilidad ODS, `RPT-06` Eficiencia DevSecOps y `RPT-07` FinOps Cloud IaC) y descargue cualquiera en formato **CSV**.

### 6.2. Asistente Conversacional RAG Híbrido, PDFs y Conexión MCP (`💬 Asistente RAG / MCP`)
1. En la pestaña **`💬 Chat RAG en Lenguaje Natural`**, utilice las preguntas rápidas o escriba cualquier consulta (p. ej. *"¿Cuál es el riesgo financiero ALE y ROSI en enero 2026?"*, *"¿Cuánto cuesta Azure en prod?"* o preguntas de seguimiento como *"¿y en dev?"*).
2. Para obtener un informe descargable al instante, escriba una solicitud como **`"Dame las estadísticas del último mes y genérame el PDF"`** (también entiende *"última semana"*, *"último trimestre"* o un año/mes específico): aparecerá el botón **`📄 Descargar Reporte PDF`** debajo de la respuesta.
3. Despliegue **`🔎 Ver fuentes RAG recuperadas`** debajo de cada respuesta para verificar las citas `[doc_id]` y los datos exactos que respaldan las cifras, o abra el panel **`🧪 Benchmark de Evaluación RAG`** para ejecutar los 12 casos oficiales en vivo.
4. En la pestaña **`🔌 Conectar Cliente MCP / API`**, copie la configuración JSON para conectar el servidor MCP (`python -m app.mcp.server`, incluyendo la herramienta `generar_reporte_pdf`) desde Claude Desktop, Cursor, VS Code o Antigravity, o utilice los endpoints `POST /api/v1/chat`, `POST /api/v1/chat/pdf` y `GET /api/v1/chat/stats`.

### 6.3. Comparador de Versiones de APK (`🔄 Comparar Versiones`)
1. En el menú lateral (**ACCIONES**), abra **`🔄 Comparar Versiones`**.
2. Elija uno de los **3 modos de comparación**:
   - **`📚 Historial vs. Historial`**: compare dos auditorías ya registradas en la plataforma.
   - **`📤 Historial vs. Nuevo APK`**: compare una versión base del historial contra un nuevo archivo `.apk` recién compilado.
   - **`📦 Subir 2 APKs al Vuelo`**: cargue directamente la **Versión Base (v1)** y la **Versión Nueva (v2)** para compararlas sin guardar previamente.
3. Revise el **veredicto automático** (*Mejoró*, *Empeoró*, *Sin cambios* o *Mixto*), las tarjetas horizontales de **Δ Security Score**, **Δ Hallazgos**, **Δ CVSS / WRI** y **Δ Esfuerzo SLA**, el gráfico comparativo por severidad y las 4 pestañas de detalle (**`✅ Resueltos`**, **`🚨 Nuevos`**, **`⏳ Persistentes`** y **`🔐 Permisos y Componentes`**).
4. Opcionalmente, haga clic en **`📥 Descargar Informe Comparativo (Markdown)`** para guardar el reporte de auditoría de regresión.
