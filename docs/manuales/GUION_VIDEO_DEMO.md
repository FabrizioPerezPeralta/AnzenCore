# Guion Estructurado para el Video Demo — AnzenCore BI (Punto 11.B)

**Duración sugerida:** 8 a 12 minutos  
**Orden de presentación:**Sigue exactamente la secuencia oficial de los **7 bloques de evaluación** de la rúbrica de Inteligencia de Negocios.

---

## ⏱️ Bloque 1: Correcciones, Sector Fintech y Metodologías (00:00 – 01:30)
* **Qué mostrar en pantalla:**
  1. Pantalla de Login de **AnzenCore** (`http://localhost:8501`) y estructura del proyecto en VS Code (`app/dashboard/models`, `views`, `controllers`, `services`).
  2. Archivo [`app/dashboard/config/reglas_fintech.py`](../../app/dashboard/config/reglas_fintech.py).
* **Qué explicar:**
  - *"Presentamos **AnzenCore BI**, una plataforma de Inteligencia de Negocios enfocada en el sector **Fintech y Banca Móvil en el Perú**."*
  - *"Para garantizar rigor metodológico, combinamos la arquitectura **MVC** y prácticas **DevSecOps** con la **Metodología Dimensional de Kimball** para el Data Warehouse y el estándar cuantitativo **FAIR** para riesgo financiero."*
  - *"Implementamos un motor normativo específico para banca móvil (`reglas_fintech.py`) basado en la **Resolución SBS N° 504-2021**, **PCI-DSS v4.0** y la **Ley N° 29733**, que evalúa reglas bloqueantes como credenciales hardcodeadas (`FINTECH-01`) y ausencia de SSL Pinning (`FINTECH-02`)."*

---

## ⏱️ Bloque 2: Modelo Estrella (Data Warehouse) y Proceso ETL (01:30 – 03:00)
* **Qué mostrar en pantalla:**
  1. Diagrama del Modelo Estrella en [`docs/INFORME_PROYECTO_BI_ANZENCORE.md`](../INFORME_PROYECTO_BI_ANZENCORE.md) o [`docs/tecnico/dwh.md`](../tecnico/dwh.md).
  2. En el Dashboard: entrar a **`📤 Escanear APK`** o **`📋 Historial APK`** y mostrar cómo se extraen y transforman los datos de un APK real (ej. `com.falabella.falabellaApp`).
  3. Mostrar el workflow [`.github/workflows/etl-cron.yml`](../../.github/workflows/etl-cron.yml).
* **Qué explicar:**
  - *"El proceso **ETL** inicia cuando el motor estático (`apk_analyzer.py`) extrae los metadatos, permisos y código DEX del binario APK."*
  - *"En la fase de Transformación, cada hallazgo se enriquece con su taxonomía de seguridad, su simulación financiera y su mapeo ODS, cargándose en **Supabase PostgreSQL** sobre un **Modelo Estrella** compuesto por la tabla de hechos `fact_hallazgos_financieros` y las dimensiones `dim_aplicacion_apk`, `dim_taxonomia_seguridad`, `dim_regla_fintech`, `dim_tiempo` y `map_categoria_ods`."*

---

## ⏱️ Bloque 3: Clasificación OWASP MASVS / CWE y Validación CVSS v3.1 (03:00 – 04:30)
* **Qué mostrar en pantalla:**
  1. En **`📋 Historial APK`**, seleccionar un APK y abrir la pestaña **`🔍 Hallazgos y MASVS`** y luego la pestaña **`🏦 Sector Fintech`**.
  2. Mostrar brevemente [`app/dashboard/services/clasificador_owasp_cvss.py`](../../app/dashboard/services/clasificador_owasp_cvss.py).
* **Qué explicar:**
  - *"Cada vulnerabilidad detectada es clasificada automáticamente contra 22 tipologías en `clasificador_owasp_cvss.py`, asignando su identificador **CWE**, su categoría **OWASP Mobile Top 10 (2024)**, su control **OWASP MASVS v2.0** (`L1`, `L2` o `MASVS-R`) y calculando matemáticamente su vector y puntaje base **CVSS v3.1** según la fórmula oficial de FIRST.org."*
  - *"En la pestaña **Sector Fintech**, el sistema valida automáticamente qué controles de la SBS se cumplen (`✅ CUMPLE`) o se infringen (`❌ INCUMPLIMIENTO`)."*

---

## ⏱️ Bloque 4: Ingeniería del Caos, Simulación Monte Carlo y Modelo Financiero FAIR (04:30 – 06:15)
* **Qué mostrar en pantalla:**
  1. Workflow [`.github/workflows/chaos-testing.yml`](../../.github/workflows/chaos-testing.yml).
  2. Archivos [`modelo_financiero_fair.py`](../../app/dashboard/services/modelo_financiero_fair.py), [`simulacion_escenarios.py`](../../app/dashboard/services/simulacion_escenarios.py) y [`calculadora_rosi.py`](../../app/dashboard/services/calculadora_rosi.py).
* **Qué explicar:**
  - *"Sometemos la plataforma a pruebas de resiliencia e **Ingeniería del Caos** automatizadas en GitHub Actions."*
  - *"En el núcleo financiero, implementamos el modelo **FAIR** desglosando cada brecha en 6 componentes de pérdida en Soles (`PEN`): Respuesta a incidentes, Fraude transaccional, Multas SBS/Ley 29733 (en UITs), Caída del servicio, Pérdida de clientes (Churn) y Daño reputacional."*
  - *"Con `simulacion_escenarios.py` ejecutamos una simulación estocástica de **Monte Carlo con distribuciones Beta-PERT y Triangulares** para obtener tres escenarios probabilísticos de pérdida anual: **Mejor Escenario (P10)**, **Escenario Esperado (P50)** y **Peor Escenario Catastrófico (P90)**."*

---

## ⏱️ Bloque 5: Dashboards BI, Cuadro de Mando Integral (CMI) y ODS (06:15 – 09:00)
* **Qué mostrar en pantalla (Recorrido en vivo por las 4 vistas de `📊 INTELIGENCIA DE NEGOCIO`):**
  1. **`📈 Dash. Gerencia`:** Mostrar las tarjetas `P10 / P50 / P90`, el **Semáforo de Riesgo Global**, el gráfico **Top 5 Inversión vs. Pérdida Evitada** y el **Algoritmo 1: Proyección de Deuda Técnica a 6 meses**.
  2. **`💼 Dash. Negocio`:**
     - Mostrar el **Gráfico Radar de Cumplimiento MASVS**.
     - **Demostrar el Punto 8 (ODS):** Cambiar en vivo el selector **`🌱 Configuración Sectorial ODS`** entre **Fintech (`ODS 8`)**, **Salud (`ODS 3`)** y **Educación (`ODS 4`)**, mostrando cómo **ODS 9 y 16** se mantienen transversales y cómo se actualiza la tabla **`map_categoria_ods`**.
     - Mostrar el **Indicador Propio (`% de Apps del Sector que cumplen MASVS L1`)** y abrir el desplegable de **Justificación del Aporte y Script SQL**.
     - Mostrar el **Cuadro de Mando Integral (CMI)** y el **Algoritmo 2: Campana de Gauss (Benchmarking Sectorial)**.
  3. **`🛠️ Dash. Técnico`:** Mostrar el gráfico de dispersión **Horas vs. CVSS**, el **Backlog priorizado por ROI** y el **Algoritmo 3: Grafo de Camino de Ataque (Kill Chain)**.
  4. **`⚖️ Panel Decisiones`:** Mostrar el **Top 3 de Acciones**, hacer clic en **`✅ Aprobar Presupuesto`**, mostrar el **Algoritmo 4: Curva de Costo de Inacción (30 días)** y la **Matriz completa ROSI**.

---

## ⏱️ Bloque 6: Automatización de Nube y Documentación (09:00 – 10:15)
* **Qué mostrar en pantalla:**
  1. Carpeta [`infra/terraform/`](../../infra/terraform/) y diagramas en [`docs/diagrams/`](../diagrams/).
  2. Pestaña **Actions** en el repositorio de GitHub mostrando los workflows (`ci.yml`, `security.yml`, `sonarcloud.yml`, `terraform.yml`, `documentation.yml`).
* **Qué explicar:**
  - *"Toda la infraestructura en **Azure Container Apps** está declarada como código con **Terraform** y auditada automáticamente con **SonarCloud**, **Semgrep** y **Snyk**, generando documentación viva y diagramas arquitectónicos en cada despliegue."*

---

## ⏱️ Bloque 7: Conclusiones del Informe y Cierre (10:15 – 11:00)
* **Qué explicar:**
  - *"Como conclusión principal, demostramos que mitigar preventivamente las vulnerabilidades críticas de nivel MASVS-L1 en una app Fintech genera un retorno superior a **80 veces lo invertido**, protegiendo tanto la rentabilidad empresarial como los Objetivos de Desarrollo Sostenible **ODS 8, 9 y 16**."*
