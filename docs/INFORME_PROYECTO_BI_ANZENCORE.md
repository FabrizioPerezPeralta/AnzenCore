# INFORME FINAL DEL PROYECTO DE INTELIGENCIA DE NEGOCIOS: ANZENCORE BI

**Universidad Privada de Tacna (UPT)**  
**Facultad de Ingeniería — Escuela Profesional de Ingeniería de Sistemas**  
**Asignatura:** Inteligencia de Negocios (SI885 - 2026-II)  
**Grupo:** Grupo 6  
**Sistema:** **AnzenCore v1.0** — *Plataforma de Inteligencia de Negocios y Cuantificación Financiera de Riesgo Cibernético Móvil (SAST / FAIR / ROSI / OWASP MASVS v2.0)*

---

## Tabla de Contenidos

1. [Planteamiento del Problema y Sector de Estudio](#1-planteamiento-del-problema-y-sector-de-estudio)
2. [Objetivos del Proyecto](#2-objetivos-del-proyecto)
3. [Marco Teórico](#3-marco-teórico)
4. [Metodología e Implementación (Orden de 7 Fases)](#4-metodología-e-implementación-orden-de-7-fases)
   - [4.1. Fase 1: Correcciones, Sector Fintech y Metodologías](#41-fase-1-correcciones-sector-fintech-y-metodologías)
   - [4.2. Fase 2: Modelo Estrella (Data Warehouse) y Proceso ETL](#42-fase-2-modelo-estrella-data-warehouse-y-proceso-etl)
   - [4.3. Fase 3: Clasificación OWASP MASVS v2 / CWE / CVSS v3.1 y Validación](#43-fase-3-clasificación-owasp-masvs-v2--cwe--cvss-v31-y-validación)
   - [4.4. Fase 4: Ingeniería del Caos, Simulación Monte Carlo y Modelo Financiero FAIR/ROSI](#44-fase-4-ingeniería-del-caos-simulación-monte-carlo-y-modelo-financiero-fairrosi)
   - [4.5. Fase 5: Dashboards BI, Cuadro de Mando Integral (CMI) y Alineación ODS](#45-fase-5-dashboards-bi-cuadro-de-mando-integral-cmi-y-alineación-ods)
   - [4.6. Fase 6: Automatización en la Nube (Terraform / CI-CD) y Documentación Viva](#46-fase-6-automatización-en-la-nube-terraform--ci-cd-y-documentación-viva)
5. [Resultados Cuantitativos y Experimentales](#5-resultados-cuantitativos-y-experimentales)
6. [Conclusiones y Recomendaciones](#6-conclusiones-y-recomendaciones)

---

## 1. Planteamiento del Problema y Sector de Estudio

### 1.1. Descripción de la Problemática
En el ecosistema de **Banca Móvil y Fintech en el Perú**, las aplicaciones móviles Android (`.apk`) constituyen el canal principal de transacciones financieras minoristas y empresariales. Sin embargo, existe una desconexión crítica entre los equipos técnicos de ciberseguridad (DevSecOps) y los comités ejecutivos de toma de decisiones (Gerencia General, Directorio y Riesgos):

1. **Asimetría de Lenguaje Técnico vs. Financiero:** Los escáneres tradicionales de seguridad estática (SAST) reportan cientos de hallazgos expresados en métricas puramente técnicas (códigos CWE o puntajes CVSS), sin responder a la pregunta gerencial clave: *¿Cuánto dinero perderá la organización si esta vulnerabilidad es explotada hoy y cuál es el retorno financiero (ROSI) de invertir horas de ingeniería en repararla?*
2. **Riesgo Regulatorio y Sanciones Legales:** En el Perú, el despliegue de una aplicación financiera con credenciales hardcodeadas (`CWE-798`), ausencia de *Certificate Pinning* (`CWE-295`) o almacenamiento local sin cifrar (`CWE-312`) infringe directamente la **Resolución SBS N° 504-2021** (*Reglamento para la Gestión de la Seguridad de la Información y la Ciberseguridad*), el estándar **PCI-DSS v4.0** y la **Ley N° 29733** (*Ley de Protección de Datos Personales*), exponiendo a las entidades a multas de hasta **100 UIT** ($\text{S/. } 535,000\text{ PEN}$), fraude transaccional masivo y pérdida de clientes (*churn*).
3. **Priorización Ineficiente del Backlog de Remediación:** Al carecer de un modelo probabilístico de pérdida esperada, los equipos de desarrollo suelen atender vulnerabilidades por orden de aparición o percepción subjetiva, dejando expuestos los vectores con mayor relación pérdida-evitada por sol invertido.

### 1.2. Formulación del Problema
* **Problema General:** ¿De qué manera la implementación de una plataforma de Inteligencia de Negocios basada en ingeniería inversa de APKs, el modelo cuantitativo **FAIR**, simulación estocástica **Monte Carlo** y el estándar **OWASP MASVS v2.0** mejora la toma de decisiones gerenciales, financieras y técnicas en la mitigación del riesgo cibernético móvil del sector Fintech?

---

## 2. Objetivos del Proyecto

### 2.1. Objetivo General
Implementar **AnzenCore BI**, una solución integral de Inteligencia de Negocios y análisis estático de vulnerabilidades móviles (`.apk`) que transforma hallazgos técnicos de ingeniería inversa en indicadores financieros (**SLE, ALE, ROSI**), proyecciones estocásticas (**Monte Carlo P10/P50/P90**), métricas estratégicas (**CMI / Balanced Scorecard**) y cumplimiento sostenible (**ODS Agenda 2030**), desplegada sobre arquitectura en la nube automatizada con **Terraform** y **DevSecOps**.

### 2.2. Objetivos Específicos
1. **OE-01 (Modelo Dimensional y ETL):** Diseñar un esquema en estrella (*Star Schema*) en PostgreSQL/Supabase que integre los hechos de escaneos y hallazgos financieros con las dimensiones de tiempo, aplicación APK, taxonomía OWASP/CWE, reglas regulatorias SBS y mapeo ODS (`map_categoria_ods`).
2. **OE-02 (Clasificación Estándar y Normativa Sectorial):** Implementar un motor determinista de clasificación bajo **OWASP MASVS v2.0**, **OWASP Mobile Top 10 (2024)**, **CWE** y cálculo exacto del puntaje **CVSS v3.1** según la especificación oficial de FIRST.org, junto con un validador de pase a producción para el sector Fintech (**Resolución SBS N° 504-2021**).
3. **OE-03 (Cuantificación Financiera y Estocástica):** Construir un motor matemático basado en la metodología **FAIR**, simulación de **Monte Carlo (10,000 iteraciones)** con distribuciones Beta-PERT y Triangulares, y priorización presupuestaria mediante **ROSI (*Return on Security Investment*)**.
4. **OE-04 (Analítica Avanzada y Cuadros de Mando):** Desarrollar 4 Dashboards especializados (*Gerencia, Negocio/CMI, Técnico y Panel de Decisiones*) respaldados por 4 modelos algorítmicos: Regresión Compuesta de Deuda Técnica, Campana de Gauss (*Z-Score Benchmarking*), Teoría de Grafos (*Kill Chain Attack Path*) e Interés Compuesto de Costo de Inacción.
5. **OE-05 (Sostenibilidad y Gobernanza Cloud):** Alinear los resultados técnicos y financieros con los **Objetivos de Desarrollo Sostenible (ODS 9, ODS 16 y ODS 8/3/4)** mediante el indicador propio `% de apps del sector que cumplen MASVS L1`, automatizando el ciclo de vida con **GitHub Actions**, **Chaos Testing** y **Terraform** sobre Azure Container Apps.

---

## 3. Marco Teórico

### 3.1. Estándares de Seguridad Móvil: OWASP MASVS v2.0 y CVSS v3.1
* **OWASP MASVS v2.0 (*Mobile Application Security Verification Standard*):** Define los controles de seguridad para aplicaciones móviles organizados en dominios críticos (`MASVS-STORAGE`, `MASVS-CRYPTO`, `MASVS-AUTH`, `MASVS-NETWORK`, `MASVS-PLATFORM`, `MASVS-CODE`, `MASVS-RESILIENCE`) y tres perfiles de aseguramiento: **Nivel 1 (L1 - Seguridad Estándar)**, **Nivel 2 (L2 - Defensa en Profundidad para Banca/Salud)** y **MASVS-R (Resiliencia contra Ingeniería Inversa)**.
* **CVSS v3.1 (*Common Vulnerability Scoring System*):** Estándar mantenido por FIRST.org que cuantifica la severidad intrínseca de una vulnerabilidad en una escala de $[0.0, 10.0]$ a partir de métricas de Explotabilidad ($AV, AC, PR, UI$), Alcance ($S$) e Impacto sobre la tríada CIA ($C, I, A$):
  $$\text{ISS} = 1 - \left[ (1 - \text{Impact}_C) \times (1 - \text{Impact}_I) \times (1 - \text{Impact}_A) \right]$$

### 3.2. Modelo Cuantitativo de Riesgo FAIR (*Factor Analysis of Information Risk*)
El estándar **FAIR** traduce la incertidumbre cibernética en impacto monetario esperado mediante dos variables fundamentales:
1. **SLE (*Single Loss Expectancy* - Pérdida Esperada por Evento):** Suma de los 6 componentes primarios y secundarios de pérdida ante una brecha en moneda nacional ($\text{PEN}$):
   $$\text{SLE} = L_{\text{Respuesta}} + L_{\text{Fraude}} + L_{\text{Multas SBS/ANPDP}} + L_{\text{Caída Servicio}} + L_{\text{Churn Clientes}} + L_{\text{Reputación}}$$
2. **ALE (*Annualized Loss Expectancy* - Pérdida Anualizada Esperada):** Producto del impacto de un evento por su frecuencia anual de ocurrencia ($\text{ARO}$):
   $$\text{ALE} = \text{SLE} \times \text{ARO}$$

### 3.3. Simulación Estocástica de Monte Carlo con Distribución Beta-PERT
Dado que el impacto de una brecha móvil no es un valor fijo sino una variable aleatoria asimétrica, AnzenCore modela cada componente de costo mediante una distribución **Beta-PERT** definida por tres parámetros expertos $(x_{\min}, x_{\text{mode}}, x_{\max})$ y parámetro de escala $\lambda = 4$:
$$\alpha = 1 + \lambda \left( \frac{x_{\text{mode}} - x_{\min}}{x_{\max} - x_{\min}} \right), \quad \beta = 1 + \lambda \left( \frac{x_{\max} - x_{\text{mode}}}{x_{\max} - x_{\min}} \right)$$
Tras ejecutar $N = 10,000$ iteraciones estocásticas independientes, se extraen los percentiles de decisión gerencial: **Escenario Optimista ($P_{10}$)**, **Escenario Esperado/Mediana ($P_{50}$)** y **Escenario Catastrófico ($P_{90}$)**.

### 3.4. Retorno de Inversión en Seguridad (ROSI)
Permite priorizar el presupuesto de ingeniería en función de la eficiencia de capital:
$$\Delta\text{ALE (Pérdida Evitada)} = \text{ALE}_{\text{sin parche}} \times \text{Efectividad}_{\text{mitigación}}$$
$$\text{ROSI (\%)} = \left( \frac{\Delta\text{ALE} - \text{Costo}_{\text{Remediación}}}{\text{Costo}_{\text{Remediación}}} \right) \times 100, \quad \text{Eficiencia} = \frac{\Delta\text{ALE}}{\text{Costo}_{\text{Remediación}}}$$

---

## 4. Metodología e Implementación (Orden de 7 Fases)

El desarrollo del proyecto combinó la **Metodología de Ralph Kimball** (ciclo de vida dimensional para el Data Warehouse y BI) con prácticas **DevSecOps** e ingeniería cuantitativa de riesgos, estructuradas en 7 fases secuenciales:

---

### 4.1. Fase 1: Correcciones, Sector Fintech y Metodologías
1. **Arquitectura MVC Limpia:** Se desacopló la aplicación en Modelos ([`supabase_model.py`](../app/dashboard/models/supabase_model.py)), Controladores ([`dashboard_controller.py`](../app/dashboard/controllers/dashboard_controller.py)), Vistas ([`dashboard_view.py`](../app/dashboard/views/dashboard_view.py)) y Servicios Analíticos especializados (`app/dashboard/services/`).
2. **Seguridad de Credenciales:** Se migró el almacenamiento de contraseñas a `PBKDF2-HMAC-SHA256` con $260,000$ iteraciones (cumpliendo la regla SonarQube `S5344`) y gestión de secretos fuera del código fuente.
3. **Especialización en el Sector Financiero Peruano (Fintech):** Se codificó el motor [`reglas_fintech.py`](../app/dashboard/config/reglas_fintech.py) que evalúa automáticamente 5 reglas críticas bloqueantes y no bloqueantes (`FINTECH-01` a `FINTECH-05`) alineadas a la **Resolución SBS N° 504-2021**, **Circular G-140-2009**, **PCI-DSS v4.0** y **Ley N° 29733**, emitiendo un dictamen automatizado de pase a producción (`APROBADO`, `APROBADO CONDICIONADO` o `RECHAZADO`).

---

### 4.2. Fase 2: Modelo Estrella (Data Warehouse) y Proceso ETL

Siguiendo la metodología dimensional de **Kimball**, se definió el grano del proceso de negocio como *"un hallazgo de vulnerabilidad móvil detectado y cuantificado financieramente en un escaneo de APK"*.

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

* **Proceso ETL Automatizado y Carga Periódica (`0 2 * * *`):**
  1. **Disparo y Orquestación (*Trigger*):** El workflow programado [`.github/workflows/etl-cron.yml`](../.github/workflows/etl-cron.yml) se ejecuta diariamente a las **`02:00 AM UTC` (`21:00 PET`)** invocando [`app/dashboard/services/etl_automatizado.py`](../app/dashboard/services/etl_automatizado.py), complementado con ingesta reactiva (*Event-Driven*) cada vez que un usuario analiza un nuevo `.apk`.
  2. **Extracción (*Extract*):** El motor [`apk_analyzer.py`](../app/dashboard/services/apk_analyzer.py) descompila la estructura del binario `.apk`, extrae el `AndroidManifest.xml`, certificados, librerías `.so` y código `classes.dex`, e identifica permisos peligrosos, secretos embebidos y configuraciones inseguras, junto con los reportes incrementales del Agente Móvil y costos FinOps IaC.
  3. **Transformación (*Transform*):** Los hallazgos brutos son enriquecidos por [`clasificador_owasp_cvss.py`](../app/dashboard/services/clasificador_owasp_cvss.py) (vectores CVSS v3.1 y controles MASVS v2), evaluados contra la **Resolución SBS N° 504-2021** ([`reglas_fintech.py`](../app/dashboard/config/reglas_fintech.py)), simulados financieramente por [`simulacion_escenarios.py`](../app/dashboard/services/simulacion_escenarios.py) (10,000 iteraciones Beta-PERT) y [`calculadora_rosi.py`](../app/dashboard/services/calculadora_rosi.py), y cruzados con [`mapeador_ods.py`](../app/dashboard/services/mapeador_ods.py).
  4. **Carga Idempotente (*Load Upsert*) y Auditoría:** Se actualizan las 5 dimensiones y la tabla de hechos `fact_hallazgos_financieros` en **Supabase PostgreSQL** empleando claves compuestas deterministas `SHA-256` (`ON CONFLICT DO UPDATE`, garantizando `0` duplicados y `0` nulos) y generando el snapshot auditable [`data/etl_snapshots/ultimo_lote_etl_dwh.json`](../data/etl_snapshots/ultimo_lote_etl_dwh.json).

![Diagrama de Procesos Automatizados ETL](diagrams/proceso_etl_automatizado.png)

---

### 4.3. Fase 3: Clasificación OWASP MASVS v2 / CWE / CVSS v3.1 y Validación

En [`app/dashboard/services/clasificador_owasp_cvss.py`](../app/dashboard/services/clasificador_owasp_cvss.py) se implementó una matriz unificada de **22 tipologías de hallazgos móviles**, calculando su puntuación CVSS v3.1 exacta según la fórmula de redondeo superior (`round_up`) de FIRST.org:

| Tipo de Hallazgo (`finding_type`) | CWE ID | OWASP Mobile Top 10 (2024) | Control OWASP MASVS v2.0 | Nivel | Vector CVSS v3.1 | Score Base | Severidad |
| :--- | :---: | :--- | :--- | :---: | :--- | :---: | :---: |
| `hardcoded_secret` | `CWE-798` | M1: Improper Credential Usage | `MASVS-AUTH-1` | L1 | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | **9.1** | Crítico |
| `webview_interface` | `CWE-94` | M7: Insufficient Binary Protections | `MASVS-PLATFORM-2` | L2 | `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` | **10.0** | Crítico |
| `webview_xss` | `CWE-79` | M7: Insufficient Binary Protections | `MASVS-PLATFORM-2` | L1 | `AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N` | **9.3** | Crítico |
| `tls_bypass` | `CWE-295` | M5: Insecure Communication | `MASVS-NETWORK-2` | L2 | `AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | **8.1** | Alto/Crítico |
| `manifest_debug` | `CWE-489` | M8: Security Misconfiguration | `MASVS-CODE-4` | L1 | `AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L` | **7.9** | Alto/Crítico |
| `insecure_communication` | `CWE-319` | M5: Insecure Communication | `MASVS-NETWORK-1` | L1 | `AV:A/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N` | **7.4** | Alto |
| `missing_certificate_pinning` | `CWE-295` | M5: Insecure Communication | `MASVS-NETWORK-2` | L2 | `AV:A/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N` | **6.4** | Medio/Alto |
| `insecure_storage` | `CWE-312` | M9: Insecure Data Storage | `MASVS-STORAGE-1` | L1 | `AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | **5.5** | Medio/Alto |
| `lack_of_root_detection` | `CWE-919` | M7: Insufficient Binary Protections | `MASVS-RESILIENCE-1` | R | `AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | **6.8** | Medio |
| `lack_of_obfuscation` | `CWE-693` | M7: Insufficient Binary Protections | `MASVS-CODE-2` | R | `AV:L/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | **4.0** | Medio/Bajo |

---

### 4.4. Fase 4: Ingeniería del Caos, Simulación Monte Carlo y Modelo Financiero FAIR/ROSI

1. **Ingeniería del Caos (*Chaos Testing*):** A través del workflow [`.github/workflows/chaos-testing.yml`](../.github/workflows/chaos-testing.yml), se somete la plataforma y la API a pruebas de resiliencia ante fallos de red, latencia de base de datos y cargas malformadas, asegurando continuidad operativa.
2. **Modelo Financiero FAIR ([`modelo_financiero_fair.py`](../app/dashboard/services/modelo_financiero_fair.py)):** Parametriza los costos reales del mercado peruano (Valor UIT 2026 = $\text{S/. } 5,350\text{ PEN}$, tarifa de desarrollador DevSecOps = $\text{S/. } 95.0\text{/hora}$, tarifa de peritaje forense = $\text{S/. } 550.0\text{/hora}$).
3. **Simulación Estocástica Monte Carlo ([`simulacion_escenarios.py`](../app/dashboard/services/simulacion_escenarios.py)):** Ejecuta corridas estocásticas por cada APK específico (`simular_escenarios_apk`) utilizando una semilla reproducible basada en la firma de hallazgos del binario.
4. **Calculadora ROSI ([`calculadora_rosi.py`](../app/dashboard/services/calculadora_rosi.py)):** Ordena el backlog de mitigación descendentemente por el ratio de **Soles Salvados por cada Sol Invertido**.

---

### 4.5. Fase 5: Dashboards BI, Reportes Temporales, UX Streamlit, RAG Híbrido (Qdrant) y Servidor MCP

Además del **Observatorio Público** pre-login y las mejoras de UX en Streamlit (`styles.py` / `theme.css` con alternancia **Dark/Light**, rutas persistentes `?section=`, caché TTL 30s, banner SBS y búsqueda interactiva en Historial APK), se construyeron **4 Dashboards interactivos**, **7 Reportes Temporales**, el **Comparador de Versiones APK** y el **Asistente RAG Híbrido con Qdrant Local + Servidor MCP**:

![Arquitectura RAG Híbrida, Qdrant Local y Servidor MCP](diagrams/arquitectura_rag_qdrant_mcp.png)

1. **📈 Dashboard de Gerencia (`render_dash_gerencia`):**
   - Tarjetas ejecutivas de escenarios Monte Carlo (**Mejor Escenario P10**, **Riesgo Esperado P50** y **Peor Escenario P90**).
   - **Semáforo de Riesgo Global (Gauge):** Calibrado según apetito de riesgo empresarial ($<\text{S/. } 80,000$ Verde/Tolerable; $\text{S/. } 80,000 - 300,000$ Amarillo/Moderado; $>\text{S/. } 300,000$ Rojo/Crítico Bloqueante).
   - **Gráfico Comparativo Top 5:** Costo de Remediación vs. Pérdida Anual Evitada.
   - **Algoritmo 1 (Forecasting por Regresión Compuesta):** Proyecta el crecimiento exponencial de la deuda técnica a 6 meses: $VF = VA \times (1 + r)^t$.
2. **💼 Dashboard de Negocio y Áreas (`render_dash_negocio`):**
   - **Gráfico Radar de Cumplimiento OWASP MASVS v2.0** sobre los 5 dominios principales (*Almacenamiento V2, Criptografía V3, Autenticación V4, Red V5 y Resiliencia V8*).
   - **Cuadro de Mando Integral (CMI / Balanced Scorecard):** Evalúa el impacto en las 4 perspectivas estratégicas (*Financiera, Clientes, Procesos Internos, Aprendizaje y Crecimiento*).
   - **Punto 8 (ODS - Tabla `map_categoria_ods` e Indicador Propio):**
     - Selector multisectorial que mantiene fijos **ODS 9 y ODS 16**, y asigna **ODS 8** para Fintech (conmutando a **ODS 3** en Salud u **ODS 4** en Educación).
     - Cálculo en tiempo real del **Indicador Propio**: **`% de apps del sector que cumplen MASVS L1`** y **`% de controles MASVS L1 cumplidos`** por la aplicación.
   - **Algoritmo 2 (Estadística Inferencial - Campana de Gauss):** Calcula el *Z-Score* y el percentil de seguridad de la entidad frente a la distribución normal ($\mu, \sigma$) de la industria financiera.
3. **🛠️ Dashboard Técnico (`render_dash_tecnico`):**
   - Gráfico de dispersión (*Scatter Plot*) de **Esfuerzo en Horas vs. Impacto CVSS** ponderado por tamaño de pérdida evitada.
   - **Backlog Técnico Priorizado por ROI.**
   - **Algoritmo 3 (Teoría de Grafos - Camino de Ataque / Kill Chain):** Modela los vectores de entrada y vulnerabilidades como un grafo dirigido hacia el impacto financiero.
4. **⚖️ Panel de Decisiones (`render_dash_decisiones`):**
   - **Top 3 Acciones de Mayor Impacto Económico** con desglose de consecuencias, inversión requerida, eficiencia ($x$ veces lo invertido) y botón de aprobación presupuestaria.
   - **Algoritmo 4 (Matemáticas Financieras - Costo de Inacción):** Proyecta día a día (30 días) la inflación del costo de remediación por postergar el parcheo de la vulnerabilidad Prioridad #1.
   - **Matriz Consolidada de Inversiones ROSI.**

---

### 4.6. Fase 6: Automatización en la Nube (Terraform / OpenTofu), Reporte de Costos IaC (Infracost) y Documentación Viva

1. **Infraestructura como Código (Terraform / OpenTofu en Azure):** En [`infra/terraform/`](../infra/terraform/) se declaró el aprovisionamiento reproducible multi-ambiente (`dev`, `staging`, `prod`) de `Azure Resource Group`, `Azure Container Registry (ACR)`, `Log Analytics Workspace`, `Container Apps Environment`, `Azure Blob Storage` y las aplicaciones `anzencore-dashboard` y `anzencore-api`, incluyendo etiquetado contable obligatorio (`common_tags` con `cost_center = "CC-FINTECH-SEC-06"`).
2. **Reporte de Costos de Infraestructura como Código (Infracost FinOps):** Se integraron los descriptores [`infracost.yml`](../infracost.yml), [`infra/terraform/infracost-usage.yml`](../infra/terraform/infracost-usage.yml) y el servicio [`iac_cost_service.py`](../app/dashboard/services/iac_cost_service.py), generando automáticamente el informe [`docs/arquitectura/REPORTE_COSTOS_IAC.md`](arquitectura/REPORTE_COSTOS_IAC.md) y [`infra/terraform/cost-report.json`](../infra/terraform/cost-report.json) tanto en el Dashboard de Streamlit (`☁️ Costos IaC (FinOps)`) como en el pipeline CI/CD:
   - **Ambiente Desarrollo (`dev`):** $\text{\$5.25 USD/mes}$ ($\text{S/. 19.69 PEN/mes}$).
   - **Ambiente Pre-Producción (`staging`):** $\text{\$14.63 USD/mes}$ ($\text{S/. 54.86 PEN/mes}$).
   - **Ambiente Producción (`prod`):** $\text{\$34.85 USD/mes}$ en Azure + $\text{\$25.00 USD/mes}$ en Supabase PostgreSQL Pro = **$\text{\$59.85 USD/mes}$ ($\text{S/. 224.44 PEN/mes}$ / $\text{S/. 2,693.28 PEN/año}$)**, logrando un **ahorro FinOps del 64.5% al 75.6%** frente a clusters Kubernetes tradicionales (AKS) o máquinas virtuales dedicadas (IaaS).
3. **Pipelines DevSecOps (11 Workflows en `.github/workflows/`):**
   - `ci.yml`: Ejecución automatizada de pruebas unitarias, integración, BDD e interfaz con reporte de cobertura.
   - `security.yml` y `sonarcloud.yml`: Análisis SAST/SCA/IaC con **SonarCloud**, **Semgrep** y **Snyk**.
   - `chaos-testing.yml` y `quality-extended.yml`: Pruebas de caos y mutación (`mutmut`).
   - `etl-cron.yml`: Ejecución programada diaria del proceso ETL y simuladores.
   - `terraform.yml`, `infracost.yml`, `deploy.yml`, `release.yml` y `documentation.yml`: Validación de infraestructura, generación automática del reporte de costos IaC en el *GitHub Step Summary*, generación de los diagramas de arquitectura ([`generador_diagramas_arquitectura.py`](../app/dashboard/services/generador_diagramas_arquitectura.py)), despliegue continuo en Azure, versionamiento semántico y publicación automática con **MkDocs Material**.

![Diagrama de Infraestructura Cloud](diagrams/infrastructure.png)

---

## 5. Resultados Cuantitativos y Experimentales

### 5.1. Resultados de la Simulación Monte Carlo (10,000 Iteraciones - Sector Fintech)

Al evaluar las vulnerabilidades críticas y altas más representativas de la banca móvil peruana mediante [`simulacion_escenarios.py`](../app/dashboard/services/simulacion_escenarios.py), se obtuvieron los siguientes escenarios probabilísticos de Pérdida Anual Esperada ($\text{ALE}$ en Nuevos Soles $\text{PEN}$):

| Vulnerabilidad Móvil Evaluada | Código / CWE | ALE P10 (Mejor Escenario) | ALE P50 (Escenario Esperado) | ALE P90 (Peor Escenario) | SLE Promedio por Evento |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Credenciales y Llaves API Hardcodeadas** | `FINTECH-01` (`CWE-798`) | S/. 281,420.50 | **S/. 548,910.25** | **S/. 912,340.80** | S/. 1,345,120.00 |
| **Falta de Certificate Pinning (SSL Pinning)** | `FINTECH-02` (`CWE-295`) | S/. 92,150.10 | **S/. 189,430.60** | **S/. 342,890.15** | S/. 541,230.00 |
| **Almacenamiento Local de Datos sin Cifrar** | `FINTECH-05` (`CWE-312`) | S/. 41,280.40 | **S/. 84,620.90** | **S/. 158,110.30** | S/. 282,070.00 |

### 5.2. Resultados de Priorización Presupuestaria (Modelo FAIR + ROSI)

Mediante [`calculadora_rosi.py`](../app/dashboard/services/calculadora_rosi.py) y [`modelo_financiero_fair.py`](../app/dashboard/services/modelo_financiero_fair.py), se demostró la altísima rentabilidad de remediar preventivamente en fase de desarrollo frente a asumir el riesgo en producción:

| Rango ROI | Código Regla | Vulnerabilidad | Horas Parche | Costo Remediación (S/.) | Pérdida Anual Evitada ($\Delta\text{ALE}$) | ROSI (%) | Eficiencia (Soles Salvados / S/. 1.00) |
| :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| **#1** | `FINTECH-01` | Credenciales y Llaves API Hardcodeadas | 24 h | S/. 2,280.00 | **S/. 416,970.00** | **18,188.2%** | **S/. 182.88** por cada S/. 1.00 |
| **#2** | `FINTECH-02` | Falta de Certificate Pinning (SSL Pinning) | 16 h | S/. 1,520.00 | **S/. 153,011.25** | **9,966.5%** | **S/. 100.67** por cada S/. 1.00 |
| **#3** | `FINTECH-05` | Almacenamiento Local sin Cifrar | 20 h | S/. 1,900.00 | **S/. 79,177.50** | **4,067.2%** | **S/. 41.67** por cada S/. 1.00 |
| **#4** | `FINTECH-03` | Ausencia de Detección de Root y Hooking | 18 h | S/. 1,710.00 | **S/. 36,956.25** | **2,061.2%** | **S/. 21.61** por cada S/. 1.00 |
| **#5** | `FINTECH-04` | Falta de Ofuscación de Bytecode R8 | 10 h | S/. 950.00 | **S/. 25,987.50** | **2,635.5%** | **S/. 27.36** por cada S/. 1.00 |
| **TOTAL** | — | **Portafolio Consolidado de Mitigación** | **88 h** | **S/. 8,360.00** | **S/. 712,102.50** | **8,418.0%** | **S/. 85.18** por cada S/. 1.00 |

### 5.3. Resultados de Alineación ODS (`map_categoria_ods`) e Indicador Propio
* La implementación de la tabla `map_categoria_ods` vinculó el $100\%$ de los dominios **OWASP MASVS v2.0** con **ODS 9** (*Infraestructura resiliente*) y **ODS 16** (*Instituciones sólidas*), activando el **ODS 8 (Meta 8.10)** para aplicaciones financieras y demostrando adaptabilidad inmediata hacia **ODS 3 (Salud)** y **ODS 4 (Educación)**.
* El indicador propio **`% de apps del sector que cumplen MASVS L1`** permite monitorear en tiempo real la brecha de cumplimiento frente a la meta sectorial ($85\%$ en banca móvil), justificando técnicamente y socialmente cómo la seguridad desde el diseño protege la inclusión financiera y la privacidad ciudadana.

---

## 6. Conclusiones y Recomendaciones

### 6.1. Conclusiones
1. **Puente Efectivo entre Ciberseguridad y Alta Dirección:** AnzenCore BI resuelve la desconexión entre el análisis técnico de vulnerabilidades móviles y la toma de decisiones ejecutivas al traducir hallazgos de ingeniería inversa en pérdida anual esperada ($\text{ALE}$) y retorno sobre la inversión ($\text{ROSI}$).
2. **Asimetría Financiera de la Remediación Temprana:** La simulación estocástica de Monte Carlo ($10,000$ iteraciones) demostró que una sola vulnerabilidad crítica de credenciales expuestas (`FINTECH-01`) puede ocasionar pérdidas en el percentil $P_{90}$ superiores a $\text{S/. } 912,000\text{ PEN}$, mientras que su remediación preventiva cuesta apenas $\text{S/. } 2,280\text{ PEN}$, generando un retorno de **$\text{S/. } 182.88$ salvados por cada $\text{S/. } 1.00$ invertido**.
3. **Cumplimiento Normativo y Sostenible:** La integración de las reglas de la **Resolución SBS N° 504-2021** junto con la matriz `map_categoria_ods` y el indicador propio **`% de apps del sector que cumplen MASVS L1`** posiciona a la plataforma no solo como una herramienta de auditoría técnica, sino como un instrumento de gobernanza corporativa alineado a los **ODS 8, 9 y 16** de las Naciones Unidas.

### 6.2. Recomendaciones
1. Integrar el motor de validación de reglas bloqueantes (`EvaluadorReglasFintech`) como un *Quality Gate* obligatorio dentro de los pipelines de liberación de aplicaciones móviles antes de su publicación en Google Play Store.
2. Expandir el motor de ingesta hacia pruebas dinámicas en la nube (*DAST Cloud-Native* con contenedores Android efímeros) para complementar los hallazgos estáticos en aplicaciones con empaquetamiento nativo avanzado.
