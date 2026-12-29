# 8. Alineación con los Objetivos de Desarrollo Sostenible (ODS) e Indicador Propio MASVS L1

*(Sección lista para incorporar directamente en el Informe de Inteligencia de Negocios / Proyecto Final de AnzenCore)*

---

## 8.1. [A] Diseño de la Tabla `map_categoria_ods` (Mapeo Transversal y Sectorial)

Con el propósito de alinear la gestión técnica de vulnerabilidades móviles con la **Agenda 2030 de las Naciones Unidas**, se diseñó e implementó en **AnzenCore** la tabla dimensional de mapeo **`map_categoria_ods`** (implementada en [`app/dashboard/services/mapeador_ods.py`](../app/dashboard/services/mapeador_ods.py) y desplegada en el Dashboard de Negocio).

La arquitectura de `map_categoria_ods` opera bajo una regla de negocio dual:
1. **Alineación Transversal Fija (`ODS 9` y `ODS 16`):** Toda categoría de seguridad evaluada por el estándar **OWASP MASVS v2.0** impacta directamente en la resiliencia de la infraestructura digital (**ODS 9**) y en la integridad institucional, prevención del fraude y protección de datos personales (**ODS 16**).
2. **Alineación Sectorial Dinámica (`ODS 8` en Fintech, `ODS 3` en Salud u `ODS 4` en Educación):**
   - Cuando la aplicación auditada pertenece al sector **Fintech / Banca Móvil** (foco principal del caso de estudio bajo la **Resolución SBS N° 504-2021**), el mapeo vincula cada categoría al **ODS 8 (Trabajo Decente y Crecimiento Económico — Meta 8.10)**, promoviendo la inclusión financiera segura.
   - Si el sector cambia a **Salud / mHealth**, la tabla conmuta el ODS sectorial hacia el **ODS 3 (Salud y Bienestar — Meta 3.8)**, priorizando la protección de historias clínicas electrónicas y telemedicina.
   - Si el sector cambia a **Educación / EdTech**, la tabla conmuta el ODS sectorial hacia el **ODS 4 (Educación de Calidad — Metas 4.3 y 4.4)**, resguardando plataformas de educación virtual y datos estudiantiles.

### Matriz Consolidada de la Tabla `map_categoria_ods`

| ID Mapeo | Categoría OWASP MASVS v2 | Control MASVS Evaluado | Nivel | ODS Transversales (Fijos) | ODS Sectorial (Fintech / Salud / Educación) | Meta ONU Asociada | Justificación de Impacto Sostenible |
| :--- | :--- | :--- | :---: | :---: | :--- | :--- | :--- |
| **`MAP-ODS-01`** | `MASVS-STORAGE` | `MASVS-STORAGE-1` / `STORAGE-2` (Cifrado local y exclusión de backups ADB) | **L1** | **ODS 9 & ODS 16** | **ODS 8** *(Fintech)*<br>**ODS 3** *(Salud)*<br>**ODS 4** *(Educación)* | Meta 9.1, Meta 16.10 y Meta 8.10 *(3.8 / 4.3)* | Evita la exfiltración local de credenciales, bases SQLite en texto claro (`CWE-312`) y datos personales regulados por la Ley N° 29733. |
| **`MAP-ODS-02`** | `MASVS-CRYPTO` | `MASVS-CRYPTO-1` / `CRYPTO-2` (Algoritmos modernos y PRNG seguro) | **L1** | **ODS 9 & ODS 16** | **ODS 8** *(Fintech)*<br>**ODS 3** *(Salud)*<br>**ODS 4** *(Educación)* | Meta 9.c, Meta 16.5 y Meta 8.10 *(3.8 / 4.4)* | Garantiza la integridad criptográfica de transacciones financieras, firmas digitales y resguardo de secretos frente a ataques de criptoanálisis (`CWE-327`). |
| **`MAP-ODS-03`** | `MASVS-AUTH` | `MASVS-AUTH-1` (Ausencia de llaves o secretos hardcodeados) | **L1** | **ODS 9 & ODS 16** | **ODS 8** *(Fintech)*<br>**ODS 3** *(Salud)*<br>**ODS 4** *(Educación)* | Meta 9.1, Meta 16.6 y Meta 8.10 *(3.8 / 4.3)* | Previene el compromiso sistémico de APIs cloud y pasarelas de pago causado por credenciales embebidas en el binario (`CWE-798`). |
| **`MAP-ODS-04`** | `MASVS-NETWORK` | `MASVS-NETWORK-1` (Tráfico cifrado TLS obligatorio y sin HTTP en claro) | **L1** | **ODS 9 & ODS 16** | **ODS 8** *(Fintech)*<br>**ODS 3** *(Salud)*<br>**ODS 4** *(Educación)* | Meta 9.c, Meta 16.10 y Meta 8.10 *(3.8 / 4.3)* | Protege las comunicaciones móviles frente a ataques *Man-in-the-Middle* (`CWE-319`, `CWE-295`) en redes públicas o inseguras. |
| **`MAP-ODS-05`** | `MASVS-PLATFORM` | `MASVS-PLATFORM-1` / `PLATFORM-2` (Mínimo privilegio, componentes y WebView) | **L1** | **ODS 9 & ODS 16** | **ODS 8** *(Fintech)*<br>**ODS 3** *(Salud)*<br>**ODS 4** *(Educación)* | Meta 9.4, Meta 16.6 y Meta 8.10 *(3.8 / 4.3)* | Impide el secuestro de sesiones y la ejecución remota de código en pasarelas embebidas (`CWE-79`, `CWE-94`, `CWE-926`). |
| **`MAP-ODS-06`** | `MASVS-CODE` | `MASVS-CODE-4` (Desactivación de depuración en producción) | **L1** | **ODS 9 & ODS 16** | **ODS 8** *(Fintech)*<br>**ODS 3** *(Salud)*<br>**ODS 4** *(Educación)* | Meta 9.1, Meta 16.5 y Meta 8.10 *(3.8 / 4.4)* | Bloquea la manipulación de memoria en tiempo de ejecución sobre dispositivos de usuarios finales (`CWE-489`). |
| **`MAP-ODS-07`** | `MASVS-RESILIENCE` | `MASVS-NETWORK-2` / `RESILIENCE-1` / `CODE-2` (SSL Pinning, Anti-Root, R8) | **L2 / R** | **ODS 9 & ODS 16** | **ODS 8** *(Fintech)*<br>**ODS 3** *(Salud)*<br>**ODS 4** *(Educación)* | Meta 9.1, Meta 16.4 y Meta 8.10 *(3.8 / 4.4)* | Otorga defensa en profundidad contra troyanos bancarios, ingeniería inversa y *hooking* dinámico con Frida (`CWE-693`, `CWE-919`). |

---

## 8.2. [B] Indicador Propio de Sostenibilidad Digital y Justificación del Aporte

### 1. Ficha Técnica del Indicador Propio

Para medir de manera objetiva cómo la seguridad de las aplicaciones móviles contribuye a los ODS de la Agenda 2030, se definió e implementó en el Cuadro de Mando de **AnzenCore** el indicador propio **`% de Apps del Sector que cumplen MASVS L1`**:

| Atributo | Especificación del Indicador |
| :--- | :--- |
| **Nombre del Indicador** | **Porcentaje de Aplicaciones del Sector que cumplen OWASP MASVS Nivel 1 (`% Apps MASVS-L1`)** |
| **Sigla / Código KPI** | `KPI-ODS-MASVS-L1` |
| **Fórmula de Cálculo** | $$\text{\% Apps MASVS-L1} = \left( \frac{\text{N° de Apps del sector con } \ge 80\% \text{ de controles L1 cumplidos y } 0 \text{ fallos críticos/altos}}{\text{N° Total de Apps del sector evaluadas en AnzenCore}} \right) \times 100$$ |
| **Indicador Complementario por APK** | $$\text{\% Cobertura L1 por App} = \left( \frac{\text{Controles MASVS-L1 sin vulnerabilidades en el APK}}{6 \text{ dominios base MASVS-L1}} \right) \times 100$$ |
| **Umbral / Semáforo** | 🟢 **Óptimo ($\ge 85\%$ en Fintech / $\ge 80\%$ en Salud / $\ge 75\%$ en Educación):** Ecosistema digital resiliente.<br>🟡 **En Riesgo ($60\% - 84\%$):** Brecha moderada de higiene cibernética.<br>🔴 **Crítico ($< 60\%$):** Exposición sistémica del sector a fraude y filtración de datos. |
| **Frecuencia de Medición** | Continua (actualización automática en cada escaneo estático de APK dentro del módulo BI). |

---

### 2. Justificación del Aporte del Proyecto AnzenCore a los ODS

El desarrollo e implementación de **AnzenCore** genera un impacto verificable, cuantitativo y directo sobre tres pilares de desarrollo sostenible:

1. **Justificación del Aporte al ODS 9 (Industria, Innovación e Infraestructura — Metas 9.1 y 9.c):**
   En la economía digital peruana y latinoamericana, los aplicativos móviles (`.apk`) constituyen la infraestructura de última milla a través de la cual los ciudadanos acceden a servicios esenciales. Una aplicación móvil con llaves API hardcodeadas (`CWE-798`) o sin validación de certificados TLS (`CWE-295`) compromete toda la infraestructura *cloud* subyacente, provocando caídas de servicio e indisponibilidad operativa. Al integrar un motor automatizado de ingeniería inversa y análisis estático (SAST) alineado a **OWASP MASVS L1**, AnzenCore permite que las organizaciones construyan **infraestructuras digitales resilientes desde el diseño (*Security by Design*)**, reduciendo la deuda técnica proyectada y evitando interrupciones críticas del servicio.

2. **Justificación del Aporte al ODS 16 (Paz, Justicia e Instituciones Sólidas — Metas 16.5, 16.6 y 16.10):**
   La solidez y confianza en las instituciones públicas y privadas depende directamente de su capacidad para resguardar la identidad y los datos personales de los ciudadanos (**Ley N° 29733 — Ley de Protección de Datos Personales**) y prevenir delitos financieros e informáticos. A través de su modelo cuantitativo **FAIR (*Factor Analysis of Information Risk*)**, simulación estocástica **Monte Carlo (P10, P50, P90)** y priorización por **ROSI**, AnzenCore transforma hallazgos técnicos en métricas de gobernanza transparentes para la Alta Dirección, fortaleciendo la rendición de cuentas institucional, evitando sanciones regulatorias y protegiendo al ciudadano frente al cibercrimen.

3. **Justificación del Aporte al ODS Sectorial (`ODS 8` en Fintech, y adaptabilidad a `ODS 3` / `ODS 4`):**
   - **En el Sector Fintech y Banca Móvil (`ODS 8: Trabajo Decente y Crecimiento Económico — Meta 8.10`):** El crecimiento explosivo de las billeteras digitales y pagos móviles en el Perú requiere que la inclusión financiera sea segura. Un fraude transaccional masivo afecta desproporcionadamente a los microempresarios y ciudadanos recién bancarizados. Al elevar el indicador **`% de apps del sector que cumplen MASVS L1`** y verificar el cumplimiento de la **Resolución SBS N° 504-2021**, AnzenCore protege directamente el ahorro del usuario y fomenta un crecimiento económico formal, seguro y sostenible.
   - **Escalabilidad Multisectorial (`ODS 3` y `ODS 4`):** Gracias a la estructura parametrizada de la tabla `map_categoria_ods`, el mismo motor analítico puede aplicarse sin cambios de arquitectura al sector **Salud (`ODS 3`)** —garantizando la confidencialidad de historias clínicas móviles y telemedicina— o al sector **Educación (`ODS 4`)** —protegiendo la privacidad de estudiantes y la continuidad de aulas virtuales— demostrando que la ciberseguridad móvil es un habilitador transversal del desarrollo sostenible.
