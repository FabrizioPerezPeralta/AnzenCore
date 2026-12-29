APK_FINDING_KB = {
    "manifest": {
        "implicacion": "Sin el manifiesto principal, el sistema operativo Android no puede identificar los componentes, permisos, ni el punto de entrada de la aplicación, haciendo imposible su instalación o ejecución correcta.",
        "recommendation": "Verificar la integridad del archivo APK. Si fue compilado manualmente, asegúrese de que el archivo AndroidManifest.xml esté incluido correctamente en la raíz del paquete."
    },
    "dex": {
        "implicacion": "Los archivos DEX contienen el código compilado de la aplicación (Dalvik Executable). Su ausencia significa que la aplicación no contiene código ejecutable, lo cual indica que el archivo está corrupto o ha sido alterado.",
        "recommendation": "Validar la integridad del APK original y recompilar la aplicación asegurando que el proceso de compilación genere y empaquete las clases DEX."
    },
    "native_code": {
        "implicacion": "El uso de código nativo (.so) dificulta la ingeniería inversa estándar de Java/Kotlin, pero también aumenta el riesgo de vulnerabilidades de desbordamiento de memoria (buffer overflow) y puede utilizarse para ocultar comportamiento malicioso que evade la detección estática básica.",
        "recommendation": "Realizar un análisis dinámico y de desensamblado (con herramientas como Ghidra o IDA Pro) sobre las librerías nativas encontradas para verificar su comportamiento."
    },
    "insecure_communication": {
        "implicacion": "Las conexiones HTTP sin cifrar transmiten toda la información en texto plano. Un atacante en la misma red (como Wi-Fi público) puede interceptar o modificar el tráfico (ataques Man-in-the-Middle), robando credenciales, tokens o datos sensibles.",
        "recommendation": "Forzar el uso de HTTPS en todos los endpoints de comunicación. Implementar Network Security Config en Android para bloquear explícitamente el tráfico en texto plano."
    },
    "hardcoded_secret": {
        "implicacion": "Los secretos embebidos en el código (API Keys, tokens, contraseñas) son de fácil acceso mediante descompilación básica. Un atacante puede extraerlos y utilizarlos para acceder a servicios en la nube de terceros, APIs privadas o bases de datos a nombre de la aplicación.",
        "recommendation": "Eliminar todas las claves del código fuente. Utilizar servicios de gestión de secretos en el backend o implementar mecanismos de autenticación dinámica (OAuth, App Attest) para proteger los recursos."
    },
    "debug_certificate": {
        "implicacion": "Un APK firmado con el certificado de depuración Android Debug no garantiza autenticidad ni integridad y puede ser reempaquetado fácilmente por atacantes.",
        "recommendation": "Firmar el binario con un keystore privado corporativo (APK Signature Scheme v2/v3) y gestionar las llaves mediante Google Play App Signing."
    },
    "unsigned_apk": {
        "implicacion": "La ausencia de firma criptográfica en META-INF impide verificar la procedencia del APK y sugiere manipulación o empaquetado incompleto.",
        "recommendation": "Firmar el APK con apksigner antes de cualquier distribución o publicación."
    },
    "insecure_storage": {
        "implicacion": "Guardar archivos con permisos mundiales o en almacenamiento externo compartido expone credenciales, caché financiera o PII a cualquier otra app maliciosa instalada.",
        "recommendation": "Usar MODE_PRIVATE, EncryptedSharedPreferences y bases cifradas con SQLCipher respaldadas por Android Keystore."
    },
    "sensitive_logging": {
        "implicacion": "Escribir contraseñas, tokens JWT o datos financieros en Logcat permite su extracción por herramientas ADB o apps con permisos de lectura de logs.",
        "recommendation": "Remover registros sensibles y configurar reglas ProGuard/R8 para eliminar llamadas a Log.d/v/i en producción."
    },
    "webview_file_access": {
        "implicacion": "Permitir acceso a archivos locales desde un WebView facilita la exfiltración de bases de datos y preferencias privadas mediante XSS o enlaces maliciosos.",
        "recommendation": "Configurar setAllowFileAccess(false) y setAllowUniversalAccessFromFileURLs(false) en todos los WebViews."
    },
    "insecure_intent": {
        "implicacion": "PendingIntents mutables o Sticky Broadcasts pueden ser interceptados o alterados por aplicaciones de terceros (Intent Hijacking).",
        "recommendation": "Aplicar PendingIntent.FLAG_IMMUTABLE y usar intents explícitos con permisos de nivel signature."
    },
    "dynamic_code_loading": {
        "implicacion": "Cargar código DEX dinámicamente o invocar comandos de shell abre la puerta a ejecución arbitraria de código y evasión de controles de integridad.",
        "recommendation": "Eliminar la carga dinámica desde rutas no confiables y validar firmas criptográficas antes de ejecutar módulos externos."
    },
    "hardcoded_ip": {
        "implicacion": "Las IPs literales dificultan la rotación de infraestructura y certificados TLS y suelen eludir capas de protección WAF/CDN.",
        "recommendation": "Migrar a dominios HTTPS administrados con certificados válidos y configuración parametrizada por ambiente."
    },
    "clipboard_leak": {
        "implicacion": "Los datos copiados al portapapeles pueden ser leídos por aplicaciones maliciosas en primer plano o capturados en historiales de teclado.",
        "recommendation": "Marcar los clips sensibles con EXTRA_IS_SENSITIVE y evitar copiar tokens, claves u OTP al portapapeles."
    },
    "missing_certificate_pinning": {
        "implicacion": "Sin SSL/TLS Certificate Pinning, un atacante con un certificado CA raíz instalado o proxy malicioso puede descifrar el tráfico HTTPS (MitM).",
        "recommendation": "Configurar CertificatePinner en OkHttp o <pin-set> SHA-256 en network_security_config.xml."
    },
    "lack_of_root_detection": {
        "implicacion": "En dispositivos rooteados o con Frida/Magisk, el atacante puede leer memoria, saltar biometría y extraer tokens de sesión en ejecución.",
        "recommendation": "Implementar Play Integrity API junto con controles anti-root y anti-hooking en tiempo de ejecución."
    }
}

APK_ARTIFACT_KB = {
    "signature_file": {
        "titulo": "Bloque de Firma Criptográfica (META-INF)",
        "descripcion": "Archivo de firma digital (.RSA/.DSA/.EC) que certifica la identidad del desarrollador y la integridad del paquete APK.",
        "recommendation": "Verificar que el certificado pertenezca a la organización y no sea un certificado 'Android Debug'."
    },
    "package_name": {
        "titulo": "Identificador de Paquete Android",
        "descripcion": "Nombre único del paquete declarado en AndroidManifest.xml.",
        "recommendation": "Validar que coincida con el namespace oficial publicado en Google Play."
    },
    "version_name": {
        "titulo": "Versión Declarada del APK",
        "descripcion": "Versión visible del binario extraída de AndroidManifest.xml.",
        "recommendation": "Usar esta versión junto con el Comparativo de Versiones de AnzenCore para validar la remediación entre entregas."
    },
    "min_sdk": {
        "titulo": "Nivel mínimo de Android SDK (minSdkVersion)",
        "descripcion": "Versión más antigua de Android soportada por la aplicación.",
        "recommendation": "Mantener minSdkVersion >= 24 para garantizar soporte de permisos modernos, Keystore y Network Security Config."
    },
    "target_sdk": {
        "titulo": "Nivel objetivo de Android SDK (targetSdkVersion)",
        "descripcion": "Versión objetivo de Android frente a la que compila la aplicación.",
        "recommendation": "Alinear targetSdkVersion con las políticas vigentes de Google Play (API 34+)."
    },
    "dex_count": {
        "titulo": "Cantidad de archivos DEX",
        "descripcion": "Indica el número de archivos Dalvik Executable (DEX) compilados dentro de la aplicación. Los archivos DEX contienen el código fuente de Java/Kotlin compilado en bytecode ejecutable por la máquina virtual de Android.",
        "recommendation": "Si el número de archivos DEX es alto (MultiDex), indica una base de código grande. Se recomienda habilitar la minificación y obfuscación (ProGuard/R8) en el archivo build.gradle para eliminar código no utilizado y reducir el tamaño total del APK."
    },
    "file_count": {
        "titulo": "Número de archivos totales",
        "descripcion": "El recuento total de archivos (código compilado, recursos, imágenes, layouts XML, manifiestos) contenidos en el paquete APK comprimido.",
        "recommendation": "Auditar periódicamente los recursos del proyecto. Elimine imágenes, layouts u otros archivos no utilizados (usando herramientas como Android Lint o habilitando 'shrinkResources' en Gradle) para optimizar el peso del APK."
    },
    "native_library": {
        "titulo": "Biblioteca nativa (.so)",
        "descripcion": "Archivos binarios de biblioteca compartida compilados en C/C++ usando el NDK para arquitecturas específicas de hardware (como ARM64 o x86). Se utilizan habitualmente para procesamiento de alta velocidad o integración de código binario de bajo nivel.",
        "recommendation": "Dado que las librerías nativas pueden ocultar código malicioso y son susceptibles a fallos de desbordamiento de memoria, se aconseja desensamblarlas (con Ghidra o IDA Pro) y auditar de forma estática su comportamiento y llamadas a APIs nativas de red."
    },
    "url": {
        "titulo": "URL encontrada",
        "descripcion": "Direcciones web o endpoints descubiertos dentro de las cadenas de texto del código o los recursos del APK. Suelen corresponder a APIs de backend de la aplicación, recursos externos, licencias de librerías o dominios de terceros.",
        "recommendation": "Verificar que todas las URLs detectadas pertenezcan a servidores o servicios legítimos controlados. Asegúrese de que todos los endpoints utilicen HTTPS en producción y bloquee conexiones a hosts no reconocidos."
    }
}

# Base de conocimiento de vulnerabilidades con descripción, implicación y recomendación
VULN_KB = {
    "SSL/TLS Misconfiguration": {
        "descripcion": "Se detectó una configuración insegura de SSL/TLS. Esto incluye el uso de certificados expirados, protocolos obsoletos (SSLv2, SSLv3, TLS 1.0) o cifrados débiles (RC4, DES).",
        "implicacion": "Un atacante en posición de man-in-the-middle (MITM) puede interceptar y descifrar el tráfico, robar credenciales, tokens de sesión o datos sensibles transmitidos entre el cliente y el servidor.",
        "recommendation": "Usar TLS 1.2 o superior. Renovar certificados vencidos. Deshabilitar suites de cifrado débiles. Implementar HSTS. Usar herramientas como SSL Labs para validar la configuración.",
        "cwe": "CWE-326",
        "owasp": "A02:2021 – Cryptographic Failures",
    },
    "Open Ports Detected": {
        "descripcion": "Se detectaron puertos de red abiertos en el sistema que no están protegidos por firewall o control de acceso. Cada puerto expuesto amplía la superficie de ataque del dispositivo.",
        "implicacion": "Los puertos abiertos son puntos de entrada para escaneos de reconocimiento, explotación de servicios vulnerables, brute force de autenticación y acceso no autorizado a servicios internos.",
        "recommendation": "Cerrar puertos no utilizados. Aplicar reglas de firewall restrictivas. Usar listas blancas de IPs. Auditar regularmente los servicios expuestos con herramientas como nmap. Considerar una arquitectura Zero Trust.",
        "cwe": "CWE-200",
        "owasp": "A05:2021 – Security Misconfiguration",
    },
    "Weak Password Policy": {
        "descripcion": "El sistema no aplica una política de contraseñas robusta. Se permiten contraseñas cortas, simples o sin requisitos de complejidad (mayúsculas, números, caracteres especiales).",
        "implicacion": "Las contraseñas débiles son vulnerables a ataques de diccionario, fuerza bruta y credential stuffing. Un atacante puede comprometer cuentas de usuario o administrador con mínimo esfuerzo.",
        "recommendation": "Requerir mínimo 12 caracteres con mezcla de mayúsculas, minúsculas, números y símbolos. Implementar bloqueo tras intentos fallidos. Utilizar autenticación multifactor (MFA). Validar contra listas de contraseñas comprometidas (Have I Been Pwned API).",
        "cwe": "CWE-521",
        "owasp": "A07:2021 – Identification and Authentication Failures",
    },
    "Outdated Dependencies": {
        "descripcion": "El sistema utiliza bibliotecas o frameworks con versiones desactualizadas que contienen vulnerabilidades conocidas (CVEs) publicadas en bases de datos como NVD o Snyk.",
        "implicacion": "Los CVEs conocidos tienen exploits públicos disponibles. Un atacante puede aprovechar estas vulnerabilidades para ejecución remota de código (RCE), escalada de privilegios o denegación de servicio (DoS).",
        "recommendation": "Actualizar todas las dependencias a sus versiones estables más recientes. Implementar un proceso de gestión de dependencias (SBOM). Usar herramientas como Dependabot, Snyk o OWASP Dependency-Check para detección continua de vulnerabilidades.",
        "cwe": "CWE-1104",
        "owasp": "A06:2021 – Vulnerable and Outdated Components",
    },
    "Missing Security Headers": {
        "descripcion": "El servidor web no incluye cabeceras de seguridad HTTP esenciales como Content-Security-Policy (CSP), X-Frame-Options, X-Content-Type-Options, Strict-Transport-Security (HSTS) o Referrer-Policy.",
        "implicacion": "La ausencia de estas cabeceras expone a los usuarios a ataques de Cross-Site Scripting (XSS), Clickjacking, MIME sniffing y robo de datos via referencias externas. Aumenta el impacto de otras vulnerabilidades.",
        "recommendation": "Configurar en el servidor: Content-Security-Policy restrictivo, X-Frame-Options: DENY, X-Content-Type-Options: nosniff, Strict-Transport-Security con includeSubDomains, Permissions-Policy. Validar con securityheaders.com.",
        "cwe": "CWE-693",
        "owasp": "A05:2021 – Security Misconfiguration",
    },
    "Windows Update Status Unknown": {
        "descripcion": "No se puede determinar si el sistema operativo Windows tiene las actualizaciones de seguridad más recientes aplicadas. El estado de Windows Update está desconocido o deshabilitado.",
        "implicacion": "Los parches de seguridad sin aplicar dejan el sistema vulnerable a exploits conocidos como EternalBlue (MS17-010), PrintNightmare y otros que han sido utilizados en ransomware y ataques dirigidos.",
        "recommendation": "Habilitar Windows Update automático. Verificar el estado con WindowsUpdateClient. Aplicar parches críticos y de seguridad inmediatamente. Considerar WSUS para gestión centralizada en entornos corporativos.",
        "cwe": "CWE-1104",
        "owasp": "A06:2021 – Vulnerable and Outdated Components",
    },
    "Temp Directory Permissions": {
        "descripcion": "El directorio temporal del sistema (C:\\Windows\\Temp) tiene permisos de escritura excesivamente permisivos, permitiendo que cualquier proceso o usuario escriba en él.",
        "implicacion": "Un atacante o malware puede aprovechar permisos incorrectos en directorios temporales para ataques de symlink, inyección de DLLs maliciosas, persistencia de malware o escalada de privilegios.",
        "recommendation": "Revisar y restringir los permisos de %TEMP% y %TMP%. Aplicar el principio de mínimo privilegio. Monitorear la creación de archivos ejecutables en directorios temporales con EDR/SIEM. Habilitar AppLocker o WDAC para controlar ejecución.",
        "cwe": "CWE-732",
        "owasp": "A05:2021 – Security Misconfiguration",
    },
    "Writable Temporary Directory": {
        "descripcion": "El directorio /tmp del sistema tiene permisos de escritura universal. Cualquier usuario o proceso puede escribir archivos en este directorio sin restricciones adicionales.",
        "implicacion": "Ataques de symlink race condition, escritura de archivos maliciosos, inyección en procesos que leen desde /tmp, y persistencia de malware. Puede ser explotado para escalada de privilegios si procesos privilegiados leen desde /tmp.",
        "recommendation": "Montar /tmp con la opción noexec para prevenir ejecución. Usar sticky bit (chmod +t /tmp) para restringir borrado. Monitorear actividad inusual en /tmp con auditd. Usar directorios temporales únicos por proceso con mktemp.",
        "cwe": "CWE-377",
        "owasp": "A05:2021 – Security Misconfiguration",
    },
    "Root Check": {
        "descripcion": "Se detectó que el dispositivo móvil está rooteado (presencia de binarios como 'su' o aplicaciones de superusuario instaladas).",
        "implicacion": "El rooteo rompe el sandbox y el modelo de seguridad de Android. Cualquier aplicación maliciosa con permisos de root puede acceder a los datos privados de otras aplicaciones, eludir controles del sistema y comprometer la integridad total del dispositivo.",
        "recommendation": "Desinstalar binarios de superusuario, bloquear el gestor de arranque (bootloader) y evitar el uso de ROMs personalizadas no seguras. Utilizar APIs como Play Integrity para validar la integridad del dispositivo antes de procesar datos sensibles.",
        "cwe": "CWE-912",
        "owasp": "M10:2024 – Insecure Device/Platform Usage",
    },
    "USB Debugging": {
        "descripcion": "La depuración por USB (Developer Mode / ADB) está habilitada en el dispositivo móvil.",
        "implicacion": "Si el dispositivo es conectado a una computadora física o de forma inalámbrica mediante ADB, un atacante con acceso al puerto USB puede ejecutar comandos, instalar aplicaciones maliciosas, extraer datos confidenciales o eludir la pantalla de bloqueo.",
        "recommendation": "Deshabilitar la depuración por USB en los Ajustes de Desarrollo del dispositivo cuando no se esté utilizando activamente para tareas de depuración legítimas.",
        "cwe": "CWE-200",
        "owasp": "M10:2024 – Insecure Device/Platform Usage",
    },
    "UAC Disabled": {
        "descripcion": "El Control de Cuentas de Usuario (UAC) de Windows está deshabilitado.",
        "implicacion": "Cualquier programa o software malicioso puede ejecutarse con privilegios de nivel de administrador sin solicitar el consentimiento del usuario, lo que facilita la instalación silenciosa de malware, troyanos o ransomware.",
        "recommendation": "Habilitar el Control de Cuentas de Usuario (UAC) en el Panel de Control y ajustarlo al menos al nivel predeterminado ('Notificarme solo cuando una aplicación intente realizar cambios').",
        "cwe": "CWE-732",
        "owasp": "A05:2021 – Security Misconfiguration",
    },
    "UAC Status Unknown": {
        "descripcion": "No se pudo verificar el estado del Control de Cuentas de Usuario (UAC) en Windows.",
        "implicacion": "Existe el riesgo de que el UAC esté desactivado sin que el administrador lo sepa, aumentando la superficie de exposición a cambios no autorizados.",
        "recommendation": "Verificar manualmente el estado de UAC abriendo la configuración del Control de Cuentas de Usuario en Windows o mediante comandos de registro administrativos.",
        "cwe": "CWE-732",
        "owasp": "A05:2021 – Security Misconfiguration",
    },
    "Windows Telemetry Enabled": {
        "descripcion": "La telemetría y recolección de diagnósticos de Windows está activa.",
        "implicacion": "Se envían datos de uso, configuraciones e información del sistema a servidores externos, lo que puede suponer un riesgo de fugas menores de privacidad organizacional o de cumplimiento.",
        "recommendation": "Configurar la telemetría al nivel mínimo ('Básico' o 'Seguridad') mediante directivas de grupo locales (GPO) o el menú de Privacidad en la configuración del sistema.",
        "cwe": "CWE-200",
        "owasp": "A05:2021 – Security Misconfiguration",
    },
    "SSH Keys Directory Accessible": {
        "descripcion": "El directorio `.ssh` del usuario tiene permisos de lectura excesivamente permisivos.",
        "implicacion": "Otros usuarios locales o procesos no privilegiados en la misma máquina pueden copiar las claves privadas de SSH para autenticarse en servidores remotos sin autorización.",
        "recommendation": "Restringir los permisos del directorio `.ssh` ejecutando 'chmod 700 ~/.ssh' y 'chmod 600 ~/.ssh/*' para las claves privadas.",
        "cwe": "CWE-732",
        "owasp": "A05:2021 – Security Misconfiguration",
    },
    "Firewall Disabled": {
        "descripcion": "El firewall integrado del sistema operativo no se encuentra activo.",
        "implicacion": "El dispositivo no filtra las conexiones entrantes de red, permitiendo a atacantes locales o remotos realizar escaneos detallados y explotar servicios vulnerables expuestos.",
        "recommendation": "Activar inmediatamente el firewall de Windows Defender (en Windows) o los servicios de ufw/iptables (en Linux).",
        "cwe": "CWE-693",
        "owasp": "A05:2021 – Security Misconfiguration",
    },
    "Firewall Status Unknown": {
        "descripcion": "No se pudo comprobar el estado del firewall del sistema operativo.",
        "implicacion": "El servicio del firewall podría estar inactivo, dejando el sistema vulnerable a accesos de red no autorizados.",
        "recommendation": "Revisar los servicios del sistema y validar que el proceso del firewall se encuentre en estado de ejecución activa.",
        "cwe": "CWE-693",
        "owasp": "A05:2021 – Security Misconfiguration",
    },
    "Insecure Password File Permissions": {
        "descripcion": "El archivo de usuarios del sistema (/etc/passwd) es modificable por usuarios no privilegiados.",
        "implicacion": "Cualquier usuario local o proceso comprometido puede editar el archivo `/etc/passwd` para alterar privilegios, crear usuarios administradores no autorizados o modificar rutas de shells.",
        "recommendation": "Establecer la propiedad a root:root y los permisos a solo lectura general ejecutando 'chmod 644 /etc/passwd' y 'chown root:root /etc/passwd'.",
        "cwe": "CWE-732",
        "owasp": "A05:2021 – Security Misconfiguration",
    },
    "Resource Exhaustion Risk": {
        "descripcion": "Se identificó una asignación excesiva de capacidad de hardware que incrementa el riesgo de denegación de servicio (DoS) por agotamiento de recursos del sistema.",
        "implicacion": "Un proceso malicioso o atacante podría consumir la CPU o la memoria de forma descontrolada, dejando al servidor o dispositivo inoperativo y sin responder a solicitudes legítimas.",
        "recommendation": "Implementar límites de recursos para procesos individuales (ej. ulimits en Linux, cuotas en Windows) y configurar monitoreo activo para alertar en caso de uso inusual de CPU.",
        "cwe": "CWE-400",
        "owasp": "A05:2021 – Security Misconfiguration",
    },
    "High Memory System": {
        "descripcion": "El sistema posee una alta capacidad de memoria RAM activa sin controles estrictos de seguridad de asignación.",
        "implicacion": "Riesgo potencial de ataques de manipulación de memoria como buffer overflow o memory exhaustion si las aplicaciones activas no gestionan la memoria adecuadamente.",
        "recommendation": "Asegurar que los binarios y aplicaciones en ejecución utilicen protecciones como ASLR (Address Space Layout Randomization) y DEP (Data Execution Prevention) activas a nivel de sistema.",
        "cwe": "CWE-400",
        "owasp": "A05:2021 – Security Misconfiguration",
    },
    "Shadow File Readable": {
        "descripcion": "El archivo de contraseñas seguras (/etc/shadow) es legible por usuarios no privilegiados.",
        "implicacion": "Un atacante local puede leer los hashes cifrados de las contraseñas del sistema y utilizar ataques de fuerza bruta o diccionario offline para descifrar las contraseñas de las cuentas de usuario, incluyendo root.",
        "recommendation": "Restringir el acceso para que solo root pueda leer el archivo ejecutando 'chmod 600 /etc/shadow' y 'chown root:root /etc/shadow'.",
        "cwe": "CWE-732",
        "owasp": "A05:2021 – Security Misconfiguration",
    },
    "Debug Mode Enabled": {
        "descripcion": "El modo de depuración (Debug Mode) está activo en un entorno de producción o público.",
        "implicacion": "Se exponen trazas detalladas de errores, variables de entorno que pueden contener claves, y fragmentos de código fuente, lo que proporciona información valiosa a un atacante.",
        "recommendation": "Desactivar la variable de entorno o configuración de depuración en producción. Configurar el sistema para registrar errores localmente y mostrar una página de error genérica a los usuarios.",
        "cwe": "CWE-489",
        "owasp": "A05:2021 – Security Misconfiguration",
    },
    "SQL Injection Vulnerability": {
        "descripcion": "La aplicación permite inyección de comandos SQL debido a la falta de sanitización de entradas de usuario.",
        "implicacion": "Un atacante puede omitir controles de acceso, consultar información confidencial de la base de datos (datos de usuarios, contraseñas), modificar o eliminar registros, e incluso ejecutar comandos a nivel de sistema en el servidor de base de datos.",
        "recommendation": "Utilizar sentencias preparadas parametrizadas en todas las consultas a la base de datos. Evitar la concatenación de entradas de usuario directamente en las consultas SQL.",
        "cwe": "CWE-89",
        "owasp": "A03:2021 – Injection",
    },
    "XSS Vulnerability": {
        "descripcion": "Se identificó una vulnerabilidad de Cross-Site Scripting (XSS) debido a la inserción directa de datos de usuario en páginas web sin escapar.",
        "implicacion": "Un atacante puede inyectar scripts maliciosos que se ejecutarán en el navegador de otros usuarios, permitiendo el robo de cookies de sesión, tokens CSRF, secuestro de cuentas, redirecciones maliciosas o robo de credenciales en formularios falsos.",
        "recommendation": "Sanitizar y escapar adecuadamente todas las entradas y salidas de texto de usuario. Implementar cabeceras Content-Security-Policy (CSP) restrictivas para bloquear la ejecución de scripts no autorizados.",
        "cwe": "CWE-79",
        "owasp": "A03:2021 – Injection",
    },
    "CSRF Protection Missing": {
        "descripcion": "Falta de protección contra falsificación de peticiones en sitios cruzados (CSRF).",
        "implicacion": "Un atacante puede engañar a un usuario autenticado para que visite un sitio web malicioso que envíe peticiones automáticas en su nombre (como cambiar contraseñas o realizar transferencias) sin su conocimiento ni consentimiento.",
        "recommendation": "Implementar tokens anti-CSRF únicos asociados a cada sesión de usuario en todas las peticiones que modifiquen el estado de la aplicación (POST, PUT, DELETE).",
        "cwe": "CWE-352",
        "owasp": "A01:2021 – Broken Access Control",
    },
    "Insecure File Permissions": {
        "descripcion": "Los permisos de archivos del sistema están configurados de forma insegura y permiten accesos indebidos.",
        "implicacion": "Usuarios con bajos privilegios o malware local pueden leer información de configuración sensible, escribir código malicioso en rutas compartidas o deshabilitar utilidades del sistema.",
        "recommendation": "Aplicar de manera rigurosa el principio de mínimo privilegio en el sistema de archivos, asegurando que solo los propietarios tengan permisos de escritura y lectura sobre datos críticos.",
        "cwe": "CWE-732",
        "owasp": "A05:2021 – Security Misconfiguration",
    },
    "Default Credentials": {
        "descripcion": "Uso de contraseñas o credenciales predeterminadas ('admin/admin', 'root/1234') en servicios activos del sistema.",
        "implicacion": "Permite el compromiso instantáneo del servicio por parte de cualquier atacante automatizado o manual con solo probar las combinaciones de contraseñas por defecto.",
        "recommendation": "Forzar el cambio de contraseñas predeterminadas durante el despliegue del sistema o el primer inicio de sesión de los administradores.",
        "cwe": "CWE-1392",
        "owasp": "A07:2021 – Identification and Authentication Failures",
    },
    "Unpatched Kernel": {
        "descripcion": "El kernel del sistema operativo no cuenta con las actualizaciones y parches de seguridad más recientes instalados.",
        "implicacion": "Queda expuesto a vulnerabilidades conocidas públicamente (CVEs) que facilitan la elevación de privilegios locales hasta root o la ejecución remota de código (RCE).",
        "recommendation": "Configurar parches de seguridad automáticos y mantener el kernel del sistema operativo actualizado a la última versión estable del distribuidor.",
        "cwe": "CWE-1104",
        "owasp": "A06:2021 – Vulnerable and Outdated Components",
    },
    "Insecure SSH Config": {
        "descripcion": "El servidor SSH está configurado de forma insegura (ej. permite inicio de sesión como root o autenticación solo con contraseña débil).",
        "implicacion": "El servidor queda vulnerable a ataques automatizados de fuerza bruta y credential stuffing que intenten adivinar contraseñas directamente en el puerto SSH.",
        "recommendation": "Configurar '/etc/ssh/sshd_config' para deshabilitar la autenticación por contraseña y permitir únicamente claves SSH. Cambiar el valor de 'PermitRootLogin' a 'no'.",
        "cwe": "CWE-200",
        "owasp": "A05:2021 – Security Misconfiguration",
    },
}

# Descripción genérica para puertos detectados dinámicamente
OPEN_PORTS_KB = {
    "descripcion": "Se detectaron puertos TCP abiertos en el sistema local. "
                   "Los puertos escaneados incluyen servicios comunes como FTP (21), SSH (22), "
                   "Telnet (23), HTTP (80), HTTPS (443), MySQL (3306) y RDP (3389).",
    "implicacion": "Cada puerto abierto representa un servicio expuesto que puede ser "
                   "atacado directamente. Servicios como Telnet (23) o FTP (21) transmiten "
                   "credenciales en texto plano. RDP (3389) es frecuentemente objetivo de "
                   "ataques de fuerza bruta y ransomware.",
    "recommendation": "Deshabilitar servicios no necesarios. Usar SSH en lugar de Telnet/FTP. "
                      "Aplicar firewall con reglas restrictivas (iptables/ufw/Windows Defender Firewall). "
                      "Cambiar puertos por defecto de servicios críticos. "
                      "Implementar fail2ban para protección contra brute force.",
    "cwe": "CWE-200",
    "owasp": "A05:2021 – Security Misconfiguration",
}
