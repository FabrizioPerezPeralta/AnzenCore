import re
import zipfile
from dataclasses import dataclass, field
from io import BytesIO


from app.common.severity import SEVERITY_ORDER


@dataclass
class ApkFinding:
    finding_type: str
    title: str
    severity: str
    description: str
    evidence: str | None = None
    recommendation: str | None = None
    source_file: str | None = None
    cwe: str | None = None
    owasp_mobile: str | None = None


@dataclass
class ApkArtifact:
    artifact_type: str
    artifact_value: str
    source_file: str | None = None


@dataclass
class ApkAnalysisResult:
    status: str = "completed"
    summary: str = ""
    severity_max: str | None = None
    findings: list[ApkFinding] = field(default_factory=list)
    artifacts: list[ApkArtifact] = field(default_factory=list)
    error_message: str | None = None


class ApkAnalyzer:
    text_file_extensions = (
        ".xml",
        ".json",
        ".txt",
        ".html",
        ".js",
        ".properties",
        ".MF",
        ".RSA",
        ".SF",
    )

    url_pattern = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
    # Reglas detalladas para secretos con explicación de contexto
    secret_patterns = [
        {
            "name": "Clave Privada (RSA/EC/DSA)",
            "pattern": re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
            "function": "Permite firmar datos, descifrar comunicaciones seguras o autenticarse en servidores corporativos (SSH/TLS). Un atacante podría suplantar la identidad del servidor o robar datos encriptados."
        },
        {
            "name": "Clave de Acceso AWS (AKIA)",
            "pattern": re.compile(r"AKIA[0-9A-Z]{16}"),
            "function": "Otorga acceso programático a la infraestructura de Amazon Web Services (AWS). Un atacante podría secuestrar servidores EC2, borrar bases de datos RDS, o filtrar S3 buckets completos."
        },
        {
            "name": "Google API Key (Firebase/Maps)",
            "pattern": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
            "function": "Clave para consumir servicios de Google Cloud (Maps, Firebase, YouTube). Si no tiene restricciones estrictas, un atacante puede consumir cuota a tu nombre y generar gastos masivos."
        },
        {
            "name": "Google OAuth Access Token",
            "pattern": re.compile(r"ya29\.[0-9A-Za-z\-_]+"),
            "function": "Token de sesión activo de Google. Permite leer correos de Gmail, acceder a Google Drive o controlar cuentas vinculadas sin necesidad de contraseñas."
        },
        {
            "name": "Token JWT (JSON Web Token)",
            "pattern": re.compile(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"),
            "function": "Mantiene la sesión de un usuario con el backend de tu app. Al estar hardcodeado, un atacante puede usarlo para acceder a APIs restringidas evadiendo el Login."
        },
        {
            "name": "Endpoint de Firebase Realtime DB",
            "pattern": re.compile(r"https?://[a-z0-9\-]+\.firebaseio\.com"),
            "function": "URL directa a la base de datos de Firebase. Si las reglas de seguridad de tu Firebase están mal configuradas, cualquier persona podría descargar toda la tabla de usuarios."
        },
        {
            "name": "Stripe Secret Key",
            "pattern": re.compile(r"sk_(live|test)_[0-9a-zA-Z]{16,}"),
            "function": "Clave secreta de Stripe con permisos completos para realizar cobros, reembolsos y consultar clientes. Su exposición compromete directamente la tesorería."
        },
        {
            "name": "Stripe Publishable Key",
            "pattern": re.compile(r"sb_publishable_[A-Za-z0-9_\-]+"),
            "function": "Clave de la pasarela de pagos Stripe. Si bien es pública, expone tu infraestructura financiera y podría usarse como vector primario para estafas."
        },
        {
            "name": "GitHub Personal Access Token",
            "pattern": re.compile(r"(ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,})"),
            "function": "Token personal de GitHub que otorga acceso a repositorios privados, pipelines CI/CD y secretos de la organización."
        },
        {
            "name": "Slack API Token",
            "pattern": re.compile(r"xox[baprs]-[0-9a-zA-Z\-]{10,}"),
            "function": "Permite leer canales internos, enviar mensajes o extraer archivos compartidos del espacio de trabajo corporativo en Slack."
        },
        {
            "name": "Azure Storage / Service Bus Connection String",
            "pattern": re.compile(r"DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[^;\s\"']+"),
            "function": "Cadena de conexión completa hacia Microsoft Azure Storage con AccountKey. Permite lectura, escritura o borrado de blobs y tablas en la nube."
        },
        {
            "name": "SendGrid API Key",
            "pattern": re.compile(r"SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}"),
            "function": "Clave de envío transaccional SendGrid. Un atacante puede usarla para campañas de phishing suplantando el dominio oficial de la organización."
        },
        {
            "name": "Contraseña / Token Genérico",
            "pattern": re.compile(r"(?i)(api[_-]?key|apikey|secret|token|bearer|password|passwd|pwd)\s*[:=]\s*['\"]?([A-Za-z0-9_\-\.]{16,})"),
            "function": "Credencial genérica codificada en texto plano. Se utiliza para autenticarse contra APIs de terceros o bases de datos sin la protección de un Vault seguro."
        }
    ]
    ignored_http_prefixes = (
        "http://www.apache.org/licenses/",
        "http://schemas.android.com/",
        "http://ns.adobe.com/",
        "http://www.w3.org/",
    )

    def analyze(self, file_bytes):
        result = ApkAnalysisResult()
        try:
            with zipfile.ZipFile(BytesIO(file_bytes)) as apk_zip:
                file_names = apk_zip.namelist()
                result.artifacts.extend(self._build_structure_artifacts(file_names))
                result.findings.extend(self._analyze_structure(file_names))
                result.findings.extend(self._detect_suspicious_files(file_names))
                sig_artifacts, sig_findings = self._analyze_signatures(apk_zip, file_names)
                result.artifacts.extend(sig_artifacts)
                result.findings.extend(sig_findings)

                text_samples = self._read_text_samples(apk_zip, file_names)
                result.artifacts.extend(self._extract_url_artifacts(text_samples))
                result.artifacts.extend(self._extract_manifest_metadata_artifacts(text_samples))
                result.findings.extend(self._detect_insecure_http(text_samples))
                result.findings.extend(self._detect_possible_secrets(text_samples))
                result.findings.extend(self._analyze_manifest_and_permissions(text_samples))
                result.findings.extend(self._aggressive_code_analysis(text_samples))
                result.findings.extend(self._detect_network_and_hardening_gaps(text_samples))

            result.findings = self._deduplicate_findings(result.findings)
            result.artifacts = self._deduplicate_artifacts(result.artifacts)
            result.severity_max = self._max_severity(result.findings)
            result.summary = (
                f"Analisis completado: {len(result.findings)} hallazgos y "
                f"{len(result.artifacts)} artefactos extraidos."
            )
        except zipfile.BadZipFile:
            result.status = "failed"
            result.error_message = "El archivo no es un APK valido o esta corrupto."
            result.summary = result.error_message
        except Exception as exc:
            result.status = "failed"
            result.error_message = f"Error analizando APK: {exc}"
            result.summary = result.error_message
        return result

    def _build_structure_artifacts(self, file_names):
        artifacts = []
        dex_count = len([name for name in file_names if name.endswith(".dex")])
        native_libs = [name for name in file_names if name.startswith("lib/") and name.endswith(".so")]

        artifacts.append(ApkArtifact("dex_count", str(dex_count)))
        artifacts.append(ApkArtifact("file_count", str(len(file_names))))
        for lib in native_libs[:50]:
            artifacts.append(ApkArtifact("native_library", lib, lib))
        return artifacts

    def _analyze_structure(self, file_names):
        findings = []
        if "AndroidManifest.xml" not in file_names:
            findings.append(
                ApkFinding(
                    finding_type="manifest",
                    title="AndroidManifest.xml no encontrado",
                    severity="Alto",
                    description="No se encontro el manifiesto principal del APK.",
                    recommendation="Verificar que el archivo APK no este corrupto o manipulado.",
                    owasp_mobile="M8",
                )
            )

        dex_files = [name for name in file_names if name.endswith(".dex")]
        if not dex_files:
            findings.append(
                ApkFinding(
                    finding_type="dex",
                    title="Archivo DEX no encontrado",
                    severity="Alto",
                    description="No se encontraron clases DEX dentro del APK.",
                    recommendation="Validar integridad del APK.",
                )
            )
        elif len(dex_files) > 1:
            findings.append(
                ApkFinding(
                    finding_type="dex",
                    title="MultiDex detectado",
                    severity="Info",
                    description=f"Se detectaron {len(dex_files)} archivos DEX.",
                    evidence=", ".join(dex_files[:10]),
                    recommendation="Revisar clases decompiladas durante el analisis profundo.",
                )
            )

        if any(name.startswith("lib/") and name.endswith(".so") for name in file_names):
            findings.append(
                ApkFinding(
                    finding_type="native_code",
                    title="Librerias nativas detectadas",
                    severity="Medio",
                    description="El APK incluye codigo nativo, lo que puede ocultar logica sensible o controles de seguridad.",
                    recommendation="Analizar las librerias nativas con herramientas especializadas.",
                    owasp_mobile="M7",
                )
            )
        return findings

    def _detect_suspicious_files(self, file_names):
        findings = []
        suspicious_extensions = (".db", ".sqlite", ".cert", ".pem", ".key", ".p12", ".jks", ".keystore")
        for name in file_names:
            if name.lower().endswith(suspicious_extensions):
                findings.append(ApkFinding(
                    finding_type="sensitive_file",
                    title=f"Archivo Sensible Empaquetado: {name.split('/')[-1]}",
                    severity="Alto",
                    description=f"Se identificó un archivo potencialmente riesgoso ({name}) dentro de la estructura del APK. Podría contener llaves criptográficas privadas, certificados o bases de datos locales con información sensible.",
                    recommendation="No empaquetar bases de datos ni llaves privadas dentro del APK. Utilizar el Keystore de Android o backend seguro.",
                    source_file=name,
                    owasp_mobile="M1",
                    cwe="CWE-312"
                ))
        return findings

    def _analyze_signatures(self, apk_zip, file_names):
        """Inspecciona certificados de firma en META-INF para detectar firmas debug o ausentes."""
        artifacts = []
        findings = []
        sig_files = [
            name for name in file_names
            if name.startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC"))
        ]
        has_manifest_mf = "META-INF/MANIFEST.MF" in file_names

        for sig in sig_files[:10]:
            artifacts.append(ApkArtifact("signature_file", sig, sig))
            try:
                raw = apk_zip.read(sig)
                decoded = raw.decode("latin-1", errors="ignore")
                if "Android Debug" in decoded or "CN=Android Debug" in decoded:
                    findings.append(
                        ApkFinding(
                            finding_type="debug_certificate",
                            title="APK Firmado con Certificado de Depuración (Android Debug)",
                            severity="Critico",
                            description=(
                                "El paquete está firmado con la llave pública de desarrollo 'Android Debug'. "
                                "Cualquier atacante puede reempaquetar o suplantar el APK en entornos no restringidos."
                            ),
                            evidence=f"Certificado debug detectado en {sig}",
                            recommendation=(
                                "Firmar la versión release con un keystore privado corporativo (APK Signature Scheme v2/v3) "
                                "y gestionar la llave en Play App Signing o HSM."
                            ),
                            source_file=sig,
                            cwe="CWE-295",
                            owasp_mobile="M8",
                        )
                    )
            except Exception:
                continue

        if has_manifest_mf and not sig_files:
            findings.append(
                ApkFinding(
                    finding_type="unsigned_apk",
                    title="Firma Criptográfica de Certificado Ausente en META-INF",
                    severity="Alto",
                    description=(
                        "Existe META-INF/MANIFEST.MF pero no se encontró bloque de firma (.RSA/.DSA/.EC). "
                        "El binario podría estar incompleto, sin firmar o manipulado."
                    ),
                    evidence="META-INF/MANIFEST.MF sin archivo .RSA/.DSA/.EC asociado",
                    recommendation="Firmar el APK con apksigner utilizando esquemas v2 y v3 antes de distribuirlo.",
                    source_file="META-INF/MANIFEST.MF",
                    cwe="CWE-347",
                    owasp_mobile="M7",
                )
            )
        return artifacts, findings

    def _extract_manifest_metadata_artifacts(self, text_samples):
        """Extrae metadatos básicos del Manifest (package, versionName, minSdk/targetSdk) como artefactos."""
        artifacts = []
        for source_file, text in text_samples:
            if "AndroidManifest.xml" not in source_file:
                continue
            pkg_match = re.search(r'package\s*=\s*["\']([A-Za-z0-9_.]+)["\']', text)
            if pkg_match:
                artifacts.append(ApkArtifact("package_name", pkg_match.group(1), source_file))
            ver_match = re.search(r'android:versionName\s*=\s*["\']([^"\']+)["\']', text)
            if ver_match:
                artifacts.append(ApkArtifact("version_name", ver_match.group(1), source_file))
            min_sdk = re.search(r'android:minSdkVersion\s*=\s*["\'](\d+)["\']', text)
            if min_sdk:
                artifacts.append(ApkArtifact("min_sdk", min_sdk.group(1), source_file))
            target_sdk = re.search(r'android:targetSdkVersion\s*=\s*["\'](\d+)["\']', text)
            if target_sdk:
                artifacts.append(ApkArtifact("target_sdk", target_sdk.group(1), source_file))
        return artifacts

    def _read_text_samples(self, apk_zip, file_names):
        samples = []
        readable_names = [
            name
            for name in file_names
            if name.endswith(self.text_file_extensions) or name.endswith(".dex")
        ]
        for name in readable_names[:250]:
            try:
                data = apk_zip.read(name)
            except Exception:
                continue
            if len(data) > 1_000_000:
                data = data[:1_000_000]
            text = data.decode("utf-8", errors="ignore")
            if text:
                samples.append((name, text))
        return samples

    def _extract_url_artifacts(self, text_samples):
        artifacts = []
        for source_file, text in text_samples:
            for url in self.url_pattern.findall(text):
                artifacts.append(ApkArtifact("url", url, source_file))
        return artifacts[:200]

    def _detect_insecure_http(self, text_samples):
        insecure_evidence = []
        for source_file, text in text_samples:
            insecure_urls = [
                url
                for url in self.url_pattern.findall(text)
                if url.lower().startswith("http://")
                and not url.lower().startswith(self.ignored_http_prefixes)
            ]
            if insecure_urls:
                for url in insecure_urls:
                    insecure_evidence.append((url, source_file))
        unique_urls = sorted({url for url, _ in insecure_evidence})
        if not unique_urls:
            return []
        sources = sorted({source for _, source in insecure_evidence})[:5]
        return [
            ApkFinding(
                finding_type="insecure_communication",
                title="Uso de HTTP no cifrado",
                severity="Alto",
                description="Se detectaron endpoints HTTP sin cifrado dentro del APK.",
                evidence=", ".join(unique_urls[:5]),
                recommendation="Usar HTTPS y validar certificados correctamente.",
                source_file=", ".join(sources),
                cwe="CWE-319",
                owasp_mobile="M5",
            )
        ]

    def _detect_possible_secrets(self, text_samples):
        findings = []
        for source_file, text in text_samples:
            for rule in self.secret_patterns:
                matches = rule["pattern"].findall(text)
                if matches:
                    findings.append(
                        ApkFinding(
                            finding_type="hardcoded_secret",
                            title=f"Fuga de Credencial: {rule['name']}",
                            severity="Critico",
                            description=f"Se detectó un token expuesto en el código. **Impacto:** {rule['function']}",
                            evidence=f"Token encontrado: {self._mask_secret(str(matches[0]))}",
                            recommendation="Revocar esta credencial inmediatamente en el panel del proveedor y migrar la lógica a un backend seguro.",
                            source_file=source_file,
                            cwe="CWE-798",
                            owasp_mobile="M9",
                        )
                    )
                    # Solo reportamos el primer hallazgo de cada tipo por archivo para evitar inundar la pantalla
                    break
        return findings

    def _analyze_manifest_and_permissions(self, text_samples):
        findings = []
        dangerous_permissions = [
            ("android.permission.READ_SMS", "Info"),
            ("android.permission.CAMERA", "Info"),
            ("android.permission.READ_CONTACTS", "Info"),
            ("android.permission.ACCESS_FINE_LOCATION", "Info"),
            ("android.permission.RECORD_AUDIO", "Info"),
            ("android.permission.SYSTEM_ALERT_WINDOW", "Alto"),
            ("android.permission.REQUEST_INSTALL_PACKAGES", "Alto"),
            ("android.permission.BIND_ACCESSIBILITY_SERVICE", "Alto"),
            ("android.permission.SEND_SMS", "Alto"),
            ("android.permission.READ_CALL_LOG", "Medio"),
            ("android.permission.WRITE_EXTERNAL_STORAGE", "Medio"),
            ("android.permission.ACCESS_BACKGROUND_LOCATION", "Medio"),
            ("android.permission.GET_ACCOUNTS", "Bajo"),
        ]
        
        for source_file, text in text_samples:
            if "AndroidManifest.xml" in source_file:
                # Análisis de banderas de seguridad en el manifiesto
                text_no_spaces = text.replace(" ", "").replace('"', '')
                
                if "android:debuggable=true" in text_no_spaces:
                    findings.append(ApkFinding(
                        finding_type="manifest_debug", title="APK Compilado en modo Debug", severity="Critico", 
                        description="El atributo 'android:debuggable=true' permite a un atacante adjuntar un depurador al proceso de la aplicación, facilitando la extracción de memoria, robo de tokens y bypass de validaciones.", 
                        recommendation="Eliminar la bandera android:debuggable o establecerla en 'false' antes de pasar a Producción.", 
                        source_file=source_file, owasp_mobile="M8", cwe="CWE-489"
                    ))
                
                if "android:allowBackup=true" in text_no_spaces:
                    findings.append(ApkFinding(
                        finding_type="manifest_backup", title="Copias de Seguridad habilitadas", severity="Medio", 
                        description="El atributo 'android:allowBackup' está activado. Un atacante con acceso físico (adb) puede clonar los datos locales de la aplicación.", 
                        recommendation="Definir android:allowBackup='false' en la etiqueta <application>.", 
                        source_file=source_file, owasp_mobile="M1", cwe="CWE-312"
                    ))
                    
                if "android:usesCleartextTraffic=true" in text_no_spaces:
                    findings.append(ApkFinding(
                        finding_type="manifest_cleartext", title="Tráfico HTTP en Texto Claro Permitido", severity="Alto", 
                        description="La configuración 'usesCleartextTraffic=true' desactiva las protecciones predeterminadas de red de Android 9+, permitiendo conexiones sin cifrar.", 
                        recommendation="Revertir la configuración o especificar excepciones strictas usando un archivo 'network_security_config.xml'.", 
                        source_file=source_file, owasp_mobile="M3", cwe="CWE-319"
                    ))
                    
                if "android:exported=true" in text_no_spaces:
                    findings.append(ApkFinding(
                        finding_type="manifest_exported", title="Componentes Exportados Peligrosos", severity="Alto", 
                        description="Se encontraron componentes (Activities, Services, o Receivers) exportados que pueden ser invocados por cualquier otra app maliciosa en el dispositivo (Ataque IPC).", 
                        recommendation="Asegurar que android:exported='false' en componentes internos. Si deben ser exportados, validar permisos con 'android:permission'.", 
                        source_file=source_file, owasp_mobile="M1", cwe="CWE-926"
                    ))

                min_sdk_match = re.search(r'android:minSdkVersion\s*=\s*["\'](\d+)["\']', text)
                if min_sdk_match and int(min_sdk_match.group(1)) < 23:
                    sdk_val = min_sdk_match.group(1)
                    findings.append(ApkFinding(
                        finding_type="manifest_misconfiguration",
                        title=f"minSdkVersion Obsoleto (API {sdk_val})",
                        severity="Medio",
                        description=(
                            f"La aplicación soporta Android API {sdk_val} (< 23), versiones sin permisos en tiempo de ejecución "
                            "ni protecciones modernas de cifrado Keystore/TLS."
                        ),
                        evidence=f'android:minSdkVersion="{sdk_val}"',
                        recommendation="Elevar minSdkVersion al menos a API 24 (Android 7.0) o API 26 (Android 8.0).",
                        source_file=source_file,
                        owasp_mobile="M8",
                        cwe="CWE-1104",
                    ))
            
            # Análisis de permisos intrusivos en cualquier archivo decompilado
            for perm, perm_sev in dangerous_permissions:
                if perm in text:
                    findings.append(ApkFinding(
                        finding_type="permission", title=f"Permiso Intrusivo: {perm.split('.')[-1]}", severity=perm_sev, 
                        description=f"La aplicación solicita acceso al permiso '{perm}', que se considera peligroso para la privacidad del usuario y las normativas de datos (ej. Ley 29733).", 
                        recommendation="Auditar si el permiso es estrictamente necesario para la lógica de negocio principal. Aplicar el principio de mínimo privilegio.", 
                        source_file=source_file, owasp_mobile="M1", cwe="CWE-250"
                    ))
                    
        return findings

    def _aggressive_code_analysis(self, text_samples):
        findings = []
        
        # Reglas algorítmicas SAST (Static Application Security Testing) agresivas
        rules = [
            {
                "type": "crypto_weak",
                "title": "Criptografía Rota o Algoritmo Obsoleto",
                "severity": "Alto",
                "pattern": re.compile(r"getInstance\([\"'](MD5|SHA-1|DES|AES/ECB/PKCS5Padding)[\"']\)"),
                "desc": "El APK utiliza algoritmos criptográficos débiles (como MD5, SHA-1) o modos de bloque inseguros (AES en modo ECB). Esto permite a los atacantes descifrar el contenido protegido.",
                "rec": "Reemplazar el algoritmo obsoleto por AES/GCM/NoPadding y funciones hash de la familia SHA-256 o superior.",
                "cwe": "CWE-327", "owasp": "M5"
            },
            {
                "type": "random_weak",
                "title": "Generador de Números Aleatorios Predecible",
                "severity": "Medio",
                "pattern": re.compile(r"java\.util\.Random"),
                "desc": "El código fuente instancia 'java.util.Random'. En seguridad, esto genera números predecibles, comprometiendo tokens de reseteo, vectores de inicialización (IV) o cifrado de contraseñas.",
                "rec": "Utilizar obligatoriamente la clase criptográficamente segura 'java.security.SecureRandom'.",
                "cwe": "CWE-338", "owasp": "M5"
            },
            {
                "type": "webview_xss",
                "title": "Riesgo de XSS Local (WebView JavascriptEnabled)",
                "severity": "Critico",
                "pattern": re.compile(r"setJavaScriptEnabled\(\s*true\s*\)"),
                "desc": "Un WebView de la aplicación permite la ejecución de JavaScript activo. Si este WebView carga contenido de URLs interceptadas o entradas del usuario, un atacante podría inyectar un payload XSS para robar tokens de sesión de la app.",
                "rec": "Si no se requiere JS para la vista estática, desactivar con setJavaScriptEnabled(false). Si es vital, validar estrictamente las URLs de origen.",
                "cwe": "CWE-79", "owasp": "M7"
            },
            {
                "type": "webview_interface",
                "title": "Ejecución Remota de Código en WebView (addJavascriptInterface)",
                "severity": "Critico",
                "pattern": re.compile(r"addJavascriptInterface\("),
                "desc": "La aplicación expone objetos Java internos al motor JavaScript del WebView a través de un puente. Históricamente, esto es uno de los vectores más agresivos para Ejecución Remota de Código (RCE) en Android.",
                "rec": "Restringir el uso de esta interfaz. Asegurar el uso exclusivo de la anotación @JavascriptInterface y cargar solo dominios de máxima confianza.",
                "cwe": "CWE-94", "owasp": "M7"
            },
            {
                "type": "sqli_android",
                "title": "Inyección SQL en base de datos local (SQLite)",
                "severity": "Alto",
                "pattern": re.compile(r"(rawQuery|execSQL)\s*\(\s*[\"'][^\"']*[\"']\s*\+"),
                "desc": "Se detectó la concatenación insegura de cadenas (Strings) directamente en métodos de ejecución SQLite (`rawQuery` o `execSQL`). Un usuario podría inyectar comandos para extraer o alterar datos offline.",
                "rec": "Eliminar la concatenación. Implementar consultas parametrizadas (?) pasando los argumentos en el array `selectionArgs`.",
                "cwe": "CWE-89", "owasp": "M1"
            },
            {
                "type": "tls_bypass",
                "title": "Evasión de Validación de Certificados (MitM Trivial)",
                "severity": "Critico",
                "pattern": re.compile(r"(TrustAllCerts|checkServerTrusted\s*\(\s*\)|ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier)"),
                "desc": "Ingeniería inversa de las clases de red reveló un 'TrustManager' o verificador de host modificado para aceptar CUALQUIER certificado SSL. Esto destruye el cifrado TLS, exponiendo los datos a un atacante en la red Wi-Fi.",
                "rec": "Borrar el código de bypass en Producción. Utilizar la configuración de red nativa (network_security_config.xml).",
                "cwe": "CWE-295", "owasp": "M3"
            },
            {
                "type": "insecure_storage",
                "title": "Almacenamiento Local Inseguro (World-Readable / SD Externa)",
                "severity": "Alto",
                "pattern": re.compile(r"(MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE|getExternalStorageDirectory\s*\(|getExternalStoragePublicDirectory\s*\()"),
                "desc": "La aplicación almacena archivos en almacenamiento externo compartido o con permisos legibles/escribibles por otras aplicaciones instaladas en el dispositivo.",
                "rec": "Migrar a almacenamiento interno privado con MODE_PRIVATE y cifrar datos sensibles usando EncryptedSharedPreferences o Jetpack Security / SQLCipher.",
                "cwe": "CWE-312", "owasp": "M9"
            },
            {
                "type": "sensitive_logging",
                "title": "Fuga de Datos Sensibles en Logs del Sistema (Logcat)",
                "severity": "Medio",
                "pattern": re.compile(r"(?i)(Log\.(d|v|i|w)\s*\(|System\.out\.println\s*\()[^\n]{0,120}(password|passwd|token|jwt|secret|apikey|api_key|credit|cvv|pin|dni)"),
                "desc": "Se detectó registro en consola/Logcat de variables potencialmente sensibles (credenciales, tokens o datos financieros). Otras apps o atacantes con ADB pueden leer estos logs.",
                "rec": "Eliminar trazas de depuración con datos sensibles y configurar ProGuard/R8 para remover llamadas a Log.d/Log.v en builds de producción.",
                "cwe": "CWE-532", "owasp": "M9"
            },
            {
                "type": "webview_file_access",
                "title": "Acceso Inseguro a Archivos Locales en WebView",
                "severity": "Alto",
                "pattern": re.compile(r"(setAllowFileAccess|setAllowUniversalAccessFromFileURLs|setAllowFileAccessFromFileURLs)\s*\(\s*true\s*\)"),
                "desc": "El WebView habilita acceso al sistema de archivos local o acceso universal desde URLs file://. Esto permite exfiltrar archivos privados de la app si se carga contenido malicioso.",
                "rec": "Deshabilitar explícitamente setAllowFileAccess(false), setAllowFileAccessFromFileURLs(false) y setAllowUniversalAccessFromFileURLs(false).",
                "cwe": "CWE-200", "owasp": "M8"
            },
            {
                "type": "insecure_intent",
                "title": "PendingIntent Mutable o Broadcast Sin Permiso",
                "severity": "Medio",
                "pattern": re.compile(r"(PendingIntent\.FLAG_MUTABLE|sendStickyBroadcast\s*\()"),
                "desc": "El uso de PendingIntent mutable o Sticky Broadcast permite que aplicaciones maliciosas intercepten o alteren los extras del Intent en tránsito (Intent Hijacking).",
                "rec": "Utilizar PendingIntent.FLAG_IMMUTABLE y declarar intents explícitos o broadcasts con permisos de firma (signature).",
                "cwe": "CWE-927", "owasp": "M8"
            },
            {
                "type": "dynamic_code_loading",
                "title": "Carga Dinámica de Código o Ejecución de Comandos Shell",
                "severity": "Alto",
                "pattern": re.compile(r"(DexClassLoader|PathClassLoader|InMemoryDexClassLoader|Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\()"),
                "desc": "La app invoca cargadores dinámicos de bytecode (.dex/.jar) o ejecuta comandos nativos del sistema operativo, ampliando la superficie para inyección de código y evasión de controles.",
                "rec": "Evitar cargar código desde ubicaciones escribibles externamente y validar integridad criptográfica antes de cualquier ejecución.",
                "cwe": "CWE-94", "owasp": "M7"
            },
            {
                "type": "hardcoded_ip",
                "title": "Dirección IP Hardcodeada en Endpoints de Red",
                "severity": "Medio",
                "pattern": re.compile(r"https?://(?!127\.0\.0\.1|0\.0\.0\.0)(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::\d+)?"),
                "desc": "Se detectó una dirección IP literal codificada en el APK. Apuntar directo a IPs impide rotación segura de certificados TLS por dominio y suele evadir protecciones WAF/CDN.",
                "rec": "Reemplazar direcciones IP fijas por dominios HTTPS administrados con certificados válidos y configuración externa por ambiente.",
                "cwe": "CWE-798", "owasp": "M5"
            },
            {
                "type": "clipboard_leak",
                "title": "Exposición Potencial de Datos en el Portapapeles (Clipboard)",
                "severity": "Bajo",
                "pattern": re.compile(r"(ClipboardManager|setPrimaryClip\s*\()"),
                "desc": "La aplicación interactúa con el portapapeles del sistema, donde cualquier otra app en primer plano podría leer contraseñas, códigos OTP o números de cuenta copiados.",
                "rec": "Marcar los datos copiados con ClipDescription.EXTRA_IS_SENSITIVE en Android 13+ y evitar copiar credenciales o tokens al portapapeles.",
                "cwe": "CWE-200", "owasp": "M9"
            }
        ]
        
        for source_file, text in text_samples:
            for rule in rules:
                for match in rule["pattern"].finditer(text):
                    # Extraer el fragmento de código (deofuscación simulada del bytecode)
                    start_idx = max(0, match.start() - 40)
                    end_idx = min(len(text), match.end() + 40)
                    context_snippet = text[start_idx:end_idx].replace('\n', ' ').strip()
                    
                    # Evitamos strings nulos puros si leemos de un DEX
                    context_snippet = re.sub(r'[\x00-\x1f\x7f-\x9f]', '', context_snippet)
                    
                    findings.append(ApkFinding(
                        finding_type=rule["type"],
                        title=rule["title"],
                        severity=rule["severity"],
                        description=rule["desc"],
                        evidence=f"Fragmento extraído: [... {context_snippet} ...]",
                        recommendation=rule["rec"],
                        source_file=source_file,
                        owasp_mobile=rule["owasp"],
                        cwe=rule["cwe"]
                    ))
                    
                    # Solo tomamos la primera evidencia por archivo para no inundar el reporte si hay muchos casos del mismo tipo
                    break
                    
        return findings

    def _detect_network_and_hardening_gaps(self, text_samples):
        """Detecta ausencia de Certificate Pinning o Anti-Root cuando existe lógica real de red/autenticación."""
        findings = []
        if not text_samples:
            return findings

        full_text = "\n".join(text for _, text in text_samples)
        has_http_client = bool(re.search(r"(OkHttpClient|Retrofit|HttpsURLConnection|Volley)", full_text))
        has_pinning = bool(re.search(r"(CertificatePinner|pin-set|TrustKit|network_security_config)", full_text))

        if has_http_client and not has_pinning:
            findings.append(
                ApkFinding(
                    finding_type="missing_certificate_pinning",
                    title="Ausencia de Certificate Pinning (SSL Pinning)",
                    severity="Alto",
                    description=(
                        "Se detectaron clientes HTTP/HTTPS (OkHttp/Retrofit/HttpsURLConnection) sin configuración "
                        "visible de Certificate Pinning. Un atacante con un certificado CA instalado podría interceptar el tráfico."
                    ),
                    evidence="Cliente de red detectado sin CertificatePinner ni pin-set",
                    recommendation="Implementar CertificatePinner en OkHttp o configurar <pin-set> SHA-256 en res/xml/network_security_config.xml.",
                    source_file="classes.dex",
                    cwe="CWE-295",
                    owasp_mobile="M5",
                )
            )

        has_sensitive_logic = bool(re.search(r"(OkHttpClient|Retrofit|SharedPreferences|SQLiteDatabase|Authorization)", full_text))
        has_root_check = bool(re.search(r"(RootBeer|PlayIntegrity|SafetyNet|isDeviceRooted|/system/bin/su|Magisk|Frida)", full_text))
        if has_sensitive_logic and not has_root_check:
            findings.append(
                ApkFinding(
                    finding_type="lack_of_root_detection",
                    title="Ausencia de Controles Anti-Root y Anti-Tampering",
                    severity="Medio",
                    description=(
                        "La aplicación maneja almacenamiento local o comunicaciones de red sensibles pero no presenta "
                        "indicadores de validación de integridad del dispositivo (Root/Frida/Play Integrity)."
                    ),
                    evidence="Sin indicadores de RootBeer, PlayIntegrity o chequeos de binarios su/Frida",
                    recommendation="Integrar Google Play Integrity API y verificaciones multicapa contra dispositivos rooteados y hooking.",
                    source_file="classes.dex",
                    cwe="CWE-919",
                    owasp_mobile="M7",
                )
            )
        return findings

    def _mask_secret(self, value):
        # A petición del usuario, los tokens se muestran en su totalidad para auditoría profunda
        clean = value.replace("\\n", " ")
        return clean

    def _deduplicate_findings(self, findings):
        seen = set()
        unique = []
        for finding in findings:
            key = (finding.finding_type, finding.title, finding.source_file, finding.evidence)
            if key in seen:
                continue
            seen.add(key)
            unique.append(finding)
        return unique

    def _deduplicate_artifacts(self, artifacts):
        seen = set()
        unique = []
        for artifact in artifacts:
            key = (artifact.artifact_type, artifact.artifact_value)
            if key in seen:
                continue
            seen.add(key)
            unique.append(artifact)
        return unique

    def _max_severity(self, findings):
        if not findings:
            return "Info"
        return max(findings, key=lambda item: SEVERITY_ORDER[item.severity]).severity
