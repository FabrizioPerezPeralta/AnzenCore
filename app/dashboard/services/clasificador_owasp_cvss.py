"""
Motor de Clasificación de Seguridad y Calculadora CVSS v3.1 para AnzenCore.

Mapea hallazgos a:
- OWASP MASVS v2.0 (Mobile Application Security Verification Standard)
- OWASP Mobile Top 10 (2024)
- Common Weakness Enumeration (CWE)
- Puntuación y vector CVSS v3.1 oficial según especificación FIRST
"""

import math
from dataclasses import dataclass
from typing import Dict, Any, Optional, Tuple


@dataclass
class ClasificacionSeguridad:
    cwe_id: str
    cwe_title: str
    owasp_mobile_2024: str
    masvs_v2_category: str
    masvs_v2_control: str
    masvs_level: str  # L1, L2, MASVS-R
    cvss_vector: str
    cvss_base_score: float
    severidad_cualitativa: str  # Critico, Alto, Medio, Bajo, Info


# Matriz de Taxonomía Unificada de AnzenCore
TAXONOMIA_HALLAZGOS: Dict[str, Dict[str, Any]] = {
    "hardcoded_secret": {
        "cwe_id": "CWE-798",
        "cwe_title": "Use of Hard-coded Credentials",
        "owasp_mobile_2024": "M1: Improper Credential Usage",
        "masvs_v2_category": "MASVS-AUTH",
        "masvs_v2_control": "MASVS-AUTH-1 (Secure Credential Storage)",
        "masvs_level": "L1",
        "cvss_metrics": {
            "AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "N"
        },
        "default_severity": "Critico",
    },
    "insecure_communication": {
        "cwe_id": "CWE-319",
        "cwe_title": "Cleartext Transmission of Sensitive Information",
        "owasp_mobile_2024": "M5: Insecure Communication",
        "masvs_v2_category": "MASVS-NETWORK",
        "masvs_v2_control": "MASVS-NETWORK-1 (Secure Channel Enforcement)",
        "masvs_level": "L1",
        "cvss_metrics": {
            "AV": "A", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "H", "I": "H", "A": "N"
        },
        "default_severity": "Alto",
    },
    "missing_certificate_pinning": {
        "cwe_id": "CWE-295",
        "cwe_title": "Improper Certificate Validation",
        "owasp_mobile_2024": "M5: Insecure Communication",
        "masvs_v2_category": "MASVS-NETWORK",
        "masvs_v2_control": "MASVS-NETWORK-2 (TLS / Certificate Pinning)",
        "masvs_level": "L2",
        "cvss_metrics": {
            "AV": "A", "AC": "H", "PR": "N", "UI": "R", "S": "U", "C": "H", "I": "H", "A": "N"
        },
        "default_severity": "Alto",
    },
    "insecure_storage": {
        "cwe_id": "CWE-312",
        "cwe_title": "Cleartext Storage of Sensitive Information",
        "owasp_mobile_2024": "M9: Insecure Data Storage",
        "masvs_v2_category": "MASVS-STORAGE",
        "masvs_v2_control": "MASVS-STORAGE-1 (Encrypted Local Storage)",
        "masvs_level": "L1",
        "cvss_metrics": {
            "AV": "L", "AC": "L", "PR": "L", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "N"
        },
        "default_severity": "Alto",
    },
    "weak_cryptography": {
        "cwe_id": "CWE-327",
        "cwe_title": "Use of a Broken or Risky Cryptographic Algorithm",
        "owasp_mobile_2024": "M10: Insufficient Cryptography",
        "masvs_v2_category": "MASVS-CRYPTO",
        "masvs_v2_control": "MASVS-CRYPTO-1 (Modern Ciphers and Modes)",
        "masvs_level": "L1",
        "cvss_metrics": {
            "AV": "N", "AC": "H", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "N"
        },
        "default_severity": "Medio",
    },
    "lack_of_root_detection": {
        "cwe_id": "CWE-919",
        "cwe_title": "Weaknesses in Mobile Applications (Lack of Anti-Tampering)",
        "owasp_mobile_2024": "M7: Insufficient Binary Protections",
        "masvs_v2_category": "MASVS-RESILIENCE",
        "masvs_v2_control": "MASVS-RESILIENCE-1 (Root / Jailbreak Detection)",
        "masvs_level": "MASVS-R",
        "cvss_metrics": {
            "AV": "P", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"
        },
        "default_severity": "Medio",
    },
    "lack_of_obfuscation": {
        "cwe_id": "CWE-693",
        "cwe_title": "Protection Mechanism Failure",
        "owasp_mobile_2024": "M7: Insufficient Binary Protections",
        "masvs_v2_category": "MASVS-CODE",
        "masvs_v2_control": "MASVS-CODE-2 (R8/ProGuard Bytecode Obfuscation)",
        "masvs_level": "MASVS-R",
        "cvss_metrics": {
            "AV": "L", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "L", "I": "N", "A": "N"
        },
        "default_severity": "Bajo",
    },
    "native_code": {
        "cwe_id": "CWE-656",
        "cwe_title": "Reliance on Security Through Obscurity",
        "owasp_mobile_2024": "M7: Insufficient Binary Protections",
        "masvs_v2_category": "MASVS-CODE",
        "masvs_v2_control": "MASVS-CODE-3 (Native Binary Protections)",
        "masvs_level": "L2",
        "cvss_metrics": {
            "AV": "L", "AC": "H", "PR": "N", "UI": "N", "S": "U", "C": "L", "I": "N", "A": "N"
        },
        "default_severity": "Info",
    },
    "manifest_misconfiguration": {
        "cwe_id": "CWE-200",
        "cwe_title": "Exposure of Sensitive Information via Manifest",
        "owasp_mobile_2024": "M8: Security Misconfiguration",
        "masvs_v2_category": "MASVS-PLATFORM",
        "masvs_v2_control": "MASVS-PLATFORM-1 (Safe Manifest Configurations)",
        "masvs_level": "L1",
        "cvss_metrics": {
            "AV": "L", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "L", "I": "L", "A": "N"
        },
        "default_severity": "Medio",
    },
    "manifest_debug": {
        "cwe_id": "CWE-489",
        "cwe_title": "Active Debug Code in Production",
        "owasp_mobile_2024": "M8: Security Misconfiguration",
        "masvs_v2_category": "MASVS-CODE",
        "masvs_v2_control": "MASVS-CODE-4 (Debug Flag Disabled)",
        "masvs_level": "L1",
        "cvss_metrics": {
            "AV": "L", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "L"
        },
        "default_severity": "Critico",
    },
    "manifest_backup": {
        "cwe_id": "CWE-312",
        "cwe_title": "Cleartext Local Storage (AllowBackup Enabled)",
        "owasp_mobile_2024": "M9: Insecure Data Storage",
        "masvs_v2_category": "MASVS-STORAGE",
        "masvs_v2_control": "MASVS-STORAGE-2 (ADB Backup Exclusions)",
        "masvs_level": "L1",
        "cvss_metrics": {
            "AV": "P", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "L", "A": "N"
        },
        "default_severity": "Medio",
    },
    "manifest_cleartext": {
        "cwe_id": "CWE-319",
        "cwe_title": "Cleartext Transmission Permitted in Manifest",
        "owasp_mobile_2024": "M5: Insecure Communication",
        "masvs_v2_category": "MASVS-NETWORK",
        "masvs_v2_control": "MASVS-NETWORK-1 (Cleartext Traffic Disabled)",
        "masvs_level": "L1",
        "cvss_metrics": {
            "AV": "A", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "H", "I": "H", "A": "N"
        },
        "default_severity": "Alto",
    },
    "manifest_exported": {
        "cwe_id": "CWE-926",
        "cwe_title": "Improper Export of Android Application Components",
        "owasp_mobile_2024": "M1: Improper Credential / Component Usage",
        "masvs_v2_category": "MASVS-PLATFORM",
        "masvs_v2_control": "MASVS-PLATFORM-2 (Exported Component Access Control)",
        "masvs_level": "L1",
        "cvss_metrics": {
            "AV": "L", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "H", "I": "H", "A": "N"
        },
        "default_severity": "Alto",
    },
    "permission": {
        "cwe_id": "CWE-250",
        "cwe_title": "Execution with Unnecessary Privileges",
        "owasp_mobile_2024": "M1: Improper Credential Usage",
        "masvs_v2_category": "MASVS-PLATFORM",
        "masvs_v2_control": "MASVS-PLATFORM-1 (Minimal App Permissions)",
        "masvs_level": "L1",
        "cvss_metrics": {
            "AV": "L", "AC": "H", "PR": "N", "UI": "R", "S": "U", "C": "L", "I": "N", "A": "N"
        },
        "default_severity": "Bajo",
    },
    "crypto_weak": {
        "cwe_id": "CWE-327",
        "cwe_title": "Use of Broken Cryptographic Algorithm",
        "owasp_mobile_2024": "M10: Insufficient Cryptography",
        "masvs_v2_category": "MASVS-CRYPTO",
        "masvs_v2_control": "MASVS-CRYPTO-1 (Strong Cryptographic Algorithms)",
        "masvs_level": "L1",
        "cvss_metrics": {
            "AV": "N", "AC": "H", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "N"
        },
        "default_severity": "Alto",
    },
    "random_weak": {
        "cwe_id": "CWE-338",
        "cwe_title": "Use of Cryptographically Weak Pseudo-Random Number Generator",
        "owasp_mobile_2024": "M10: Insufficient Cryptography",
        "masvs_v2_category": "MASVS-CRYPTO",
        "masvs_v2_control": "MASVS-CRYPTO-2 (Secure Random Number Generation)",
        "masvs_level": "L1",
        "cvss_metrics": {
            "AV": "N", "AC": "H", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "N"
        },
        "default_severity": "Medio",
    },
    "webview_xss": {
        "cwe_id": "CWE-79",
        "cwe_title": "Improper Neutralization of Input During Web Page Generation (XSS)",
        "owasp_mobile_2024": "M7: Insufficient Binary Protections",
        "masvs_v2_category": "MASVS-PLATFORM",
        "masvs_v2_control": "MASVS-PLATFORM-2 (WebView JavaScript Hardening)",
        "masvs_level": "L1",
        "cvss_metrics": {
            "AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "C", "C": "H", "I": "H", "A": "N"
        },
        "default_severity": "Critico",
    },
    "webview_interface": {
        "cwe_id": "CWE-94",
        "cwe_title": "Improper Control of Generation of Code (Code Injection in WebView)",
        "owasp_mobile_2024": "M7: Insufficient Binary Protections",
        "masvs_v2_category": "MASVS-PLATFORM",
        "masvs_v2_control": "MASVS-PLATFORM-2 (WebView Native Interface Safety)",
        "masvs_level": "L2",
        "cvss_metrics": {
            "AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"
        },
        "default_severity": "Critico",
    },
    "sqli_android": {
        "cwe_id": "CWE-89",
        "cwe_title": "Improper Neutralization of Special Elements used in an SQL Command",
        "owasp_mobile_2024": "M9: Insecure Data Storage",
        "masvs_v2_category": "MASVS-STORAGE",
        "masvs_v2_control": "MASVS-STORAGE-1 (Parameterized Database Queries)",
        "masvs_level": "L1",
        "cvss_metrics": {
            "AV": "L", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "N"
        },
        "default_severity": "Alto",
    },
    "tls_bypass": {
        "cwe_id": "CWE-295",
        "cwe_title": "Improper Certificate Validation (TrustAllCerts Bypass)",
        "owasp_mobile_2024": "M5: Insecure Communication",
        "masvs_v2_category": "MASVS-NETWORK",
        "masvs_v2_control": "MASVS-NETWORK-2 (TLS Certificate Validation Enforcement)",
        "masvs_level": "L2",
        "cvss_metrics": {
            "AV": "A", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "N"
        },
        "default_severity": "Critico",
    },
    "sensitive_file": {
        "cwe_id": "CWE-312",
        "cwe_title": "Cleartext Storage of Sensitive Information in Package Assets",
        "owasp_mobile_2024": "M9: Insecure Data Storage",
        "masvs_v2_category": "MASVS-STORAGE",
        "masvs_v2_control": "MASVS-STORAGE-1 (Exclusion of Sensitive Files from Bundle)",
        "masvs_level": "L1",
        "cvss_metrics": {
            "AV": "L", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "N"
        },
        "default_severity": "Alto",
    },
    "dex": {
        "cwe_id": "CWE-693",
        "cwe_title": "Protection Mechanism Failure (MultiDex Structural Indicator)",
        "owasp_mobile_2024": "M7: Insufficient Binary Protections",
        "masvs_v2_category": "MASVS-CODE",
        "masvs_v2_control": "MASVS-CODE-2 (Bytecode Structure Optimization)",
        "masvs_level": "MASVS-R",
        "cvss_metrics": {
            "AV": "L", "AC": "H", "PR": "N", "UI": "N", "S": "U", "C": "L", "I": "N", "A": "N"
        },
        "default_severity": "Bajo",
    },
    "debug_certificate": {
        "cwe_id": "CWE-295",
        "cwe_title": "Improper Certificate Validation (Debug Signing Certificate)",
        "owasp_mobile_2024": "M8: Security Misconfiguration",
        "masvs_v2_category": "MASVS-CODE",
        "masvs_v2_control": "MASVS-CODE-1 (Release Signing Integrity)",
        "masvs_level": "L1",
        "cvss_metrics": {
            "AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "H", "I": "H", "A": "N"
        },
        "default_severity": "Critico",
    },
    "unsigned_apk": {
        "cwe_id": "CWE-347",
        "cwe_title": "Improper Verification of Cryptographic Signature",
        "owasp_mobile_2024": "M7: Insufficient Binary Protections",
        "masvs_v2_category": "MASVS-CODE",
        "masvs_v2_control": "MASVS-CODE-1 (APK Signature Scheme Verification)",
        "masvs_level": "L1",
        "cvss_metrics": {
            "AV": "L", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "H", "I": "H", "A": "N"
        },
        "default_severity": "Alto",
    },
    "sensitive_logging": {
        "cwe_id": "CWE-532",
        "cwe_title": "Insertion of Sensitive Information into Log File",
        "owasp_mobile_2024": "M9: Insecure Data Storage",
        "masvs_v2_category": "MASVS-STORAGE",
        "masvs_v2_control": "MASVS-STORAGE-2 (No Sensitive Data in Logs)",
        "masvs_level": "L1",
        "cvss_metrics": {
            "AV": "L", "AC": "L", "PR": "L", "UI": "N", "S": "U", "C": "H", "I": "N", "A": "N"
        },
        "default_severity": "Medio",
    },
    "webview_file_access": {
        "cwe_id": "CWE-200",
        "cwe_title": "Exposure of Sensitive Information via WebView File Access",
        "owasp_mobile_2024": "M8: Security Misconfiguration",
        "masvs_v2_category": "MASVS-PLATFORM",
        "masvs_v2_control": "MASVS-PLATFORM-2 (WebView File Access Disabled)",
        "masvs_level": "L1",
        "cvss_metrics": {
            "AV": "N", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "H", "I": "L", "A": "N"
        },
        "default_severity": "Alto",
    },
    "insecure_intent": {
        "cwe_id": "CWE-927",
        "cwe_title": "Use of Implicit Intent / Mutable PendingIntent for Sensitive Communication",
        "owasp_mobile_2024": "M8: Security Misconfiguration",
        "masvs_v2_category": "MASVS-PLATFORM",
        "masvs_v2_control": "MASVS-PLATFORM-1 (Secure IPC and PendingIntents)",
        "masvs_level": "L1",
        "cvss_metrics": {
            "AV": "L", "AC": "L", "PR": "N", "UI": "R", "S": "U", "C": "L", "I": "H", "A": "N"
        },
        "default_severity": "Medio",
    },
    "dynamic_code_loading": {
        "cwe_id": "CWE-94",
        "cwe_title": "Improper Control of Generation of Code (Dynamic Code Loading)",
        "owasp_mobile_2024": "M7: Insufficient Binary Protections",
        "masvs_v2_category": "MASVS-CODE",
        "masvs_v2_control": "MASVS-CODE-3 (Safe Dynamic Loading)",
        "masvs_level": "L2",
        "cvss_metrics": {
            "AV": "L", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"
        },
        "default_severity": "Alto",
    },
    "hardcoded_ip": {
        "cwe_id": "CWE-798",
        "cwe_title": "Hardcoded IP Address Endpoint",
        "owasp_mobile_2024": "M5: Insecure Communication",
        "masvs_v2_category": "MASVS-NETWORK",
        "masvs_v2_control": "MASVS-NETWORK-1 (Managed HTTPS Endpoints)",
        "masvs_level": "L1",
        "cvss_metrics": {
            "AV": "A", "AC": "H", "PR": "N", "UI": "N", "S": "U", "C": "L", "I": "L", "A": "N"
        },
        "default_severity": "Medio",
    },
    "clipboard_leak": {
        "cwe_id": "CWE-200",
        "cwe_title": "Sensitive Data Exposure via System Clipboard",
        "owasp_mobile_2024": "M9: Insecure Data Storage",
        "masvs_v2_category": "MASVS-STORAGE",
        "masvs_v2_control": "MASVS-STORAGE-2 (Clipboard Leakage Protection)",
        "masvs_level": "L1",
        "cvss_metrics": {
            "AV": "L", "AC": "H", "PR": "N", "UI": "R", "S": "U", "C": "L", "I": "N", "A": "N"
        },
        "default_severity": "Bajo",
    },
}


class CalculadoraCVSS:
    """Implementa el cálculo oficial de CVSS v3.1 Base Score según FIRST.org."""

    # Pesos cuantitativos oficiales
    AV_WEIGHTS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
    AC_WEIGHTS = {"L": 0.77, "H": 0.44}
    PR_WEIGHTS = {
        "U": {"N": 0.85, "L": 0.62, "H": 0.27},
        "C": {"N": 0.85, "L": 0.68, "H": 0.50},
    }
    UI_WEIGHTS = {"N": 0.85, "R": 0.62}
    CIA_WEIGHTS = {"N": 0.0, "L": 0.22, "H": 0.56}

    @staticmethod
    def _round_up(val: float) -> float:
        """Redondeo hacia arriba a 1 decimal especificado en CVSS v3.1."""
        int_val = int(val * 100000)
        if int_val % 10000 == 0:
            return int_val / 100000.0
        return math.ceil(val * 10.0) / 10.0

    @classmethod
    def calcular_base_score(cls, metrics: Dict[str, str]) -> Tuple[float, str]:
        av = metrics.get("AV", "N")
        ac = metrics.get("AC", "L")
        pr = metrics.get("PR", "N")
        ui = metrics.get("UI", "N")
        s = metrics.get("S", "U")
        c = metrics.get("C", "N")
        i = metrics.get("I", "N")
        a = metrics.get("A", "N")

        # Explotabilidad
        exploitability = (
            8.22
            * cls.AV_WEIGHTS[av]
            * cls.AC_WEIGHTS[ac]
            * cls.PR_WEIGHTS[s][pr]
            * cls.UI_WEIGHTS[ui]
        )

        # Impacto sub-score (ISS)
        iss = 1.0 - ((1.0 - cls.CIA_WEIGHTS[c]) * (1.0 - cls.CIA_WEIGHTS[i]) * (1.0 - cls.CIA_WEIGHTS[a]))

        if s == "U":
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

        if impact <= 0:
            base_score = 0.0
        else:
            if s == "U":
                base_score = cls._round_up(min(impact + exploitability, 10.0))
            else:
                base_score = cls._round_up(min(1.08 * (impact + exploitability), 10.0))

        vector = f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"
        return base_score, vector


def clasificar_hallazgo(tipo_hallazgo: str, custom_metrics: Optional[Dict[str, str]] = None) -> ClasificacionSeguridad:
    """Clasifica un hallazgo individual y genera su puntuación CVSS v3.1."""
    entry = TAXONOMIA_HALLAZGOS.get(
        tipo_hallazgo,
        {
            "cwe_id": "CWE-699",
            "cwe_title": "Software Development Vulnerability",
            "owasp_mobile_2024": "M8: Security Misconfiguration",
            "masvs_v2_category": "MASVS-CODE",
            "masvs_v2_control": "MASVS-CODE-1",
            "masvs_level": "L1",
            "cvss_metrics": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "L", "I": "N", "A": "N"},
            "default_severity": "Medio",
        },
    )

    metrics = custom_metrics or entry["cvss_metrics"]
    score, vector = CalculadoraCVSS.calcular_base_score(metrics)

    # Determinar severidad cualitativa basada en score CVSS oficial
    if score >= 9.0:
        sev = "Critico"
    elif score >= 7.0:
        sev = "Alto"
    elif score >= 4.0:
        sev = "Medio"
    elif score >= 0.1:
        sev = "Bajo"
    else:
        sev = "Info"

    return ClasificacionSeguridad(
        cwe_id=entry["cwe_id"],
        cwe_title=entry["cwe_title"],
        owasp_mobile_2024=entry["owasp_mobile_2024"],
        masvs_v2_category=entry["masvs_v2_category"],
        masvs_v2_control=entry["masvs_v2_control"],
        masvs_level=entry["masvs_level"],
        cvss_vector=vector,
        cvss_base_score=score,
        severidad_cualitativa=sev,
    )


if __name__ == "__main__":
    print("=== DEMOSTRACIÓN DE CLASIFICADOR Y CVSS v3.1 (ANZENCORE) ===")
    for tipo in TAXONOMIA_HALLAZGOS.keys():
        cl = clasificar_hallazgo(tipo)
        print(f"\n[+] Hallazgo: {tipo}")
        print(f"    • CWE: {cl.cwe_id} - {cl.cwe_title}")
        print(f"    • OWASP 2024: {cl.owasp_mobile_2024}")
        print(f"    • MASVS v2: {cl.masvs_v2_control} (Nivel {cl.masvs_level})")
        print(f"    • CVSS v3.1: {cl.cvss_base_score} ({cl.severidad_cualitativa}) -> {cl.cvss_vector}")
