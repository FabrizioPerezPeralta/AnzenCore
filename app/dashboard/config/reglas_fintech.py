"""
Motor de Evaluación de Reglas Priorizadas para el Sector Fintech y Banca Móvil.

Aplica los criterios de la Resolución SBS N° 504-2021, PCI-DSS v4.0 y OWASP MASVS-L2 / MASVS-R
sobre los hallazgos de un escaneo móvil para determinar la elegibilidad de pase a producción.
"""

from dataclasses import dataclass
from typing import Dict, List, Any, Tuple


@dataclass
class ResultadoEvaluacionFintech:
    app_nombre: str
    cumple_criterio_produccion: bool
    score_cumplimiento_pct: float
    total_reglas_evaluadas: int
    reglas_infringidas_criticas: List[str]
    reglas_infringidas_altas: List[str]
    dictamen_produccion: str  # RECHAZADO, CONDICIONADO, APROBADO
    violaciones_regulatorias_sbs: List[str]
    recomendaciones_priorizadas: List[Dict[str, str]]


REGLAS_FINTECH_DEF = {
    "FINTECH-01": {
        "nombre": "Credenciales y Secretos API Hardcodeados",
        "tipo_hallazgo": "hardcoded_secret",
        "prioridad": "P1-Critica",
        "peso": 3.0,
        "es_bloqueante": True,
        "articulo_sbs": "Res. SBS 504-2021 Art. 17.1 (Protección de credenciales y llaves de acceso)",
        "mitigacion": "Remover llaves de pasarelas y usar tokens efímeros OAuth2 con firmas asimétricas.",
    },
    "FINTECH-02": {
        "nombre": "Imposición de Certificate Pinning (SSL Pinning)",
        "tipo_hallazgo": "missing_certificate_pinning",
        "prioridad": "P1-Critica",
        "peso": 3.0,
        "es_bloqueante": True,
        "articulo_sbs": "Res. SBS 504-2021 Art. 17.2 & Circular G-140-2009 (Canales de cifrado robusto)",
        "mitigacion": "Configurar Network Security Config con pin-set SHA-256 de claves públicas del banco.",
    },
    "FINTECH-03": {
        "nombre": "Detección de Dispositivo Rooteado y Hooking (Frida/Xposed)",
        "tipo_hallazgo": "lack_of_root_detection",
        "prioridad": "P1-Critica",
        "peso": 2.5,
        "es_bloqueante": True,
        "articulo_sbs": "Res. SBS 504-2021 Art. 17.4 (Control de ejecución en entornos no confiables)",
        "mitigacion": "Implementar verificación multi-capa (verificación de su, ro.debuggable y Play Integrity API).",
    },
    "FINTECH-04": {
        "nombre": "Ofuscación de Bytecode y Nombres (R8/ProGuard)",
        "tipo_hallazgo": "lack_of_obfuscation",
        "prioridad": "P2-Alta",
        "peso": 2.0,
        "es_bloqueante": False,
        "articulo_sbs": "Res. SBS 504-2021 Art. 16 (Medidas de endurecimiento de software aplicativo)",
        "mitigacion": "Habilitar minifyEnabled true en Gradle y reglas de ofuscación de strings.",
    },
    "FINTECH-05": {
        "nombre": "Almacenamiento Local de Datos Sensibles sin Cifrar",
        "tipo_hallazgo": "insecure_storage",
        "prioridad": "P1-Critica",
        "peso": 2.5,
        "es_bloqueante": True,
        "articulo_sbs": "Ley N° 29733 Art. 19 & PCI-DSS v4.0 Req 3.4 (Cifrado de datos financieros en reposo)",
        "mitigacion": "Migrar a EncryptedSharedPreferences y bases SQLite cifradas con SQLCipher.",
    },
}


class EvaluadorReglasFintech:
    """Evalúa hallazgos estáticos con el baremo estricto del sector financiero."""

    @classmethod
    def evaluar_aplicacion(cls, nombre_app: str, hallazgos_detectados: List[str]) -> ResultadoEvaluacionFintech:
        hallazgos_set = set(hallazgos_detectados)

        peso_total = sum(r["peso"] for r in REGLAS_FINTECH_DEF.values())
        peso_perdido = 0.0

        criticas_infringidas = []
        altas_infringidas = []
        violaciones_sbs = []
        recomendaciones = []

        for codigo, regla in REGLAS_FINTECH_DEF.items():
            if regla["tipo_hallazgo"] in hallazgos_set:
                peso_perdido += regla["peso"]
                violaciones_sbs.append(f"[{codigo}] {regla['articulo_sbs']}")
                recomendaciones.append({
                    "regla": codigo,
                    "nombre": regla["nombre"],
                    "prioridad": regla["prioridad"],
                    "accion": regla["mitigacion"],
                })

                if regla["es_bloqueante"]:
                    criticas_infringidas.append(f"{codigo}: {regla['nombre']}")
                else:
                    altas_infringidas.append(f"{codigo}: {regla['nombre']}")

        # Cálculo de puntaje sobre 100%
        peso_obtenido = max(0.0, peso_total - peso_perdido)
        score_pct = round((peso_obtenido / peso_total) * 100.0, 2)

        # Dictamen de pase a producción
        if len(criticas_infringidas) > 0:
            dictamen = "RECHAZADO - INFRACCIÓN DE SEGURIDAD BLOQUEANTE"
            cumple_produccion = False
        elif len(altas_infringidas) > 0:
            dictamen = "APROBADO CONDICIONADO A REMEDIACIÓN A CORTO PLAZO"
            cumple_produccion = True
        else:
            dictamen = "APROBADO SATISFACTORIAMENTE PARA PRODUCCIÓN"
            cumple_produccion = True

        return ResultadoEvaluacionFintech(
            app_nombre=nombre_app,
            cumple_criterio_produccion=cumple_produccion,
            score_cumplimiento_pct=score_pct,
            total_reglas_evaluadas=len(REGLAS_FINTECH_DEF),
            reglas_infringidas_criticas=criticas_infringidas,
            reglas_infringidas_altas=altas_infringidas,
            dictamen_produccion=dictamen,
            violaciones_regulatorias_sbs=violaciones_sbs,
            recomendaciones_priorizadas=recomendaciones,
        )


def demo():
    print("=" * 80)
    print("EVALUACIÓN DE CUMPLIMIENTO REGULATORIO FINTECH (SBS / PCI-DSS / ANZENCORE)")
    print("=" * 80)

    casos_prueba = [
        {
            "nombre": "App Billetera Móvil (Versión Beta Insegura)",
            "hallazgos": ["hardcoded_secret", "missing_certificate_pinning", "insecure_storage", "lack_of_obfuscation"],
        },
        {
            "nombre": "App Banca Móvil Corporativa (Post-Auditoría)",
            "hallazgos": ["lack_of_obfuscation"],
        },
        {
            "nombre": "App Neobanco Fintech Certificado (Cumplimiento Total)",
            "hallazgos": [],
        },
    ]

    for caso in casos_prueba:
        res = EvaluadorReglasFintech.evaluar_aplicacion(caso["nombre"], caso["hallazgos"])
        print(f"\nAplicación: {res.app_nombre}")
        print(f"• Score de Cumplimiento: {res.score_cumplimiento_pct}%")
        print(f"• Dictamen: {res.dictamen_produccion}")
        if res.reglas_infringidas_criticas:
            print(f"• Reglas Críticas Bloqueantes ({len(res.reglas_infringidas_criticas)}):")
            for r in res.reglas_infringidas_criticas:
                print(f"    - {r}")
        if res.violaciones_regulatorias_sbs:
            print(f"• Incumplimientos Normativos Identificados:")
            for v in res.violaciones_regulatorias_sbs[:2]:
                print(f"    * {v}")
    print("\n" + "=" * 80)


if __name__ == "__main__":
    demo()
