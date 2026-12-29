"""
Calculadora de Retorno de Inversión en Seguridad (ROSI - Return on Security Investment)
y Priorización por Eficiencia de Capital para AnzenCore.

Permite a los comités técnicos y gerenciales priorizar la remediación de vulnerabilidades
en función de la 'Pérdida Anual Evitada por cada Sol Invertido' (Delta-ALE / Costo_Remediación).
"""

from typing import List, Dict, Any
import os, sys; sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..")))
from app.dashboard.services.modelo_financiero_fair import ModeloFinancieroFAIR, ResultadoImpactoFinanciero


class CalculadoraROSI:
    @classmethod
    def priorizar_remediaciones(
        cls, lista_hallazgos: List[Dict[str, Any]]
    ) -> List[ResultadoImpactoFinanciero]:
        resultados = []

        for h in lista_hallazgos:
            codigo = h.get("codigo", "VULN-GEN")
            nombre = h.get("nombre", "Vulnerabilidad Móvil")
            tipo = h.get("tipo", "hardcoded_secret")
            aro = h.get("aro", 0.30)
            horas = h.get("horas_parche", 20.0)

            res = ModeloFinancieroFAIR.evaluar_impacto_completo(
                codigo_regla=codigo,
                nombre=nombre,
                tipo_vulnerabilidad=tipo,
                aro=aro,
                horas_desarrollo_parche=horas,
            )
            resultados.append(res)

        # Ordenar descendentemente por Soles Salvados por Sol Invertido (eficiencia financiera)
        resultados.sort(key=lambda x: x.soles_salvados_por_sol_invertido, reverse=True)
        return resultados

    @classmethod
    def imprimir_panel_priorizacion(cls, ordenados: List[ResultadoImpactoFinanciero]):
        print("=" * 115)
        print(f"{'PANEL DE DECISIONES: PRIORIZACIÓN FINANCIERA DE MITIGACIÓN (ROSI)':^115}")
        print("=" * 115)
        encabezado = (
            f"{'Rango':<6} | {'Código':<12} | {'Vulnerabilidad':<32} | "
            f"{'Costo Parche':<13} | {'Pérdida Evitada':<16} | {'ROSI (%)':<10} | {'Soles Salvados / S/.'}"
        )
        print(encabezado)
        print("-" * 115)

        total_costo = 0.0
        total_evitado = 0.0

        for idx, item in enumerate(ordenados, start=1):
            total_costo += item.costo_remediacion_pen
            total_evitado += item.perdida_anual_evitada_pen

            print(
                f"#{idx:<5} | "
                f"{item.codigo_vulnerabilidad:<12} | "
                f"{item.nombre_vulnerabilidad[:30]:<32} | "
                f"S/. {item.costo_remediacion_pen:>9,.2f} | "
                f"S/. {item.perdida_anual_evitada_pen:>12,.2f} | "
                f"{item.rosi_pct:>8,.1f}% | "
                f"S/. {item.soles_salvados_por_sol_invertido:>6.2f} por S/. 1.00"
            )

        print("-" * 115)
        rosi_global = ((total_evitado - total_costo) / total_costo) * 100.0 if total_costo > 0 else 0.0
        ratio_global = total_evitado / total_costo if total_costo > 0 else 0.0
        print(
            f"{'TOTAL CONSOLIDADO':<54} | "
            f"S/. {total_costo:>9,.2f} | "
            f"S/. {total_evitado:>12,.2f} | "
            f"{rosi_global:>8,.1f}% | "
            f"S/. {ratio_global:>6.2f} por S/. 1.00"
        )
        print("=" * 115)


def demo():
    hallazgos_ejemplo = [
        {
            "codigo": "FINTECH-01",
            "nombre": "Credenciales y Llaves API Hardcodeadas",
            "tipo": "hardcoded_secret",
            "aro": 0.40,
            "horas_parche": 24.0,
        },
        {
            "codigo": "FINTECH-02",
            "nombre": "Falta de Certificate Pinning (SSL Pinning)",
            "tipo": "missing_certificate_pinning",
            "aro": 0.35,
            "horas_parche": 16.0,
        },
        {
            "codigo": "FINTECH-03",
            "nombre": "Ausencia de Detección de Root y Hooking",
            "tipo": "lack_of_root_detection",
            "aro": 0.25,
            "horas_parche": 18.0,
        },
        {
            "codigo": "FINTECH-04",
            "nombre": "Falta de Ofuscación de Bytecode R8",
            "tipo": "lack_of_obfuscation",
            "aro": 0.50,
            "horas_parche": 10.0,
        },
        {
            "codigo": "FINTECH-05",
            "nombre": "Almacenamiento Local sin Cifrar",
            "tipo": "insecure_storage",
            "aro": 0.30,
            "horas_parche": 20.0,
        },
    ]

    ordenados = CalculadoraROSI.priorizar_remediaciones(hallazgos_ejemplo)
    CalculadoraROSI.imprimir_panel_priorizacion(ordenados)


if __name__ == "__main__":
    demo()
