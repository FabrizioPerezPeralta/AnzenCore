"""
Motor Cuantitativo del Modelo FAIR (Factor Analysis of Information Risk) y ALE para AnzenCore.

Desglosa las pérdidas cibernéticas en 6 componentes fundamentales en Nuevos Soles (PEN) y USD:
1. Respuesta a Incidentes (Forense + Legal + Notificación)
2. Fraude Transaccional Directo
3. Multas Regulatorias (SBS y ANPDP Ley 29733)
4. Caída del Servicio e Indisponibilidad
5. Pérdida de Clientes (Churn y Re-adquisición)
6. Daño Reputacional y Gestión de Crisis
"""

from dataclasses import dataclass
from typing import Dict, Any, Tuple


@dataclass
class DesglosePerdidaEvento:
    respuesta_incidentes_pen: float
    fraude_directo_pen: float
    multas_regulatorias_pen: float
    caida_servicio_pen: float
    perdida_clientes_pen: float
    reputacion_pen: float
    sle_total_pen: float
    sle_total_usd: float


@dataclass
class ResultadoImpactoFinanciero:
    codigo_vulnerabilidad: str
    nombre_vulnerabilidad: str
    aro_probabilidad_anual: float  # Tasa anualizada (0.01 a 1.0)
    desglose_perdidas: DesglosePerdidaEvento
    ale_sin_remediar_pen: float
    costo_remediacion_pen: float
    efectividad_mitigacion_pct: float  # e.g., 90% de reducción de riesgo
    ale_residual_con_parche_pen: float
    perdida_anual_evitada_pen: float
    rosi_pct: float
    soles_salvados_por_sol_invertido: float


class ModeloFinancieroFAIR:
    TIPO_CAMBIO_USD_PEN = 3.75
    VALOR_UIT_2026_PEN = 5350.0

    @classmethod
    def calcular_sle_componentes(
        cls,
        tipo_vulnerabilidad: str,
        modo: str = "probable",  # 'minimo', 'probable', 'maximo'
    ) -> DesglosePerdidaEvento:
        """Calcula el Single Loss Expectancy (SLE) desglosado según la severidad y el tipo de vulnerabilidad."""

        factores_modo = {
            "minimo": 0.5,
            "probable": 1.0,
            "maximo": 2.2,
        }
        factor = factores_modo.get(modo, 1.0)

        # 1. Parámetros base según vulnerabilidad
        if tipo_vulnerabilidad == "hardcoded_secret":
            # Caso crítico: compromiso de llaves de API o cloud
            horas_forense = 120 * factor
            tarifa_forense = 550
            costo_legal = 30000 * factor
            l_respuesta = (horas_forense * tarifa_forense) + costo_legal

            cuentas_afectadas = 300 * factor
            fraude_por_cuenta = 2400 * factor
            l_fraude = cuentas_afectadas * fraude_por_cuenta

            multa_uit = 75 if modo == "maximo" else (35 if modo == "probable" else 15)
            l_multas = multa_uit * cls.VALOR_UIT_2026_PEN

            horas_downtime = 8 * factor
            lucro_hora = 12500
            l_caida = horas_downtime * lucro_hora

            clientes_perdidos = 850 * factor
            cac_reemplazo = 85
            l_clientes = clientes_perdidos * cac_reemplazo

            l_reputacion = 60000 * factor

        elif tipo_vulnerabilidad == "missing_certificate_pinning":
            # Caso alto: intercepción MitM
            l_respuesta = ((80 * factor) * 550) + (18000 * factor)
            l_fraude = (120 * factor) * (1800 * factor)
            multa_uit = 45 if modo == "maximo" else (20 if modo == "probable" else 10)
            l_multas = multa_uit * cls.VALOR_UIT_2026_PEN
            l_caida = (4 * factor) * 12500
            l_clientes = (400 * factor) * 85
            l_reputacion = 35000 * factor

        elif tipo_vulnerabilidad == "insecure_storage":
            # Caso alto: fuga de datos locales
            l_respuesta = ((50 * factor) * 550) + (12000 * factor)
            l_fraude = (60 * factor) * (1200 * factor)
            multa_uit = 50 if modo == "maximo" else (25 if modo == "probable" else 10)
            l_multas = multa_uit * cls.VALOR_UIT_2026_PEN
            l_caida = 0.0  # Rara vez causa downtime directo
            l_clientes = (300 * factor) * 85
            l_reputacion = 25000 * factor

        elif tipo_vulnerabilidad == "lack_of_root_detection":
            # Caso medio: entorno comprometido
            l_respuesta = ((30 * factor) * 500) + (8000 * factor)
            l_fraude = (40 * factor) * (1500 * factor)
            multa_uit = 20 if modo == "maximo" else (10 if modo == "probable" else 5)
            l_multas = multa_uit * cls.VALOR_UIT_2026_PEN
            l_caida = 0.0
            l_clientes = (150 * factor) * 85
            l_reputacion = 15000 * factor

        else:
            # Caso estándar / vulnerabilidad menor (ej. falta de ofuscación)
            l_respuesta = ((15 * factor) * 450) + (4000 * factor)
            l_fraude = (10 * factor) * (800 * factor)
            multa_uit = 10 if modo == "maximo" else (5 if modo == "probable" else 2)
            l_multas = multa_uit * cls.VALOR_UIT_2026_PEN
            l_caida = 0.0
            l_clientes = (50 * factor) * 85
            l_reputacion = 8000 * factor

        total_pen = round(l_respuesta + l_fraude + l_multas + l_caida + l_clientes + l_reputacion, 2)
        total_usd = round(total_pen / cls.TIPO_CAMBIO_USD_PEN, 2)

        return DesglosePerdidaEvento(
            respuesta_incidentes_pen=round(l_respuesta, 2),
            fraude_directo_pen=round(l_fraude, 2),
            multas_regulatorias_pen=round(l_multas, 2),
            caida_servicio_pen=round(l_caida, 2),
            perdida_clientes_pen=round(l_clientes, 2),
            reputacion_pen=round(l_reputacion, 2),
            sle_total_pen=total_pen,
            sle_total_usd=total_usd,
        )

    @classmethod
    def evaluar_impacto_completo(
        cls,
        codigo_regla: str,
        nombre: str,
        tipo_vulnerabilidad: str,
        aro: float,  # Probabilidad de explotación anual (ej. 0.35 = 35%)
        horas_desarrollo_parche: float = 30.0,
        tarifa_desarrollador_pen: float = 95.0,
        efectividad_parche_pct: float = 90.0,
    ) -> ResultadoImpactoFinanciero:
        desglose = cls.calcular_sle_componentes(tipo_vulnerabilidad, modo="probable")
        sle = desglose.sle_total_pen

        # ALE sin mitigar
        ale_base = round(sle * aro, 2)

        # Costo de parcheo
        costo_remediacion = round(horas_desarrollo_parche * tarifa_desarrollador_pen, 2)

        # ALE residual post-parche
        factor_mitigacion = efectividad_parche_pct / 100.0
        ale_residual = round(ale_base * (1.0 - factor_mitigacion), 2)

        # Pérdida Anual Evitada (Delta ALE)
        delta_ale = round(ale_base - ale_residual, 2)

        # ROSI y Ratio de eficiencia
        if costo_remediacion > 0:
            rosi = round(((delta_ale - costo_remediacion) / costo_remediacion) * 100.0, 2)
            ratio_eficiencia = round(delta_ale / costo_remediacion, 2)
        else:
            rosi = 0.0
            ratio_eficiencia = 0.0

        return ResultadoImpactoFinanciero(
            codigo_vulnerabilidad=codigo_regla,
            nombre_vulnerabilidad=nombre,
            aro_probabilidad_anual=aro,
            desglose_perdidas=desglose,
            ale_sin_remediar_pen=ale_base,
            costo_remediacion_pen=costo_remediacion,
            efectividad_mitigacion_pct=efectividad_parche_pct,
            ale_residual_con_parche_pen=ale_residual,
            perdida_anual_evitada_pen=delta_ale,
            rosi_pct=rosi,
            soles_salvados_por_sol_invertido=ratio_eficiencia,
        )


if __name__ == "__main__":
    print("=== MODELO FAIR: EVALUACIÓN DE PÉRDIDAS ANUALES ESPERADAS (PEN) ===")
    vulnerabilidades_test = [
        ("FINTECH-01", "Credenciales Hardcodeadas en APK", "hardcoded_secret", 0.40, 24.0),
        ("FINTECH-02", "Falta de Certificate Pinning", "missing_certificate_pinning", 0.35, 16.0),
        ("FINTECH-05", "Almacenamiento Local en Texto Claro", "insecure_storage", 0.30, 20.0),
        ("FINTECH-03", "Ausencia de Detección de Root", "lack_of_root_detection", 0.25, 18.0),
        ("FINTECH-04", "Falta de Ofuscación de Bytecode", "lack_of_obfuscation", 0.50, 10.0),
    ]

    for cod, nom, tipo, aro, horas in vulnerabilidades_test:
        res = ModeloFinancieroFAIR.evaluar_impacto_completo(cod, nom, tipo, aro, horas_desarrollo_parche=horas)
        print(f"\n[!] {res.codigo_vulnerabilidad}: {res.nombre_vulnerabilidad}")
        print(f"    • SLE (Pérdida por Evento): S/. {res.desglose_perdidas.sle_total_pen:,.2f} ($ {res.desglose_perdidas.sle_total_usd:,.2f} USD)")
        print(f"    • ARO (Prob. Anual): {res.aro_probabilidad_anual * 100:.1f}%")
        print(f"    • ALE Sin Parche: S/. {res.ale_sin_remediar_pen:,.2f}")
        print(f"    • Costo de Remediación: S/. {res.costo_remediacion_pen:,.2f}")
        print(f"    * Perdida Evitada (Delta-ALE): S/. {res.perdida_anual_evitada_pen:,.2f}")
        print(f"    • ROSI: {res.rosi_pct:,.2f}% | Retorno: S/. {res.soles_salvados_por_sol_invertido:.2f} salvados por cada S/. 1.00 invertido")
