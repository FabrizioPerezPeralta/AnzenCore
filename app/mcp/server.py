"""
Servidor MCP (Model Context Protocol) oficial de AnzenCore.

Implementa JSON-RPC 2.0 sobre stdio (especificación MCP 2024-11-05) para ser consumido
directamente desde cualquier cliente MCP (Claude Desktop, Cursor, VS Code, Antigravity
o MCP Inspector) y consultar los datos de la aplicación mediante lenguaje natural (RAG)
y herramientas estructuradas.

Ejecución desde cliente MCP:
    python -m app.mcp.server
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, Dict, List, Optional

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from app.dashboard.services.iac_cost_service import IaCCostService
from app.dashboard.services.mapeador_ods import calcular_indicador_ods_sector
from app.dashboard.services.rag_assistant_service import RagAssistantService
from app.dashboard.services.reportes_tiempo_service import ReportesTiempoService


PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {
    "name": "anzencore-mcp",
    "version": "1.0.0",
}


class AnzenCoreMCPServer:
    """Servidor MCP con herramientas RAG, BI temporal, métricas, FinOps y ODS."""

    def __init__(self, rag_service: Optional[RagAssistantService] = None):
        self.rag_service = rag_service or RagAssistantService()

    def list_tools(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": "consultar_rag",
                "description": (
                    "Consulta en lenguaje natural (RAG) los datos de AnzenCore: auditorías, "
                    "hallazgos, riesgo FAIR/Monte Carlo, ROSI, cumplimiento SBS 504-2021, ODS y costos IaC."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "pregunta": {
                            "type": "string",
                            "description": "Pregunta en lenguaje natural sobre los datos de AnzenCore.",
                        },
                        "top_k": {
                            "type": "integer",
                            "description": "Número de documentos de evidencia RAG a recuperar (por defecto 5).",
                            "default": 5,
                        },
                    },
                    "required": ["pregunta"],
                },
            },
            {
                "name": "consultar_reportes_temporales",
                "description": (
                    "Obtiene los 7 reportes BI y KPIs filtrados por dimensión de tiempo "
                    "(Año, Mes, Día), sector y aplicación."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "anio": {"type": "string", "description": "Año (2024, 2025, 2026 o 'Todos').", "default": "Todos"},
                        "mes": {"type": "string", "description": "Mes (1-12, '01 - Enero' o 'Todos').", "default": "Todos"},
                        "dia": {"type": "string", "description": "Día del mes (1-31 o 'Todos').", "default": "Todos"},
                        "sector": {"type": "string", "description": "Fintech, Salud, Educacion o 'Todos'.", "default": "Todos"},
                        "aplicacion": {"type": "string", "description": "Nombre del archivo o 'Todas'.", "default": "Todas"},
                    },
                },
            },
            {
                "name": "consultar_metricas_seguridad",
                "description": (
                    "Devuelve métricas avanzadas de postura de seguridad: Security Score (0-100), "
                    "calificación (A+-F), CVSS promedio/máximo, Índice de Riesgo Ponderado (WRI) y tasas SBS/MASVS."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "anio": {"type": "string", "description": "Filtro opcional de año.", "default": "Todos"},
                        "sector": {"type": "string", "description": "Filtro opcional de sector.", "default": "Todos"},
                    },
                },
            },
            {
                "name": "consultar_costos_iac",
                "description": "Obtiene el reporte FinOps de costos Cloud IaC (Terraform/OpenTofu + Infracost) en USD y PEN.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "ambiente": {
                            "type": "string",
                            "enum": ["prod", "staging", "dev", "todos"],
                            "description": "Ambiente a consultar (prod, staging, dev o todos).",
                            "default": "prod",
                        },
                    },
                },
            },
            {
                "name": "consultar_cumplimiento_ods",
                "description": "Consulta la tabla map_categoria_ods y el indicador '% Apps que cumplen MASVS L1' por sector.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "sector": {
                            "type": "string",
                            "enum": ["Fintech", "Salud", "Educacion"],
                            "default": "Fintech",
                        },
                    },
                },
            },
            {
                "name": "generar_reporte_pdf",
                "description": (
                    "Genera un reporte PDF ejecutivo a partir de una consulta en lenguaje natural "
                    "(ej. 'Dame un reporte de 5 APKs' o 'Estadísticas del último mes') y devuelve la ruta del archivo generado."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "pregunta": {
                            "type": "string",
                            "description": "Consulta indicando qué APKs, estadísticas o período exportar a PDF.",
                        },
                        "ruta_salida": {
                            "type": "string",
                            "description": "Ruta opcional donde guardar el PDF (por defecto en data/exports/).",
                        },
                    },
                    "required": ["pregunta"],
                },
            },
            {
                "name": "consultar_reporte_apks",
                "description": (
                    "Obtiene un reporte individual y comparativo de N APKs (o todas) ordenados por recientes, "
                    "mayor_riesgo, mas_seguras, mayor_rosi o mas_hallazgos, con filtros opcionales de sector, año y SBS."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "limite": {"type": "integer", "description": "Cantidad exacta de APKs (ej. 5 o 50 para todas).", "default": 5},
                        "orden": {
                            "type": "string",
                            "enum": ["recientes", "antiguas", "mayor_riesgo", "mas_seguras", "mayor_rosi", "mas_hallazgos"],
                            "default": "recientes",
                        },
                        "anio": {"type": "string", "default": "Todos"},
                        "sector": {"type": "string", "default": "Todos"},
                        "estado_sbs": {"type": "string", "enum": ["bloqueado", "aprobado"]},
                    },
                },
            },
            {
                "name": "comparar_apks",
                "description": (
                    "Compara en profundidad dos versiones o aplicaciones APK (Security Score, SBS 504-2021, "
                    "OWASP MASVS L1, ALE FAIR, hallazgos solucionados, persistentes y nuevas regresiones)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "apk_base": {"type": "string", "description": "Nombre o fragmento de la APK base/anterior."},
                        "apk_nueva": {"type": "string", "description": "Nombre o fragmento de la APK nueva/actualizada."},
                    },
                    "required": ["apk_base", "apk_nueva"],
                },
            },
            {
                "name": "consultar_estadisticas_sql",
                "description": (
                    "Ejecuta consultas SQL directas de agregación (GROUP BY sector, anio, severidad, masvs, cwe, "
                    "tipo, regla_sbs, dictamen_sbs, origen_datos) y estadísticas globales sobre la BD analítica."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "agrupar_por": {
                            "type": "string",
                            "enum": ["sector", "anio", "severidad", "masvs", "cwe", "tipo", "regla_sbs", "dictamen_sbs", "origen_datos"],
                            "default": "sector",
                        },
                        "anio": {"type": "integer"},
                        "sector": {"type": "string"},
                    },
                },
            },
            {
                "name": "optimizar_presupuesto_remediacion",
                "description": (
                    "Calcula el subconjunto óptimo de vulnerabilidades a remediar dado un presupuesto en Soles (PEN) "
                    "y/o un límite de horas de ingeniería DevSecOps."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "presupuesto_pen": {"type": "number"},
                        "max_horas": {"type": "number"},
                        "sector": {"type": "string"},
                        "severidad": {"type": "string"},
                    },
                },
            },
        ]

    def list_resources(self) -> List[Dict[str, Any]]:
        return [
            {
                "uri": "anzencore://kpis/resumen",
                "name": "KPIs Ejecutivos y Postura de Seguridad",
                "description": "Resumen consolidado de métricas de seguridad, FAIR, ROSI, SBS y MASVS.",
                "mimeType": "application/json",
            },
            {
                "uri": "anzencore://reportes/catalogo",
                "name": "Catálogo de Reportes Temporales BI (7 Reportes)",
                "description": "Fichas de los 7 reportes BI filtrables por Año, Mes y Día.",
                "mimeType": "application/json",
            },
            {
                "uri": "anzencore://finops/costos-iac",
                "name": "Reporte FinOps de Costos Cloud IaC",
                "description": "Desglose consolidado de costos en dev, staging y prod (USD y PEN).",
                "mimeType": "application/json",
            },
            {
                "uri": "anzencore://rag/qdrant-status",
                "name": "Estado Base de Datos Vectorial Qdrant Local",
                "description": "Telemetría de almacenamiento local, colección y puntos vectoriales en Qdrant Local.",
                "mimeType": "application/json",
            },
        ]

    def read_resource(self, uri: str) -> Dict[str, Any]:
        if uri == "anzencore://kpis/resumen":
            paquete = ReportesTiempoService.generar_paquete_6_reportes()
            payload = paquete["kpis_periodo"]
        elif uri == "anzencore://reportes/catalogo":
            payload = ReportesTiempoService.obtener_catalogo_6_reportes_oficiales()
        elif uri == "anzencore://finops/costos-iac":
            payload = IaCCostService.consolidar_todos_los_ambientes()
        elif uri == "anzencore://rag/qdrant-status":
            payload = dict(self.rag_service.get_vector_store_status())
            payload["hybrid_sources"] = self.rag_service.get_hybrid_sources_status()
        else:
            raise ValueError(f"Recurso MCP no encontrado: {uri}")

        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": json.dumps(payload, ensure_ascii=False, indent=2),
                }
            ]
        }

    def call_tool(self, name: str, arguments: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        args = arguments or {}

        if name == "consultar_rag":
            pregunta = str(args.get("pregunta", "")).strip()
            top_k = int(args.get("top_k", 5))
            result = self.rag_service.answer(pregunta, top_k=top_k)
        elif name == "consultar_reportes_temporales":
            paquete = ReportesTiempoService.generar_paquete_6_reportes(
                anio=args.get("anio", "Todos"),
                mes=args.get("mes", "Todos"),
                dia=args.get("dia", "Todos"),
                sector=args.get("sector", "Todos"),
                aplicacion=args.get("aplicacion", "Todas"),
            )
            result = {
                "filtros_aplicados": paquete["filtros_aplicados"],
                "kpis_periodo": paquete["kpis_periodo"],
                "reportes": paquete["reportes"],
            }
        elif name == "consultar_metricas_seguridad":
            paquete = ReportesTiempoService.generar_paquete_6_reportes(
                anio=args.get("anio", "Todos"),
                sector=args.get("sector", "Todos"),
            )
            result = {
                "filtros": paquete["filtros_aplicados"],
                "kpis_seguridad": paquete["kpis_periodo"],
            }
        elif name == "consultar_costos_iac":
            amb = str(args.get("ambiente", "prod")).lower()
            if amb == "todos":
                result = IaCCostService.consolidar_todos_los_ambientes()
            else:
                result = IaCCostService.calcular_reporte_costos(amb)
        elif name == "consultar_cumplimiento_ods":
            sec = str(args.get("sector", "Fintech"))
            paquete = ReportesTiempoService.generar_paquete_6_reportes(sector=sec)
            result = calcular_indicador_ods_sector(
                current_findings=paquete["hechos_hallazgos_filtrados"],
                sector=sec,
            )
        elif name == "generar_reporte_pdf":
            pregunta = str(args.get("pregunta", "")).strip()
            res_pdf = self.rag_service.answer_with_pdf(pregunta)
            pdf_bytes = res_pdf.get("pdf_bytes")
            if not pdf_bytes:
                raise ValueError("No se pudo generar el PDF para la consulta indicada.")
            filename = res_pdf.get("pdf_filename") or "anzencore_reporte.pdf"
            out_path = str(args.get("ruta_salida") or os.path.join(_PROJECT_ROOT, "data", "exports", filename))
            os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
            with open(out_path, "wb") as fh:
                fh.write(pdf_bytes)
            result = {
                "estado": "ok",
                "archivo_pdf": os.path.abspath(out_path),
                "nombre_archivo": os.path.basename(out_path),
                "tamano_bytes": len(pdf_bytes),
                "periodo_etiqueta": res_pdf.get("periodo_etiqueta"),
                "metricas_clave": res_pdf.get("metricas_clave"),
                "resumen": res_pdf.get("respuesta"),
            }
        elif name in ("consultar_reporte_apks", "comparar_apks", "consultar_estadisticas_sql", "optimizar_presupuesto_remediacion"):
            result = self.rag_service._execute_agent_tool(name, args)
        else:
            raise ValueError(f"Herramienta MCP desconocida: {name}")

        return {
            "content": [
                {
                    "type": "text",
                    "text": json.dumps(result, ensure_ascii=False, indent=2),
                }
            ],
            "isError": False,
        }

    def handle_request(self, request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Procesa un mensaje JSON-RPC 2.0 MCP y devuelve la respuesta correspondiente."""
        req_id = request.get("id")
        method = request.get("method", "")
        params = request.get("params") or {}

        # Notificaciones JSON-RPC (sin id) no requieren respuesta
        if method == "notifications/initialized" or (req_id is None and method.startswith("notifications/")):
            return None

        try:
            if method == "initialize":
                result = {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": SERVER_INFO,
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": self.list_tools()}
            elif method == "tools/call":
                result = self.call_tool(params.get("name", ""), params.get("arguments"))
            elif method == "resources/list":
                result = {"resources": self.list_resources()}
            elif method == "resources/read":
                result = self.read_resource(params.get("uri", ""))
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Método no soportado: {method}"},
                }

            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except ValueError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": str(exc)},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32603, "message": f"Error interno MCP: {exc}"},
            }

    def serve_stdio(self) -> None:
        """Bucle principal MCP sobre stdin/stdout (un objeto JSON-RPC por línea)."""
        for line in sys.stdin:
            raw = line.strip()
            if not raw:
                continue
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError as exc:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"JSON inválido: {exc}"},
                }
                sys.stdout.write(json.dumps(err_resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()
                continue

            response = self.handle_request(msg)
            if response is not None:
                sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
                sys.stdout.flush()


def main() -> None:
    server = AnzenCoreMCPServer()
    server.serve_stdio()


if __name__ == "__main__":
    main()
