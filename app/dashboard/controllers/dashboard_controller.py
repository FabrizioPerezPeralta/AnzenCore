import socket
from datetime import datetime, timedelta, timezone

import requests

from app.dashboard.services.anzen_api_client import AnzenApiClient, extract_quality_metrics
from app.dashboard.services.apk_scan_service import ApkScanService
from app.dashboard.services.dwh_client import DWHClient
from app.dashboard.services.report_export_service import ReportExportService
from app.dashboard.services.vulnerability_scanner import VulnerabilityScanner


class DashboardController:
    def __init__(self, model):
        self.model = model
        self.vulnerability_scanner = VulnerabilityScanner()
        self.apk_scan_service = ApkScanService()
        self.report_export_service = ReportExportService()
        self.anzen_api_client = AnzenApiClient()
        self.dwh_client = DWHClient()

    def get_dwh_executive_kpis(self):
        """Retorna los KPIs analiticos consolidados de la capa Gold del Data Warehouse."""
        return self.dwh_client.get_executive_kpis()

    def get_dwh_monthly_trends(self):
        """Retorna las tendencias historicas mensuales de la capa Gold."""
        return self.dwh_client.get_monthly_trends()

    def get_dwh_top_vectors(self):
        """Retorna la distribucion de vectores de ataque de la capa Gold."""
        return self.dwh_client.get_top_attack_vectors()

    def run_medallion_etl_sync(self):
        """Dispara la sincronizacion del pipeline Medallon (Bronze -> Silver -> Gold)."""
        from app.dwh.etl_pipeline import MedallionETLPipeline
        pipeline = MedallionETLPipeline(supabase_model=self.model)
        return pipeline.run_full_pipeline()

    def login(self, username, password):
        res = self.model.authenticate(username, password)
        return res.data[0] if res.data else None

    def signup(self, username, password):
        username = username.strip()
        if not username or not password:
            return False, "Completa usuario y contrasena."

        try:
            existing = self.model.user_exists(username)
            if existing.data:
                return False, "El usuario ya existe."
            self.model.register(username, password)
            return True, "Registrado. Ingresa ahora."
        except socket.gaierror:
            return False, "No se pudo conectar con Supabase: revisa internet, DNS o la URL del proyecto."
        except Exception as exc:
            if "getaddrinfo failed" in str(exc):
                return False, "No se pudo conectar con Supabase: revisa internet, DNS o la URL del proyecto."
            return False, f"No se pudo crear el usuario: {exc}"

    def update_user_ping(self, user_id):
        return self.model.update_ping(user_id)

    def fetch_online_list(self):
        threshold = (datetime.now(timezone.utc) - timedelta(seconds=30)).isoformat()
        res = self.model.get_online_users(threshold)
        return res.data

    def fetch_all_reports(self, user_id):
        res = self.model.get_vulnerabilities(user_id)
        if res.data:
            from app.dashboard.services.vulnerability_scanner import _enrich
            return [_enrich(row.get("vulnerabilidad", ""), row) for row in res.data]
        return res.data

    def scan_vulnerabilities(self, user_id: str, target=None):
        results = self.vulnerability_scanner.scan(target)
        if results:
            # Filtrar columnas para guardar únicamente campos válidos en la tabla vulnerabilidades
            db_columns = {"user_id", "dispositivo", "vulnerabilidad", "nivel", "descripcion", "fecha"}
            rows_to_save = []
            for row in results:
                clean_row = {k: v for k, v in row.items() if k in db_columns}
                clean_row["user_id"] = user_id
                rows_to_save.append(clean_row)
            try:
                self.model.save_vulnerabilities(rows_to_save)
            except Exception:
                pass  # Si falla el guardado, igual devolvemos los resultados en memoria
        return results

    def fetch_apk_scans(self, user_id):
        res = self.model.get_apk_scans(user_id)
        return res.data

    def fetch_apk_findings(self, scan_id):
        res = self.model.get_apk_findings(scan_id)
        return res.data

    def fetch_apk_artifacts(self, scan_id):
        res = self.model.get_apk_artifacts(scan_id)
        return res.data

    def build_report_export(self, scan, findings, artifacts, export_format, user_id):
        if export_format == "pdf":
            data = self.report_export_service.build_pdf(scan, findings, artifacts)
        else:
            raise ValueError("Formato de exportacion no soportado.")

        file_name = self.report_export_service.build_filename(scan, export_format)
        return file_name, data

    def analizar_repo_github(self, repo_url):
        try:
            data = self.anzen_api_client.analizar_repo_github(repo_url)
        except requests.exceptions.HTTPError as exc:
            try:
                detail = exc.response.json().get("detail", str(exc))
            except ValueError:
                detail = str(exc)
            return False, f"El servicio externo de analisis de calidad respondio con error: {detail}"
        except requests.exceptions.RequestException as exc:
            return False, f"No se pudo contactar el servicio externo de analisis de calidad: {exc}"

        return True, extract_quality_metrics(data)

    def create_apk_scan(self, user_id, uploaded_file):
        is_valid, message = self.apk_scan_service.validate_apk_file(uploaded_file)
        if not is_valid:
            return False, message, None

        try:
            payload, file_bytes = self.apk_scan_service.build_scan_payload(
                user_id,
                uploaded_file,
            )
            created = self.model.create_apk_scan(payload)
            if not created.data:
                return False, "No se pudo registrar el escaneo del APK.", None

            scan_id = created.data[0]["id"]
            self.model.update_apk_scan(
                scan_id,
                {
                    "status": "processing",
                    "started_at": datetime.now(timezone.utc).isoformat(),
                },
            )

            analysis = self.apk_scan_service.analyze(file_bytes)
            self.model.update_apk_scan(
                scan_id,
                self.apk_scan_service.build_scan_update_payload(analysis),
            )

            finding_payloads = self.apk_scan_service.build_finding_payloads(
                scan_id,
                analysis.findings,
            )
            artifact_payloads = self.apk_scan_service.build_artifact_payloads(
                scan_id,
                analysis.artifacts,
            )
            self.model.create_apk_findings(finding_payloads)
            self.model.create_apk_artifacts(artifact_payloads)

            if analysis.status == "failed":
                return False, analysis.summary, scan_id
            return True, analysis.summary, scan_id
        except Exception as exc:
            message = str(exc)
            if "row-level security" in message.lower():
                return (
                    False,
                    "Supabase bloqueo el registro por RLS. Revisa las politicas de permisos en el SQL Editor de Supabase.",
                    None
                )
            return False, f"No se pudo analizar el APK: {exc}", None

    def fetch_global_findings(self, user_id):
        # 1. Obtener vulnerabilidades del Agente
        agent_reports = self.fetch_all_reports(user_id) or []
        global_findings = []
        for r in agent_reports:
            global_findings.append({
                "source": "Agente",
                "title": r.get("vulnerabilidad", "Desconocida") or r.get("title", ""),
                "severity": str(r.get("nivel", "") or r.get("severity", "")).lower(),
                "date": r.get("fecha", "") or r.get("created_at", ""),
                "target": r.get("package_name", "Dispositivo"),
                "finding_type": r.get("vulnerabilidad", "General")
            })
            
        # 2. Obtener hallazgos de los APKs
        apk_scans = self.fetch_apk_scans(user_id) or []
        for scan in apk_scans:
            scan_id = scan.get("id")
            findings = self.fetch_apk_findings(scan_id) or []
            for f in findings:
                global_findings.append({
                    "source": "APK",
                    "title": f.get("title", "Hallazgo"),
                    "severity": str(f.get("severity", "info")).lower(),
                    "date": scan.get("created_at", ""),
                    "target": scan.get("filename", "APK"),
                    "finding_type": f.get("finding_type", "General")
                })
                
        return global_findings

    def fetch_global_financial_metrics(self, global_findings):
        from app.dashboard.services.simulacion_escenarios import simular_escenarios_apk
        from app.dashboard.services.clasificador_owasp_cvss import clasificar_hallazgo

        # Ejecutamos la simulación Monte Carlo adaptada al perfil específico de este APK
        resultados_mc = simular_escenarios_apk(global_findings, iteraciones=1000)
        esperado_total = resultados_mc["escenarios_ale_pen"]["p50_esperado"]

        rosi_data = []
        total_cvss_weight = 0.0
        findings_with_clasif = []

        for f in global_findings:
            f_type = f.get("finding_type", "general")
            clasif = clasificar_hallazgo(f_type)
            sev = str(f.get("severity", clasif.severidad_cualitativa)).lower()

            if any(k in sev for k in ["crit", "crítica"]):
                cvss_score = max(clasif.cvss_base_score, 8.5)
                horas_dev = 28.0
            elif any(k in sev for k in ["alt", "high", "alta"]):
                cvss_score = max(clasif.cvss_base_score, 7.0)
                horas_dev = 18.0
            elif any(k in sev for k in ["med", "media"]):
                cvss_score = max(clasif.cvss_base_score, 4.5)
                horas_dev = 10.0
            else:
                cvss_score = max(clasif.cvss_base_score, 2.0)
                horas_dev = 5.0

            total_cvss_weight += cvss_score
            findings_with_clasif.append((f, clasif, cvss_score, horas_dev))

        tarifa_dev_pen = 95.0  # Tarifa hora estándar en TI / Ciberseguridad Perú

        for f, clasif, cvss_score, horas_dev in findings_with_clasif:
            costo_remediacion = round(horas_dev * tarifa_dev_pen, 2)
            peso_proporcional = (cvss_score / total_cvss_weight) if total_cvss_weight > 0 else 0.0

            # La pérdida anual evitada para este hallazgo
            ale_asignado = esperado_total * peso_proporcional
            efectividad = 0.92  # 92% de efectividad de remediación estándar
            ale_mitigado = round(ale_asignado * efectividad, 2)

            if costo_remediacion > 0:
                soles_salvados = round(ale_mitigado / costo_remediacion, 2)
                rosi_porcentaje = round(((ale_mitigado - costo_remediacion) / costo_remediacion) * 100, 1)
            else:
                soles_salvados = 0.0
                rosi_porcentaje = 0.0

            f_copy = dict(f)
            f_copy["costo_remediacion"] = costo_remediacion
            f_copy["perdida_evitada"] = ale_mitigado
            f_copy["rosi_porcentaje"] = rosi_porcentaje
            f_copy["soles_salvados"] = soles_salvados
            f_copy["cvss_score"] = round(cvss_score, 1)
            f_copy["masvs_control"] = clasif.masvs_v2_control
            f_copy["cwe_id"] = clasif.cwe_id
            rosi_data.append(f_copy)

        return resultados_mc, sorted(rosi_data, key=lambda x: x["perdida_evitada"], reverse=True)
