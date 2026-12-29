import html
from datetime import datetime
from io import BytesIO

from app.common.severity import SEVERITY_COLORS, SEVERITY_RANK_DESC, severity_color
from app.dashboard.config.kb import APK_ARTIFACT_KB, APK_FINDING_KB


def safe_str(val, default="N/A", escape=True, newline_to_br=False):
    if val is None:
        return default
    s = str(val).strip()
    if not s:
        return default
    if escape:
        s = html.escape(s)
    if newline_to_br:
        s = s.replace("\n", "<br/>")
    return s


class ReportExportService:
    def build_filename(self, scan, extension):
        scan_id = str(scan.get("id", "scan"))[:8]
        base_name = scan.get("file_name", "apk_scan").replace(".apk", "")
        safe_name = "".join(
            char if char.isalnum() or char in ("-", "_") else "_"
            for char in base_name
        )
        return f"anzencore_{safe_name}_{scan_id}.{extension}"

    def build_export_log(self, scan, user_id, export_format, file_name):
        return {
            "scan_id": scan["id"],
            "user_id": user_id,
            "export_format": export_format,
            "file_name": file_name,
        }

    def build_pdf(self, scan, findings, artifacts):
        from reportlab.lib.pagesizes import letter
        from reportlab.lib import colors
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether, HRFlowable
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.enums import TA_LEFT

        buffer = BytesIO()
        
        # Tamaño de página y márgenes
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            rightMargin=54,
            leftMargin=54,
            topMargin=54,
            bottomMargin=60
        )
        
        styles = getSampleStyleSheet()
        
        # Estilos tipográficos personalizados
        title_style = ParagraphStyle(
            "ReportTitle",
            parent=styles["Title"],
            fontName="Helvetica-Bold",
            fontSize=22,
            textColor=colors.HexColor("#0284c7"),
            alignment=TA_LEFT,
            spaceAfter=15
        )
        
        subtitle_style = ParagraphStyle(
            "ReportSubtitle",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=10,
            textColor=colors.HexColor("#64748b"),
            spaceAfter=20
        )
        
        h1_style = ParagraphStyle(
            "SectionH1",
            parent=styles["Heading1"],
            fontName="Helvetica-Bold",
            fontSize=14,
            textColor=colors.HexColor("#0f172a"),
            spaceBefore=15,
            spaceAfter=10
        )

        h2_style = ParagraphStyle(
            "SectionH2",
            parent=styles["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=11,
            textColor=colors.HexColor("#0284c7"),
            spaceBefore=10,
            spaceAfter=5
        )

        body_style = ParagraphStyle(
            "BodyTextCustom",
            parent=styles["BodyText"],
            fontName="Helvetica",
            fontSize=9,
            textColor=colors.HexColor("#334155"),
            leading=13,
            spaceAfter=8
        )
        
        bold_style = ParagraphStyle(
            "BoldTextCustom",
            parent=body_style,
            fontName="Helvetica-Bold"
        )

        code_style = ParagraphStyle(
            "MonospaceCode",
            parent=styles["Normal"],
            fontName="Courier",
            fontSize=8,
            textColor=colors.HexColor("#0f172a"),
            leading=10,
            spaceAfter=10
        )
        
        story = []
        
        # 1. Cabecera principal
        story.append(Paragraph("AnzenCore", title_style))
        story.append(Paragraph("Reporte de Auditoría de Seguridad de Aplicación Móvil", subtitle_style))
        story.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor("#0284c7"), spaceBefore=0, spaceAfter=20))
        
        # 2. Resumen General (Metadata del análisis)
        story.append(Paragraph("Resumen del Escaneo", h1_style))
        
        file_size = scan.get("file_size_bytes")
        if file_size is None:
            file_size = 0
        file_size_mb = file_size / (1024 * 1024)
        
        meta_data = [
            [Paragraph("<b>Aplicación:</b>", body_style), Paragraph(safe_str(scan.get("app_name"), "N/A"), body_style)],
            [Paragraph("<b>Paquete:</b>", body_style), Paragraph(safe_str(scan.get("package_name"), "N/A"), body_style)],
            [Paragraph("<b>Versión:</b>", body_style), Paragraph(f"{safe_str(scan.get('version_name'), 'N/A')} (Código: {safe_str(scan.get('version_code'), 'N/A')})", body_style)],
            [Paragraph("<b>Nombre de archivo:</b>", body_style), Paragraph(safe_str(scan.get("file_name"), "N/A"), body_style)],
            [Paragraph("<b>Tamaño de archivo:</b>", body_style), Paragraph(f"{file_size_mb:.2f} MB", body_style)],
            [Paragraph("<b>Hash SHA-256:</b>", body_style), Paragraph(safe_str(scan.get("file_hash_sha256"), "N/A"), body_style)],
            [Paragraph("<b>Fecha de análisis:</b>", body_style), Paragraph(safe_str(scan.get("created_at"), "N/A")[:19].replace("T", " "), body_style)],
            [Paragraph("<b>Máxima Severidad:</b>", body_style), Paragraph(f"<font color='{severity_color(safe_str(scan.get('severity_max'), 'N/A'))}'><b>{safe_str(scan.get('severity_max'), 'N/A')}</b></font>", body_style)],
            [Paragraph("<b>Hallazgos totales:</b>", body_style), Paragraph(str(scan.get("findings_count") if scan.get("findings_count") is not None else 0), body_style)]
        ]
        
        meta_table = Table(meta_data, colWidths=[140, 364])
        meta_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), colors.HexColor("#f8fafc")),
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
            ('PADDING', (0,0), (-1,-1), 6),
            ('BOTTOMPADDING', (0,0), (-1,-1), 6),
            ('TOPPADDING', (0,0), (-1,-1), 6),
            ('LEFTPADDING', (0,0), (-1,-1), 10),
            ('RIGHTPADDING', (0,0), (-1,-1), 10),
            ('LINEBELOW', (0,0), (-1,-1), 0.5, colors.HexColor("#e2e8f0")),
            ('BOX', (0,0), (-1,-1), 1, colors.HexColor("#0284c7"))
        ]))
        
        story.append(meta_table)
        story.append(Spacer(1, 20))
        
        # 3. Hallazgos Detallados
        story.append(PageBreak())
        story.append(Paragraph("Hallazgos de Seguridad", h1_style))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#e2e8f0"), spaceBefore=0, spaceAfter=15))
        
        if not findings:
            story.append(Paragraph("No se encontraron hallazgos registrados para esta aplicación.", body_style))
        else:
            sorted_findings = sorted(findings, key=lambda i: SEVERITY_RANK_DESC.get(i.get("severity"), 99))
            
            for finding in sorted_findings:
                severity = safe_str(finding.get("severity"), "Info")
                color_hex = severity_color(severity)
                
                finding_flowables = []
                
                # Encabezado del hallazgo
                title = safe_str(finding.get("title"), "Hallazgo")
                finding_flowables.append(Paragraph(
                    f"<b>[{severity.upper()}] {title}</b>",
                    ParagraphStyle("FindingTitle", parent=h2_style, textColor=colors.HexColor(color_hex))
                ))
                
                # Datos del hallazgo
                finding_type = safe_str(finding.get("finding_type"), "N/A")
                meta_finding_text = f"<b>Tipo:</b> {finding_type}"
                source_file = safe_str(finding.get("source_file"), "")
                if source_file:
                    meta_finding_text += f"  |  <b>Fuente:</b> {source_file}"
                
                cwe_val = safe_str(finding.get("cwe"), "")
                owasp_val = safe_str(finding.get("owasp_mobile"), "")
                refs = [v for v in [cwe_val, owasp_val] if v]
                if refs:
                    meta_finding_text += f"  |  <b>Referencias:</b> {' / '.join(refs)}"
                    
                finding_flowables.append(Paragraph(meta_finding_text, ParagraphStyle("FindingMeta", parent=body_style, fontSize=8, textColor=colors.HexColor("#64748b"))))
                finding_flowables.append(Spacer(1, 4))
                
                # Explicación
                finding_flowables.append(Paragraph(f"<b>Explicación:</b>", bold_style))
                description = safe_str(finding.get("description"), "Sin descripción.", newline_to_br=True)
                finding_flowables.append(Paragraph(description, body_style))
                
                # Implicación
                f_type = safe_str(finding.get("finding_type"), "")
                kb_info = APK_FINDING_KB.get(f_type, {})
                implicacion = safe_str(kb_info.get("implicacion"), "")
                if implicacion:
                    finding_flowables.append(Paragraph(f"<b>Lo que implica (Riesgo):</b>", bold_style))
                    finding_flowables.append(Paragraph(implicacion, body_style))
                    
                # Recomendación
                rec_val = finding.get("recommendation")
                if rec_val is None or not str(rec_val).strip():
                    rec_val = kb_info.get("recommendation")
                rec_safe = safe_str(rec_val, "", newline_to_br=True)
                if rec_safe:
                    finding_flowables.append(Paragraph(f"<b>Recomendación:</b>", bold_style))
                    finding_flowables.append(Paragraph(rec_safe, body_style))
                    
                # Evidencia (código monoespacio)
                evidence_raw = finding.get("evidence")
                if evidence_raw and str(evidence_raw).strip():
                    finding_flowables.append(Paragraph(f"<b>Evidencia encontrada:</b>", bold_style))
                    evidence_safe = safe_str(evidence_raw, "", escape=True, newline_to_br=True)
                    evidence_html = evidence_safe.replace(" ", "&nbsp;")
                    evidence_p = Paragraph(evidence_html, code_style)
                    evidence_table = Table([[evidence_p]], colWidths=[504])
                    evidence_table.setStyle(TableStyle([
                        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor("#f8fafc")),
                        ('PADDING', (0,0), (-1,-1), 8),
                        ('BOX', (0,0), (-1,-1), 0.5, colors.HexColor("#e2e8f0"))
                    ]))
                    finding_flowables.append(evidence_table)
                    finding_flowables.append(Spacer(1, 5))
                
                finding_flowables.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#e2e8f0"), spaceBefore=10, spaceAfter=15))
                
                # Agregar el bloque agrupado en KeepTogether para prevenir saltos de página partidos
                story.append(KeepTogether(finding_flowables))
                
        # 4. Artefactos Extraídos
        story.append(PageBreak())
        story.append(Paragraph("Artefactos de la Aplicación", h1_style))
        story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#e2e8f0"), spaceBefore=0, spaceAfter=15))
        
        if not artifacts:
            story.append(Paragraph("No se registraron artefactos en esta aplicación.", body_style))
        else:
            art_data = [[Paragraph("<b>Tipo</b>", bold_style), Paragraph("<b>Valor</b>", bold_style), Paragraph("<b>Fuente</b>", bold_style)]]
            for artifact in artifacts:
                art_type = safe_str(artifact.get("artifact_type"), "N/A")
                art_value = safe_str(artifact.get("artifact_value"), "N/A", newline_to_br=True)
                art_source = safe_str(artifact.get("source_file"), "None")
                art_data.append([
                    Paragraph(art_type, body_style),
                    Paragraph(art_value, body_style),
                    Paragraph(art_source, body_style)
                ])
                
            art_table = Table(art_data, colWidths=[100, 244, 160])
            art_table.setStyle(TableStyle([
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor("#f8fafc")),
                ('VALIGN', (0,0), (-1,-1), 'TOP'),
                ('PADDING', (0,0), (-1,-1), 5),
                ('LEFTPADDING', (0,0), (-1,-1), 8),
                ('LINEBELOW', (0,0), (-1,-1), 0.5, colors.HexColor("#e2e8f0")),
                ('BOX', (0,0), (-1,-1), 0.5, colors.HexColor("#e2e8f0"))
            ]))
            story.append(art_table)
            story.append(Spacer(1, 20))
            
            # Guía técnica de artefactos
            story.append(Paragraph("Guía Técnica de Artefactos Extraídos", h1_style))
            story.append(Spacer(1, 8))
            
            unique_types = sorted(list({safe_str(a.get("artifact_type"), "") for a in artifacts if a.get("artifact_type")}))
            for a_type in unique_types:
                if not a_type:
                    continue
                kb_info = APK_ARTIFACT_KB.get(a_type)
                if kb_info:
                    art_flow = []
                    art_title = safe_str(kb_info.get("titulo"), "Artefacto")
                    art_desc = safe_str(kb_info.get("descripcion"), "")
                    art_rec = safe_str(kb_info.get("recommendation"), "")
                    
                    art_flow.append(Paragraph(f"<b>📁 {art_title} ({a_type})</b>", h2_style))
                    if art_desc:
                        art_flow.append(Paragraph(f"<b>Explicación:</b> {art_desc}", body_style))
                    if art_rec:
                        art_flow.append(Paragraph(f"<b>Recomendación:</b> {art_rec}", body_style))
                    art_flow.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#e2e8f0"), spaceBefore=5, spaceAfter=10))
                    story.append(KeepTogether(art_flow))
                    
        # Callback para pintar pie de página y cabecera
        def add_header_footer(canvas, doc):
            canvas.saveState()
            
            # Cabecera
            canvas.setStrokeColor(colors.HexColor("#0284c7"))
            canvas.setLineWidth(0.5)
            canvas.line(54, 750, 558, 750)
            
            canvas.setFont("Helvetica-Bold", 8)
            canvas.setFillColor(colors.HexColor("#0284c7"))
            canvas.drawString(54, 755, "AnzenCore Security Audit Report")
            
            # Pie de página
            canvas.setStrokeColor(colors.HexColor("#e2e8f0"))
            canvas.line(54, 50, 558, 50)
            
            canvas.setFont("Helvetica", 8)
            canvas.setFillColor(colors.HexColor("#64748b"))
            canvas.drawString(54, 38, f"Generado el: {datetime.now().strftime('%Y-%m-%d %H:%M')}")
            canvas.drawRightString(558, 38, f"Página {doc.page}")
            
            canvas.restoreState()
            
        # Generar el PDF
        doc.build(story, onFirstPage=add_header_footer, onLaterPages=add_header_footer)
        
        pdf_bytes = buffer.getvalue()
        buffer.close()
        return pdf_bytes

    def build_analytics_pdf(
        self,
        title: str,
        period_label: str,
        question: str,
        paquete: dict,
        resumen_texto: str = "",
        incluir_detalle_individual: bool = False,
    ) -> bytes:
        """Genera un reporte PDF ejecutivo de estadísticas BI/Seguridad (y desglose individual por APK cuando aplica)."""
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_LEFT
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.platypus import (
            HRFlowable,
            KeepTogether,
            Paragraph,
            SimpleDocTemplate,
            Spacer,
            Table,
            TableStyle,
        )

        buffer = BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            rightMargin=44,
            leftMargin=44,
            topMargin=54,
            bottomMargin=54,
        )

        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            "AnalyticsTitle",
            parent=styles["Title"],
            fontName="Helvetica-Bold",
            fontSize=20,
            textColor=colors.HexColor("#0284c7"),
            alignment=TA_LEFT,
            spaceAfter=6,
        )
        subtitle_style = ParagraphStyle(
            "AnalyticsSub",
            parent=styles["Normal"],
            fontName="Helvetica",
            fontSize=10,
            textColor=colors.HexColor("#475569"),
            spaceAfter=14,
        )
        h1_style = ParagraphStyle(
            "AnalyticsH1",
            parent=styles["Heading1"],
            fontName="Helvetica-Bold",
            fontSize=13,
            textColor=colors.HexColor("#0f172a"),
            spaceBefore=12,
            spaceAfter=6,
        )
        body_style = ParagraphStyle(
            "AnalyticsBody",
            parent=styles["BodyText"],
            fontName="Helvetica",
            fontSize=8.5,
            textColor=colors.HexColor("#334155"),
            leading=12,
            spaceAfter=6,
        )
        bold_style = ParagraphStyle("AnalyticsBold", parent=body_style, fontName="Helvetica-Bold")
        small_style = ParagraphStyle("AnalyticsSmall", parent=body_style, fontSize=7.8, leading=10)

        kpis = paquete.get("kpis_periodo", {})
        reportes = paquete.get("reportes", {})
        hallazgos = paquete.get("hechos_hallazgos_filtrados", [])
        escaneos = paquete.get("hechos_escaneos_filtrados", [])

        story = [
            Paragraph(f"AnzenCore — {safe_str(title, 'Reporte Estadístico')}", title_style),
            Paragraph(
                f"<b>Período analizado:</b> {safe_str(period_label)} &nbsp;|&nbsp; "
                f"<b>Consulta:</b> {safe_str(question)}",
                subtitle_style,
            ),
            HRFlowable(width="100%", thickness=2, color=colors.HexColor("#0284c7"), spaceBefore=0, spaceAfter=14),
        ]

        # 1. Resumen Ejecutivo de KPIs
        story.append(Paragraph("1. Indicadores Clave del Período (KPIs y Postura)", h1_style))
        kpi_rows = [
            [
                Paragraph("<b>Indicador</b>", bold_style),
                Paragraph("<b>Valor</b>", bold_style),
                Paragraph("<b>Indicador</b>", bold_style),
                Paragraph("<b>Valor</b>", bold_style),
            ],
            [
                Paragraph("Auditorías / Apps", bold_style),
                Paragraph(str(kpis.get("total_escaneos", 0)), body_style),
                Paragraph("Hallazgos Detectados", bold_style),
                Paragraph(str(kpis.get("total_hallazgos", 0)), body_style),
            ],
            [
                Paragraph("Security Score", bold_style),
                Paragraph(
                    f"{kpis.get('security_score_periodo', 0.0):.1f}/100 ({safe_str(kpis.get('calificacion_periodo'), 'N/A')})",
                    body_style,
                ),
                Paragraph("CVSS v3.1 Prom. / Máx.", bold_style),
                Paragraph(
                    f"{kpis.get('cvss_promedio_periodo', 0.0):.2f} / {kpis.get('cvss_maximo_periodo', 0.0):.1f}",
                    body_style,
                ),
            ],
            [
                Paragraph("Riesgo Esperado (ALE P50)", bold_style),
                Paragraph(f"S/. {kpis.get('ale_p50_total_pen', 0.0):,.2f}", body_style),
                Paragraph("Peor Escenario (ALE P90)", bold_style),
                Paragraph(f"S/. {kpis.get('ale_p90_total_pen', 0.0):,.2f}", body_style),
            ],
            [
                Paragraph("Inversión Remediación", bold_style),
                Paragraph(f"S/. {kpis.get('costo_remediacion_total_pen', 0.0):,.2f}", body_style),
                Paragraph("Pérdida Evitada (Delta ALE)", bold_style),
                Paragraph(f"S/. {kpis.get('perdida_evitada_total_pen', 0.0):,.2f}", body_style),
            ],
            [
                Paragraph("ROSI Global (%)", bold_style),
                Paragraph(f"{kpis.get('rosi_global_pct', 0.0):,.1f}%", body_style),
                Paragraph("Índice Riesgo (WRI)", bold_style),
                Paragraph(f"{kpis.get('indice_riesgo_ponderado', 0.0):.1f} pts", body_style),
            ],
            [
                Paragraph("Cumplimiento MASVS L1", bold_style),
                Paragraph(f"{kpis.get('tasa_masvs_l1_pct', 0.0):.1f}%", body_style),
                Paragraph("Aprobación SBS 504-2021", bold_style),
                Paragraph(f"{kpis.get('tasa_aprobacion_sbs_pct', 0.0):.1f}%", body_style),
            ],
        ]
        kpi_table = Table(kpi_rows, colWidths=[135, 127, 135, 127])
        kpi_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0284c7")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#f8fafc")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("PADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        story.append(kpi_table)
        story.append(Spacer(1, 12))

        # 2. Aplicaciones Evaluadas en el Período (ROSI y Cumplimiento)
        rpt2 = reportes.get("reporte_2_rentabilidad_rosi", [])
        rpt4 = {r["Aplicación APK"]: r for r in reportes.get("reporte_4_cumplimiento_sbs", [])}
        if rpt2:
            story.append(Paragraph("2. Aplicaciones Auditadas en el Período", h1_style))
            app_rows = [
                [
                    Paragraph("<b>Fecha</b>", bold_style),
                    Paragraph("<b>Aplicación</b>", bold_style),
                    Paragraph("<b>Hallazgos</b>", bold_style),
                    Paragraph("<b>SBS (%)</b>", bold_style),
                    Paragraph("<b>Pérdida Evitada</b>", bold_style),
                    Paragraph("<b>ROSI (%)</b>", bold_style),
                ]
            ]
            for r in rpt2[:60]:
                sbs_info = rpt4.get(r["Aplicación APK"], {})
                app_rows.append(
                    [
                        Paragraph(safe_str(r.get("Fecha Auditoría")), small_style),
                        Paragraph(safe_str(r.get("Aplicación APK")), small_style),
                        Paragraph(str(r.get("Hallazgos", 0)), small_style),
                        Paragraph(f"{sbs_info.get('Score Cumplimiento SBS (%)', 0)}%", small_style),
                        Paragraph(f"S/. {r.get('Pérdida Evitada Delta ALE (PEN)', 0.0):,.2f}", small_style),
                        Paragraph(f"{r.get('ROSI (%)', 0.0):,.1f}%", small_style),
                    ]
                )
            app_table = Table(app_rows, colWidths=[66, 174, 52, 54, 108, 70])
            app_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
                        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("PADDING", (0, 0), (-1, -1), 5),
                    ]
                )
            )
            story.append(app_table)
            story.append(Spacer(1, 12))

        # 3. Distribución Taxonómica OWASP MASVS v2.0
        rpt3 = reportes.get("reporte_3_taxonomia_masvs_cvss", [])
        if rpt3:
            story.append(Paragraph("3. Distribución por Dominio OWASP MASVS v2.0 y CVSS", h1_style))
            masvs_rows = [
                [
                    Paragraph("<b>Categoría MASVS</b>", bold_style),
                    Paragraph("<b>Nivel</b>", bold_style),
                    Paragraph("<b>CWE</b>", bold_style),
                    Paragraph("<b>Hallazgos</b>", bold_style),
                    Paragraph("<b>CVSS Prom.</b>", bold_style),
                    Paragraph("<b>ALE P50 (PEN)</b>", bold_style),
                ]
            ]
            for m in rpt3[:10]:
                masvs_rows.append(
                    [
                        Paragraph(safe_str(m.get("Categoría OWASP MASVS v2.0")), small_style),
                        Paragraph(safe_str(m.get("Nivel MASVS")), small_style),
                        Paragraph(safe_str(m.get("CWE Asociado")), small_style),
                        Paragraph(str(m.get("Total Hallazgos", 0)), small_style),
                        Paragraph(str(m.get("CVSS v3.1 Promedio", 0.0)), small_style),
                        Paragraph(f"S/. {m.get('ALE P50 Acumulado (PEN)', 0.0):,.2f}", small_style),
                    ]
                )
            masvs_table = Table(masvs_rows, colWidths=[125, 62, 65, 62, 70, 140])
            masvs_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
                        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("PADDING", (0, 0), (-1, -1), 5),
                    ]
                )
            )
            story.append(masvs_table)
            story.append(Spacer(1, 12))

        # 4. Top Hallazgos Priorizados del Período
        if hallazgos:
            story.append(Paragraph("4. Top Hallazgos Priorizados por Impacto Económico", h1_style))
            top_h = sorted(hallazgos, key=lambda x: x.get("perdida_evitada_pen", 0.0), reverse=True)[:25]
            h_rows = [
                [
                    Paragraph("<b>Severidad</b>", bold_style),
                    Paragraph("<b>Vulnerabilidad</b>", bold_style),
                    Paragraph("<b>Aplicación</b>", bold_style),
                    Paragraph("<b>CVSS</b>", bold_style),
                    Paragraph("<b>Pérdida Evitada</b>", bold_style),
                ]
            ]
            for h in top_h:
                sev = safe_str(h.get("severidad"), "Info")
                sev_col = severity_color(sev)
                h_rows.append(
                    [
                        Paragraph(f"<font color='{sev_col}'><b>{sev}</b></font>", small_style),
                        Paragraph(safe_str(h.get("titulo_hallazgo")), small_style),
                        Paragraph(safe_str(h.get("file_name")), small_style),
                        Paragraph(str(h.get("cvss_score", 0.0)), small_style),
                        Paragraph(f"S/. {h.get('perdida_evitada_pen', 0.0):,.2f}", small_style),
                    ]
                )
            h_table = Table(h_rows, colWidths=[64, 192, 128, 42, 98])
            h_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
                        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("PADDING", (0, 0), (-1, -1), 5),
                    ]
                )
            )
            story.append(h_table)
            story.append(Spacer(1, 12))

        # 5. Desglose Individual por APK (cuando la consulta pide N APKs, comparativa o detalle por app)
        if incluir_detalle_individual and escaneos:
            from app.dashboard.services.security_metrics_service import SecurityMetricsService

            story.append(Paragraph("5. Desglose Individual por Aplicación APK", h1_style))
            hallazgos_por_scan = {}
            for h in hallazgos:
                hallazgos_por_scan.setdefault(str(h.get("scan_id", "")), []).append(h)

            sub_h2 = ParagraphStyle(
                "AnalyticsH2",
                parent=styles["Heading2"],
                fontName="Helvetica-Bold",
                fontSize=10.5,
                textColor=colors.HexColor("#0284c7"),
                spaceBefore=8,
                spaceAfter=4,
            )

            for idx, scan in enumerate(escaneos[:40], start=1):
                s_findings = hallazgos_por_scan.get(str(scan.get("scan_id", "")), [])
                s_metrics = SecurityMetricsService.calculate_findings_metrics(s_findings)
                apk_block = [
                    Paragraph(
                        f"{idx}. {safe_str(scan.get('file_name'))} "
                        f"({safe_str(scan.get('fecha_iso'))} · {safe_str(scan.get('sector'))})",
                        sub_h2,
                    ),
                    Paragraph(
                        f"<b>Paquete:</b> {safe_str(scan.get('package_name'))} &nbsp;|&nbsp; "
                        f"<b>Security Score:</b> {s_metrics['security_score']:.1f}/100 ({s_metrics['calificacion']}) &nbsp;|&nbsp; "
                        f"<b>SBS:</b> {scan.get('score_sbs_pct', 0)}% ({safe_str(scan.get('dictamen_sbs'))}) &nbsp;|&nbsp; "
                        f"<b>MASVS L1:</b> {'Cumple' if scan.get('cumple_masvs_l1') else 'Brecha'} ({scan.get('pct_controles_masvs_l1', 0)}%)",
                        small_style,
                    ),
                    Paragraph(
                        f"<b>ALE P50:</b> S/. {float(scan.get('ale_p50_pen', 0.0)):,.2f} &nbsp;|&nbsp; "
                        f"<b>ALE P90:</b> S/. {float(scan.get('ale_p90_pen', 0.0)):,.2f} &nbsp;|&nbsp; "
                        f"<b>Remediación:</b> S/. {float(scan.get('costo_remediacion_pen', 0.0)):,.2f} &nbsp;|&nbsp; "
                        f"<b>ROSI:</b> {float(scan.get('rosi_promedio_pct', 0.0)):,.1f}%",
                        small_style,
                    ),
                ]
                if s_findings:
                    f_rows = [
                        [
                            Paragraph("<b>Sev.</b>", bold_style),
                            Paragraph("<b>Hallazgo</b>", bold_style),
                            Paragraph("<b>CWE / CVSS</b>", bold_style),
                            Paragraph("<b>ALE P50</b>", bold_style),
                            Paragraph("<b>Mitigación</b>", bold_style),
                        ]
                    ]
                    for h in sorted(s_findings, key=lambda x: float(x.get("cvss_score", 0.0)), reverse=True):
                        sev = safe_str(h.get("severidad"), "Info")
                        sev_col = severity_color(sev)
                        kb_rec = (APK_FINDING_KB.get(str(h.get("finding_type", "")), {}) or {}).get(
                            "recommendation", "Aplicar controles OWASP MASVS v2.0."
                        )
                        f_rows.append(
                            [
                                Paragraph(f"<font color='{sev_col}'><b>{sev}</b></font>", small_style),
                                Paragraph(safe_str(h.get("titulo_hallazgo")), small_style),
                                Paragraph(f"{safe_str(h.get('cwe_id'))} ({h.get('cvss_score', 0.0)})", small_style),
                                Paragraph(f"S/. {float(h.get('ale_p50_pen', 0.0)):,.2f}", small_style),
                                Paragraph(safe_str(kb_rec[:120]), small_style),
                            ]
                        )
                    f_tbl = Table(f_rows, colWidths=[50, 145, 75, 76, 178])
                    f_tbl.setStyle(
                        TableStyle(
                            [
                                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
                                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5e1")),
                                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                                ("PADDING", (0, 0), (-1, -1), 4),
                            ]
                        )
                    )
                    apk_block.append(f_tbl)
                else:
                    apk_block.append(Paragraph("Sin hallazgos registrados bajo los filtros aplicados.", small_style))
                apk_block.append(Spacer(1, 8))
                story.append(KeepTogether(apk_block))

        # 6. Síntesis del Asistente RAG
        if resumen_texto:
            sec_num = "6" if (incluir_detalle_individual and escaneos) else "5"
            story.append(Paragraph(f"{sec_num}. Síntesis Ejecutiva Generada por el Asistente RAG", h1_style))
            clean_lines = [
                line.replace("### ", "").replace("## ", "").replace("**", "").replace("`", "").strip()
                for line in resumen_texto.splitlines()
                if line.strip() and not line.strip().startswith("|---")
            ]
            for line in clean_lines[:24]:
                story.append(Paragraph(safe_str(line), body_style))

        def add_header_footer(canvas, doc_ref):
            canvas.saveState()
            canvas.setStrokeColor(colors.HexColor("#0284c7"))
            canvas.setLineWidth(0.5)
            canvas.line(44, 754, 568, 754)
            canvas.setFont("Helvetica-Bold", 8)
            canvas.setFillColor(colors.HexColor("#0284c7"))
            canvas.drawString(44, 759, "AnzenCore BI — Reporte Estadístico Generado por Asistente RAG")

            canvas.setStrokeColor(colors.HexColor("#cbd5e1"))
            canvas.line(44, 42, 568, 42)
            canvas.setFont("Helvetica", 8)
            canvas.setFillColor(colors.HexColor("#64748b"))
            canvas.drawString(44, 30, f"Generado el: {datetime.now().strftime('%Y-%m-%d %H:%M')}")
            canvas.drawRightString(568, 30, f"Página {doc_ref.page}")
            canvas.restoreState()

        doc.build(story, onFirstPage=add_header_footer, onLaterPages=add_header_footer)
        pdf_bytes = buffer.getvalue()
        buffer.close()
        return pdf_bytes
