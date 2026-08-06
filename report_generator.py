"""
Report Generator Module
Generates PDF forensic investigation reports
"""
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from reportlab.lib import colors
from datetime import datetime
import json


class ReportGenerator:
    def __init__(self, case_id=None):
        self.case_id = case_id or f"CASE-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        self.styles = getSampleStyleSheet()
        self._add_custom_styles()
    
    def _add_custom_styles(self):
        """Add custom paragraph styles"""
        self.styles.add(ParagraphStyle(
            name='CustomTitle',
            parent=self.styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#1a1a1a'),
            spaceAfter=30,
            alignment=1  # Center
        ))
        
        self.styles.add(ParagraphStyle(
            name='SectionHeader',
            parent=self.styles['Heading2'],
            fontSize=16,
            textColor=colors.HexColor('#2c3e50'),
            spaceAfter=12,
            spaceBefore=12
        ))
        
        self.styles.add(ParagraphStyle(
            name='Finding',
            parent=self.styles['Normal'],
            fontSize=10,
            leftIndent=20,
            spaceAfter=6
        ))
    
    def generate_report(self, output_path, evidence_summary, timeline_stats, 
                       anti_forensics_results, memory_results, ai_correlation):
        """Generate complete forensic investigation report"""
        
        doc = SimpleDocTemplate(output_path, pagesize=letter,
                               rightMargin=72, leftMargin=72,
                               topMargin=72, bottomMargin=18)
        
        story = []
        
        # Title Page
        story.append(Paragraph("FORENSIC INVESTIGATION REPORT", self.styles['CustomTitle']))
        story.append(Spacer(1, 0.2*inch))
        story.append(Paragraph(f"Case ID: {self.case_id}", self.styles['Heading2']))
        story.append(Paragraph(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", 
                              self.styles['Normal']))
        story.append(Spacer(1, 0.5*inch))
        
        # Executive Summary
        story.append(Paragraph("EXECUTIVE SUMMARY", self.styles['SectionHeader']))
        
        # Overall risk assessment
        overall_risk = ai_correlation.get('risk_rating', 'UNKNOWN')
        risk_color = self._get_risk_color(overall_risk)
        
        summary_data = [
            ['Case ID:', self.case_id],
            ['Analysis Date:', datetime.now().strftime('%Y-%m-%d %H:%M:%S')],
            ['Overall Risk:', overall_risk],
            ['Total Events Analyzed:', str(timeline_stats.get('total_events', 0))],
            ['Anomalies Detected:', str(anti_forensics_results.get('total_anomalies', 0))],
            ['Suspicious Processes:', str(len(memory_results.get('suspicious_processes', [])))]
        ]
        
        summary_table = Table(summary_data, colWidths=[2*inch, 4*inch])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        story.append(summary_table)
        story.append(Spacer(1, 0.3*inch))
        
        # Evidence Summary
        story.append(Paragraph("EVIDENCE SUMMARY", self.styles['SectionHeader']))
        story.append(Paragraph(evidence_summary, self.styles['Normal']))
        story.append(Spacer(1, 0.2*inch))
        
        # Timeline Analysis
        story.append(PageBreak())
        story.append(Paragraph("TIMELINE ANALYSIS", self.styles['SectionHeader']))
        
        if timeline_stats:
            timeline_text = f"""
            <b>Total Events:</b> {timeline_stats.get('total_events', 0)}<br/>
            <b>Time Span:</b> {timeline_stats.get('start_time', 'N/A')} to {timeline_stats.get('end_time', 'N/A')}<br/>
            <b>Duration:</b> {timeline_stats.get('time_span_hours', 0):.2f} hours<br/>
            """
            story.append(Paragraph(timeline_text, self.styles['Normal']))
            story.append(Spacer(1, 0.2*inch))
            
            # Event sources breakdown
            if timeline_stats.get('sources'):
                story.append(Paragraph("<b>Event Sources:</b>", self.styles['Normal']))
                for source, count in timeline_stats['sources'].items():
                    story.append(Paragraph(f"• {source}: {count} events", self.styles['Finding']))
        
        story.append(Spacer(1, 0.3*inch))
        
        # Anti-Forensics Findings
        story.append(Paragraph("ANTI-FORENSICS DETECTION", self.styles['SectionHeader']))
        
        af_summary = f"""
        <b>Total Anomalies Detected:</b> {anti_forensics_results.get('total_anomalies', 0)}<br/>
        <b>Overall Risk Score:</b> {anti_forensics_results.get('overall_risk_score', 0)}/100<br/>
        """
        story.append(Paragraph(af_summary, self.styles['Normal']))
        story.append(Spacer(1, 0.2*inch))
        
        # Log gaps
        if anti_forensics_results.get('log_gaps'):
            story.append(Paragraph(f"<b>Log Gaps Found:</b> {len(anti_forensics_results['log_gaps'])}", 
                                 self.styles['Normal']))
            for gap in anti_forensics_results['log_gaps'][:5]:  # Show top 5
                gap_text = f"• {gap['description']} (Severity: {gap['severity']}, Risk: {gap['risk_score']})"
                story.append(Paragraph(gap_text, self.styles['Finding']))
        
        # Mass deletions
        if anti_forensics_results.get('mass_deletions'):
            story.append(Spacer(1, 0.1*inch))
            story.append(Paragraph(f"<b>Mass Deletion Events:</b> {len(anti_forensics_results['mass_deletions'])}", 
                                 self.styles['Normal']))
            for deletion in anti_forensics_results['mass_deletions']:
                del_text = f"• {deletion['description']} (Risk: {deletion['risk_score']})"
                story.append(Paragraph(del_text, self.styles['Finding']))
        
        story.append(Spacer(1, 0.3*inch))
        
        # Memory Analysis
        story.append(PageBreak())
        story.append(Paragraph("MEMORY ANALYSIS", self.styles['SectionHeader']))
        
        mem_summary = f"""
        <b>Total Processes:</b> {memory_results.get('total_processes', 0)}<br/>
        <b>Suspicious Processes:</b> {len(memory_results.get('suspicious_processes', []))}<br/>
        <b>Risk Score:</b> {memory_results.get('risk_score', 0)}/100<br/>
        """
        story.append(Paragraph(mem_summary, self.styles['Normal']))
        story.append(Spacer(1, 0.2*inch))
        
        # Suspicious processes
        if memory_results.get('suspicious_processes'):
            story.append(Paragraph("<b>Suspicious Processes Detected:</b>", self.styles['Normal']))
            for proc in memory_results['suspicious_processes'][:10]:  # Top 10
                proc_text = f"• {proc['process_name']} (PID: {proc['pid']}, Score: {proc['suspicion_score']})"
                story.append(Paragraph(proc_text, self.styles['Finding']))
                for reason in proc.get('reasons', [])[:3]:  # Top 3 reasons
                    story.append(Paragraph(f"  - {reason}", self.styles['Finding']))
        
        story.append(Spacer(1, 0.3*inch))
        
        # AI Correlation
        story.append(PageBreak())
        story.append(Paragraph("AI CORRELATION ANALYSIS", self.styles['SectionHeader']))
        
        # Attack narrative
        narrative = ai_correlation.get('attack_narrative', 'Not available')
        story.append(Paragraph("<b>Attack Reconstruction:</b>", self.styles['Normal']))
        story.append(Paragraph(narrative, self.styles['Normal']))
        story.append(Spacer(1, 0.2*inch))
        
        # IOCs
        if ai_correlation.get('iocs'):
            story.append(Paragraph("<b>Indicators of Compromise:</b>", self.styles['Normal']))
            for ioc in ai_correlation['iocs']:
                story.append(Paragraph(f"• {ioc}", self.styles['Finding']))
        
        story.append(Spacer(1, 0.2*inch))
        
        # Recommendations
        if ai_correlation.get('recommendations'):
            story.append(Paragraph("<b>Recommendations:</b>", self.styles['Normal']))
            for rec in ai_correlation['recommendations']:
                story.append(Paragraph(f"• {rec}", self.styles['Finding']))
        
        # Build PDF
        doc.build(story)
        
        return {"success": f"Report generated: {output_path}"}
    
    def _get_risk_color(self, risk_level):
        """Get color based on risk level"""
        if risk_level == 'HIGH':
            return colors.red
        elif risk_level == 'MEDIUM':
            return colors.orange
        else:
            return colors.green
    
    def generate_json_report(self, output_path, evidence_summary, timeline_stats,
                            anti_forensics_results, memory_results, ai_correlation):
        """Generate JSON format report"""
        report_data = {
            'case_id': self.case_id,
            'generated_at': datetime.now().isoformat(),
            'evidence_summary': evidence_summary,
            'timeline_statistics': timeline_stats,
            'anti_forensics_findings': anti_forensics_results,
            'memory_analysis': memory_results,
            'ai_correlation': ai_correlation
        }
        
        with open(output_path, 'w') as f:
            json.dump(report_data, f, indent=2)
        
        return {"success": f"JSON report generated: {output_path}"}
