"""
Main Flask Application
AI-Assisted Host Forensic Investigation System
"""
from flask import Flask, render_template, request, jsonify, send_file
import os
from datetime import datetime
from werkzeug.utils import secure_filename
import json

from config import Config
from modules.timeline_engine import TimelineEngine
from modules.anti_forensics import AntiForensicsDetector
from modules.memory_analysis import MemoryAnalyzer
from modules.ai_engine import AIEngine
from modules.report_generator import ReportGenerator
from parsers.windows_event_parser import WindowsEventLogParser
from modules.volatility_integration import VolatilityAnalyzer, analyze_memory_dump

app = Flask(__name__)
app.config.from_object(Config)

# Create necessary directories
os.makedirs(Config.UPLOAD_FOLDER, exist_ok=True)
os.makedirs(Config.REPORT_FOLDER, exist_ok=True)

# Global state for current investigation
current_investigation = {
    'case_id': None,
    'timeline_engine': None,
    'files_uploaded': []
}


def allowed_file(filename):
    """Check if file extension is allowed"""
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in Config.ALLOWED_EXTENSIONS


@app.route('/')
def index():
    """Main dashboard page"""
    return render_template('index.html')


@app.route('/api/new-case', methods=['POST'])
def new_case():
    """Initialize a new investigation case"""
    case_id = f"CASE-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    
    current_investigation['case_id'] = case_id
    current_investigation['timeline_engine'] = TimelineEngine()
    current_investigation['files_uploaded'] = []
    
    return jsonify({
        'success': True,
        'case_id': case_id,
        'message': 'New case initialized'
    })


@app.route('/api/upload', methods=['POST'])
def upload_file():
    """Handle file upload"""
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400
    
    if not allowed_file(file.filename):
        return jsonify({'error': 'File type not allowed'}), 400
    
    # Save file
    filename = secure_filename(file.filename)
    filepath = os.path.join(Config.UPLOAD_FOLDER, filename)
    file.save(filepath)
    
    # Track uploaded file
    current_investigation['files_uploaded'].append({
        'filename': filename,
        'path': filepath,
        'uploaded_at': datetime.now().isoformat()
    })
    
    return jsonify({
        'success': True,
        'filename': filename,
        'message': 'File uploaded successfully'
    })


@app.route('/api/process-timeline', methods=['POST'])
def process_timeline():
    """Process uploaded files to build timeline"""
    if not current_investigation['timeline_engine']:
        return jsonify({'error': 'No active case. Initialize a new case first.'}), 400
    
    timeline_engine = current_investigation['timeline_engine']
    results = []
    
    for file_info in current_investigation['files_uploaded']:
        filepath = file_info['path']
        filename = file_info['filename']
        ext = filename.rsplit('.', 1)[1].lower() if '.' in filename else 'unknown'
        
        # Smart detection: Check if it's Windows Event Log format
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content_sample = f.read(1000)
        except:
            content_sample = ''
        
        is_windows_event_log = (
            '<Event' in content_sample or 
            'Event ID' in content_sample or
            'Microsoft-Windows' in content_sample or
            'Audit Success' in content_sample or
            'Audit Failure' in content_sample or
            ext in ['xml', 'ev', 'evtx']
        )
        
        # Process based on detection
        if is_windows_event_log:
            result = timeline_engine.parse_windows_event_log(filepath)
        elif ext == 'csv':
            # Check if it's a Windows Event CSV
            if 'Event ID' in content_sample:
                result = timeline_engine.parse_windows_event_log(filepath)
            else:
                result = timeline_engine.parse_csv_log(filepath)
        elif ext == 'json':
            result = timeline_engine.parse_json_log(filepath)
        elif ext in ['txt', 'log']:
            # Check if it's structured Windows Event Log text
            if 'Keywords' in content_sample or 'Audit Success' in content_sample:
                result = timeline_engine.parse_windows_event_log(filepath)
            else:
                result = timeline_engine.parse_text_log(filepath)
        else:
            result = {'warning': f'Attempting to parse {ext} as text log'}
            result = timeline_engine.parse_text_log(filepath)
        
        results.append({
            'file': filename,
            'format_detected': 'Windows Event Log' if is_windows_event_log else ext.upper(),
            'result': result
        })
    
    # Get timeline statistics
    timeline_stats = timeline_engine.get_timeline_statistics()
    
    return jsonify({
        'success': True,
        'processing_results': results,
        'timeline_statistics': timeline_stats
    })


@app.route('/api/timeline', methods=['GET'])
def get_timeline():
    """Get the unified timeline"""
    if not current_investigation['timeline_engine']:
        return jsonify({'error': 'No active case'}), 400
    
    timeline = current_investigation['timeline_engine'].get_unified_timeline()
    
    return jsonify({
        'success': True,
        'timeline': timeline,
        'total_events': len(timeline)
    })


@app.route('/api/analyze-anti-forensics', methods=['POST'])
def analyze_anti_forensics():
    """Run anti-forensics detection"""
    if not current_investigation['timeline_engine']:
        return jsonify({'error': 'No timeline data available'}), 400
    
    timeline = current_investigation['timeline_engine'].get_unified_timeline()
    detector = AntiForensicsDetector(timeline)
    
    results = detector.run_full_analysis()
    severity_summary = detector.get_severity_summary()
    
    return jsonify({
        'success': True,
        'anti_forensics_results': results,
        'severity_summary': severity_summary
    })


@app.route('/api/analyze-memory', methods=['POST'])
def analyze_memory():
    """Run memory analysis"""
    data = request.get_json()
    
    if not data or 'processes' not in data:
        return jsonify({'error': 'Process list data required'}), 400
    
    analyzer = MemoryAnalyzer()
    analyzer.parse_process_list(data['processes'])
    
    results = analyzer.run_full_analysis()
    severity_summary = analyzer.get_severity_summary()
    
    return jsonify({
        'success': True,
        'memory_analysis': results,
        'severity_summary': severity_summary
    })


@app.route('/api/analyze-memory-dump', methods=['POST'])
def analyze_memory_dump_file():
    """
    Analyze actual memory dump file using Volatility
    Requires Volatility 3 to be installed
    """
    if 'file' not in request.files:
        return jsonify({'error': 'No memory dump file provided'}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400
    
    # Save the memory dump
    filename = secure_filename(file.filename)
    filepath = os.path.join(Config.UPLOAD_FOLDER, filename)
    file.save(filepath)
    
    try:
        # Analyze with Volatility
        result = analyze_memory_dump(filepath)
        
        if result.get('success'):
            # Store processes for further analysis
            analyzer = MemoryAnalyzer()
            analyzer.parse_process_list(result['processes'])
            memory_analysis = analyzer.run_full_analysis()
            
            return jsonify({
                'success': True,
                'message': result['message'],
                'processes': result['processes'][:50],  # Limit to 50 for display
                'total_processes': len(result['processes']),
                'memory_analysis': memory_analysis,
                'volatility_used': True
            })
        else:
            return jsonify({
                'error': 'Volatility analysis failed',
                'details': result.get('message', 'Unknown error')
            }), 500
    except Exception as e:
        return jsonify({
            'error': f'Memory dump analysis failed: {str(e)}',
            'suggestion': 'Ensure Volatility 3 is installed: pip install volatility3'
        }), 500


@app.route('/api/ai-analysis', methods=['POST'])
def ai_analysis():
    """Run AI correlation analysis"""
    data = request.get_json()
    
    ai_engine = AIEngine()
    
    # Get timeline data
    timeline_data = []
    timeline_stats = {}
    if current_investigation['timeline_engine']:
        timeline_data = current_investigation['timeline_engine'].get_unified_timeline()
        timeline_stats = current_investigation['timeline_engine'].get_timeline_statistics()
    
    # Run AI analyses
    timeline_analysis = ai_engine.analyze_timeline(timeline_data, timeline_stats)
    
    anti_forensics_results = data.get('anti_forensics_results', {})
    anti_forensics_analysis = ai_engine.analyze_anti_forensics(anti_forensics_results)
    
    memory_results = data.get('memory_results', {})
    memory_analysis = ai_engine.analyze_memory(memory_results)
    
    # Correlate all findings
    correlation = ai_engine.correlate_findings(
        timeline_analysis,
        anti_forensics_analysis,
        memory_analysis
    )
    
    return jsonify({
        'success': True,
        'timeline_analysis': timeline_analysis,
        'anti_forensics_analysis': anti_forensics_analysis,
        'memory_analysis': memory_analysis,
        'correlation': correlation
    })


@app.route('/api/generate-report', methods=['POST'])
def generate_report():
    """Generate investigation report"""
    data = request.get_json()
    
    case_id = current_investigation.get('case_id', 'UNKNOWN')
    report_gen = ReportGenerator(case_id)
    
    # Prepare report data
    evidence_summary = data.get('evidence_summary', 'No evidence summary provided')
    timeline_stats = data.get('timeline_stats', {})
    anti_forensics_results = data.get('anti_forensics_results', {})
    memory_results = data.get('memory_results', {})
    ai_correlation = data.get('ai_correlation', {})
    
    # Generate PDF report
    pdf_filename = f"{case_id}_report.pdf"
    pdf_path = os.path.join(Config.REPORT_FOLDER, pdf_filename)
    
    result = report_gen.generate_report(
        pdf_path,
        evidence_summary,
        timeline_stats,
        anti_forensics_results,
        memory_results,
        ai_correlation
    )
    
    # Generate JSON report
    json_filename = f"{case_id}_report.json"
    json_path = os.path.join(Config.REPORT_FOLDER, json_filename)
    
    report_gen.generate_json_report(
        json_path,
        evidence_summary,
        timeline_stats,
        anti_forensics_results,
        memory_results,
        ai_correlation
    )
    
    return jsonify({
        'success': True,
        'pdf_report': pdf_filename,
        'json_report': json_filename,
        'message': 'Reports generated successfully'
    })


@app.route('/api/download-report/<filename>')
def download_report(filename):
    """Download generated report"""
    filepath = os.path.join(Config.REPORT_FOLDER, filename)
    
    if not os.path.exists(filepath):
        return jsonify({'error': 'Report not found'}), 404
    
    return send_file(filepath, as_attachment=True)


@app.route('/api/case-info')
def case_info():
    """Get current case information"""
    return jsonify({
        'case_id': current_investigation.get('case_id'),
        'files_uploaded': len(current_investigation.get('files_uploaded', [])),
        'has_timeline': current_investigation.get('timeline_engine') is not None
    })


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
