# AI-Assisted Host Forensic Investigation System

A comprehensive forensic analysis platform that combines timeline analysis, anti-forensics detection, memory analysis, and AI-powered correlation to investigate security incidents.

## 🎯 Features

### 1. Timeline Engine
- Parse multiple log formats (CSV, JSON, text, Windows Event Logs)
- Create unified chronological timeline
- Extract file metadata timestamps
- Statistical analysis of events

### 2. Anti-Forensics Detection
- **Log Gap Detection**: Identifies suspicious gaps in logging
- **Mass Deletion Detection**: Detects bulk file deletion events
- **Timestamp Manipulation**: Identifies modified timestamps
- **Log Clearing**: Detects evidence of log wiping
- Risk scoring for each anomaly

### 3. Memory Analysis
- Process list analysis
- Suspicious process detection
- Code injection indicators
- Credential dumping detection
- Parent-child process relationship analysis

### 4. AI Correlation Engine
- Uses Claude AI (Anthropic) for intelligent analysis
- Correlates findings across all modules
- Generates attack narrative reconstruction
- Provides risk assessment and recommendations
- Identifies Indicators of Compromise (IOCs)

### 5. Automated Reporting
- PDF report generation
- JSON export for integration
- Executive summary
- Detailed findings with evidence
- Risk scoring and recommendations

## 🛠️ Installation

### Prerequisites
- Python 3.8+
- pip (Python package manager)

### Setup

1. **Clone or download the project**
```bash
cd forensic-system
```

2. **Install dependencies**
```bash
pip install -r requirements.txt --break-system-packages
```

3. **Configure environment**
```bash
cp .env.template .env
# Edit .env and add your ANTHROPIC_API_KEY
```

4. **Run the application**
```bash
python app.py
```

5. **Access the web interface**
```
Open browser to: http://localhost:5000
```

## 📖 Usage Guide

### Step-by-Step Workflow

#### 1. Initialize a New Case
- Click "New Case" button
- A unique case ID will be generated

#### 2. Upload Evidence
- Click "Choose Files" and select:
  - Log files (.csv, .json, .txt, .log)
  - Memory dumps (for future integration)
  - Event logs (.evtx)
- Click "Upload"

#### 3. Build Timeline
- Click "1. Build Timeline"
- System will parse all uploaded files
- Creates unified chronological timeline
- View timeline in the Timeline tab

#### 4. Run Anti-Forensics Analysis
- Click "2. Anti-Forensics"
- Detects:
  - Suspicious log gaps
  - Mass deletion events
  - Timestamp manipulations
  - Log clearing attempts
- View results in Anti-Forensics tab

#### 5. Analyze Memory
- In Memory Analysis tab, paste process list JSON
- Click "Analyze Process List"
- System identifies:
  - Suspicious processes
  - Unusual paths
  - Hidden processes
  - Credential dumping tools
- View results with risk scores

#### 6. AI Correlation
- Click "4. AI Correlation"
- AI analyzes all findings
- Generates attack narrative
- Provides risk rating
- Lists IOCs and recommendations

#### 7. Generate Report
- Click "Generate Report"
- Creates PDF and JSON reports
- Download from the link provided

## 📁 Project Structure

```
forensic-system/
├── app.py                  # Main Flask application
├── config.py              # Configuration settings
├── requirements.txt       # Python dependencies
├── .env.template         # Environment variables template
│
├── modules/              # Core analysis modules
│   ├── timeline_engine.py      # Timeline creation
│   ├── anti_forensics.py       # Anti-forensics detection
│   ├── memory_analysis.py      # Memory analysis
│   ├── ai_engine.py           # AI correlation
│   └── report_generator.py    # Report generation
│
├── parsers/              # Log parsers (expandable)
│   ├── eventlog_parser.py
│   └── prefetch_parser.py
│
├── templates/            # HTML templates
│   └── index.html
│
├── static/              # Static assets
│   ├── css/
│   │   └── style.css
│   └── js/
│       └── app.js
│
├── uploads/             # Uploaded evidence files
├── reports/            # Generated reports
└── README.md          # This file
```

## 🔧 Configuration

Edit `config.py` to customize:

```python
# Analysis thresholds
LOG_GAP_THRESHOLD_MINUTES = 30
MASS_DELETION_THRESHOLD = 10
MASS_DELETION_WINDOW_MINUTES = 5

# Suspicious process indicators
SUSPICIOUS_PROCESS_NAMES = [...]
SUSPICIOUS_PATHS = [...]
```

## 🤖 AI Integration

The system uses Anthropic's Claude AI for:
- Pattern recognition in timelines
- Anti-forensics technique identification
- Memory analysis interpretation
- Correlation of findings
- Attack narrative generation

**To enable AI features:**
1. Get API key from https://console.anthropic.com/
2. Add to `.env` file:
   ```
   ANTHROPIC_API_KEY=sk-ant-...
   ```

**Note:** AI features are optional. The system works without AI but provides basic analysis instead of enhanced insights.

## 📊 Sample Data

Sample files are included in `uploads/`:
- `sample_log.csv` - Sample security log
- `sample_processes.json` - Sample process list

Use these to test the system functionality.

## 🔐 Security Considerations

- **API Keys**: Never commit `.env` file with real API keys
- **Sensitive Data**: Evidence files may contain sensitive information
- **Access Control**: Deploy behind authentication in production
- **Data Retention**: Implement evidence retention policies
- **Network Security**: Use HTTPS in production environments

## 🚀 Future Enhancements

Planned features:
- [ ] Real Volatility integration for memory dumps
- [ ] Windows Event Log (.evtx) native parsing
- [ ] Prefetch file analysis
- [ ] Registry analysis
- [ ] Network packet capture analysis
- [ ] Multi-case comparison
- [ ] Export to MISP/STIX formats
- [ ] Real-time monitoring mode
- [ ] User authentication
- [ ] API for integration

## 📝 API Endpoints

### Case Management
- `POST /api/new-case` - Initialize new investigation
- `GET /api/case-info` - Get current case info

### Evidence Processing
- `POST /api/upload` - Upload evidence files
- `POST /api/process-timeline` - Build timeline

### Analysis
- `GET /api/timeline` - Get unified timeline
- `POST /api/analyze-anti-forensics` - Run anti-forensics analysis
- `POST /api/analyze-memory` - Analyze memory/processes
- `POST /api/ai-analysis` - Run AI correlation

### Reporting
- `POST /api/generate-report` - Generate investigation report
- `GET /api/download-report/<filename>` - Download report

## 🐛 Troubleshooting

### Common Issues

**1. Module import errors**
```bash
pip install -r requirements.txt --break-system-packages
```

**2. AI analysis not working**
- Check ANTHROPIC_API_KEY in `.env`
- Verify API key is valid
- System will use fallback analysis if AI unavailable

**3. File upload fails**
- Check file extension is in ALLOWED_EXTENSIONS
- Verify file size < 500MB
- Ensure uploads/ directory exists

**4. PDF generation fails**
```bash
pip install reportlab --break-system-packages
```

## 📚 References

- [Volatility Framework](https://www.volatilityfoundation.org/)
- [SANS Forensics](https://digital-forensics.sans.org/)
- [Anthropic Claude API](https://docs.anthropic.com/)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)

## 📄 License

This is an educational project. Use responsibly and only on systems you own or have permission to analyze.

## 🤝 Contributing

This is a learning project. Feel free to extend it with:
- Additional log parsers
- More forensic analysis modules
- Enhanced AI prompts
- Additional report formats
- Integration with forensic tools

## ⚠️ Disclaimer

This tool is for educational and authorized forensic investigation purposes only. Users are responsible for complying with all applicable laws and regulations. Always obtain proper authorization before analyzing systems.

---

**Built with**: Python, Flask, Bootstrap, Claude AI, ReportLab

**Author**: Forensic Investigation System Team
**Version**: 1.0.0
**Last Updated**: February 2024
