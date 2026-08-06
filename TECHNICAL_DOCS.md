# Technical Documentation

## System Architecture

### High-Level Overview

```
┌─────────────────────────────────────────────────────────────┐
│                        User Interface                        │
│                   (HTML + Bootstrap + JS)                    │
└─────────────────────┬───────────────────────────────────────┘
                      │
                      │ HTTP/JSON
                      ▼
┌─────────────────────────────────────────────────────────────┐
│                    Flask Web Server                          │
│                      (app.py)                                │
└──────┬──────────────┬──────────────┬──────────────┬─────────┘
       │              │               │              │
       ▼              ▼               ▼              ▼
┌──────────┐  ┌──────────────┐ ┌──────────┐ ┌──────────────┐
│Timeline  │  │Anti-Forensics│ │Memory    │ │AI Engine     │
│Engine    │  │Detector      │ │Analyzer  │ │(Claude)      │
└──────────┘  └──────────────┘ └──────────┘ └──────────────┘
       │              │               │              │
       └──────────────┴───────────────┴──────────────┘
                      │
                      ▼
              ┌───────────────┐
              │Report Generator│
              └───────────────┘
                      │
                      ▼
                  PDF Report
```

## Module Documentation

### 1. Timeline Engine (`timeline_engine.py`)

**Purpose:** Process and correlate events from multiple log sources

**Key Classes:**
- `TimelineEngine`: Main processing class

**Key Methods:**

```python
parse_csv_log(filepath)
```
- **Input:** Path to CSV file
- **Output:** Pandas DataFrame with normalized columns
- **Columns:** timestamp, source, event_type, description

```python
parse_text_log(filepath)
```
- **Input:** Path to text log file
- **Output:** Pandas DataFrame
- **Functionality:** Extracts timestamps using regex patterns

```python
merge_timelines(dataframes)
```
- **Input:** List of DataFrames
- **Output:** Unified sorted DataFrame
- **Sorting:** By timestamp, ascending

```python
detect_gaps(gap_threshold_minutes=30)
```
- **Input:** Gap threshold in minutes
- **Output:** List of suspicious gaps
- **Logic:** Flags gaps > threshold between consecutive events

```python
detect_mass_events(event_keyword, threshold, window_minutes)
```
- **Input:** Keyword, count threshold, time window
- **Output:** List of mass events
- **Logic:** Groups events by time window, flags if count > threshold

**Timestamp Extraction Patterns:**
1. `YYYY-MM-DD HH:MM:SS`
2. `MM/DD/YYYY HH:MM:SS`
3. `DD-Mon-YYYY HH:MM:SS`

### 2. Anti-Forensics Detector (`anti_forensics.py`)

**Purpose:** Detect evidence tampering and anti-forensic techniques

**Key Classes:**
- `AntiForensicsDetector`: Main detection class

**Detection Methods:**

```python
detect_timestamp_manipulation(timeline_df)
```
**Checks:**
- Future timestamps (timestamp > current_time)
- Timestamp clustering (many events at exact same time)
- Round-number patterns (>15% at exact hour marks)

```python
detect_log_tampering_indicators(timeline_df, gaps)
```
**Checks:**
- Large gaps (>2 hours)
- Event ID gaps (missing sequential IDs)

```python
detect_file_system_anomalies(timeline_df)
```
**Checks:**
- Wiping tool keywords: wipe, shred, ccleaner, bleachbit
- Mass deletion events (>50 deletions)

```python
calculate_tampering_risk_score(anomalies)
```
**Scoring:**
- LOW: 5 points
- MEDIUM: 15 points
- HIGH: 30 points
- CRITICAL: 50 points
- Cap: 100 points

### 3. Memory Analyzer (`memory_analysis.py`)

**Purpose:** Analyze process lists for suspicious activity

**Key Classes:**
- `MemoryAnalyzer`: Main analysis class

**Detection Methods:**

```python
detect_suspicious_processes(process_df)
```
**Checks:**
- Known malicious names: mimikatz, pwdump, netcat, meterpreter
- Suspicious paths: temp, downloads, recycle
- Missing path (possible injection)
- Unusual extensions: .tmp, .dat, .dll
- Random-looking names

```python
detect_process_anomalies(process_df)
```
**Checks:**
- Unusual parent-child relationships
  - explorer.exe → cmd.exe/powershell.exe
  - Office apps → cmd.exe/powershell.exe
  - Browsers → cmd.exe/powershell.exe
- Multiple instances of single-instance processes
  - csrss.exe, wininit.exe, services.exe

```python
detect_hidden_processes(process_df)
```
**Checks:**
- Processes without path information
- Potential code injection indicators

### 4. AI Engine (`ai_engine.py`)

**Purpose:** Provide intelligent analysis and correlation

**Key Classes:**
- `AIEngine`: AI integration class

**Analysis Methods:**

```python
analyze_timeline(timeline_summary, gaps, mass_events)
```
**Provides:**
- Timeline pattern analysis
- Suspicious sequence identification
- Risk assessment
- Recommended actions

```python
analyze_anti_forensics(anomalies, risk_score)
```
**Provides:**
- Tampering technique evaluation
- Attacker sophistication assessment
- Evidence reliability analysis

```python
analyze_memory(suspicious_procs, anomalies, risk_score)
```
**Provides:**
- Malware identification
- Credential dumping indicators
- Code injection signs

```python
correlate_findings(timeline_analysis, af_analysis, memory_analysis, overall_risk)
```
**Provides:**
- Attack reconstruction narrative
- Comprehensive threat assessment
- Impact summary
- Prioritized recommendations
- Confidence level

**Fallback Behavior:**
- If API key not available, uses template-based analysis
- Graceful degradation to basic analysis mode

### 5. Report Generator (`report_generator.py`)

**Purpose:** Generate professional PDF forensic reports

**Key Classes:**
- `ReportGenerator`: PDF generation class

**Report Sections:**

1. **Title Page**
   - Case ID
   - Generation timestamp
   - Classification

2. **Executive Summary**
   - Overall risk score
   - Key findings summary
   - Event counts

3. **Timeline Analysis**
   - Total events
   - Time range
   - Suspicious gaps table
   - AI analysis

4. **Anti-Forensics Analysis**
   - Risk score
   - Anomaly list
   - AI evaluation

5. **Memory Analysis**
   - Suspicious processes
   - Risk score
   - AI threat assessment

6. **Comprehensive Assessment**
   - AI correlation findings
   - Attack narrative

7. **Recommendations**
   - Risk-based action items
   - Prioritized by severity

**Styling:**
- Professional layout
- Color-coded severity levels
- Tables for structured data
- Clear hierarchy

## API Endpoints

### GET `/`
**Purpose:** Serve main dashboard
**Response:** HTML page

### POST `/upload`
**Purpose:** Handle file uploads
**Body:**
```json
{
  "files[]": [File objects],
  "file_types": "logs" | "memory"
}
```
**Response:**
```json
{
  "message": "N file(s) uploaded successfully",
  "files": [
    {
      "filename": "timestamped_filename",
      "filepath": "/absolute/path",
      "type": "logs" | "memory"
    }
  ]
}
```

### POST `/analyze`
**Purpose:** Run forensic analysis
**Body:**
```json
{
  "files": [
    {
      "filepath": "/path/to/file",
      "type": "logs" | "memory"
    }
  ]
}
```
**Response:**
```json
{
  "message": "Analysis complete",
  "case_id": "CASE_YYYYMMDD_HHMMSS",
  "results": {
    "timeline": {...},
    "anti_forensics": {...},
    "memory": {...},
    "correlation": "...",
    "overall_risk_score": 0-100
  }
}
```

### GET `/report/<case_id>`
**Purpose:** Generate and download PDF report
**Response:** PDF file download

### GET `/results/<case_id>`
**Purpose:** Retrieve analysis results
**Response:** JSON results object

### GET `/health`
**Purpose:** Health check
**Response:**
```json
{
  "status": "healthy",
  "timestamp": "ISO-8601 timestamp"
}
```

## Data Flow

### Upload Phase
1. User selects files
2. Files uploaded via FormData
3. Server saves to uploads/ with timestamp prefix
4. File metadata stored in memory
5. UI updated with file list

### Analysis Phase
1. User initiates analysis
2. Server processes each file by type
3. Timeline engine merges log files
4. Detectors run on unified timeline
5. Memory analyzer processes process lists
6. AI engine correlates all findings
7. Results cached in memory
8. JSON response sent to client

### Reporting Phase
1. User requests report
2. Server retrieves cached results
3. Report generator creates PDF
4. PDF saved to reports/
5. File sent as download

## Configuration Options

### File Upload Settings
```python
MAX_CONTENT_LENGTH = 500 * 1024 * 1024  # 500MB
ALLOWED_EXTENSIONS = {
    'evtx', 'csv', 'txt', 'log',
    'raw', 'mem', 'dmp'
}
```

### Analysis Thresholds
```python
LOG_GAP_THRESHOLD_MINUTES = 30
MASS_DELETION_THRESHOLD = 10
MASS_DELETION_WINDOW_MINUTES = 5
```

### Risk Levels
```python
RISK_LEVELS = {
    'LOW': (0, 30),
    'MEDIUM': (31, 60),
    'HIGH': (61, 85),
    'CRITICAL': (86, 100)
}
```

### AI Settings
```python
AI_MODEL = 'claude-sonnet-4-20250514'
AI_MAX_TOKENS = 4000
```

## Security Considerations

### Input Validation
- Filename sanitization via `secure_filename()`
- File extension whitelist
- Size limits enforced

### Data Storage
- Temporary uploads folder
- Case results cached in memory (not persisted)
- Reports stored temporarily

### API Security
- API key stored in environment variables
- Not exposed in frontend code
- Graceful handling of missing keys

## Performance Optimization

### Memory Management
- Large files processed in chunks
- DataFrames optimized with dtypes
- Text descriptions limited to 500 chars

### Processing Speed
- Pandas vectorized operations
- Minimal regex usage
- Efficient timestamp parsing

### Scalability Limits
- Single-server architecture
- In-memory result storage
- No database backend
- Recommended: <1000 events per timeline

## Error Handling

### File Processing
- Try-catch on all file operations
- Graceful handling of malformed data
- Error messages returned to user

### Analysis Failures
- Individual module failures don't crash system
- Partial results returned when possible
- Fallback to basic analysis if AI unavailable

### API Errors
- HTTP status codes for different error types
- Detailed error messages in development
- Traceback included for debugging

## Testing Recommendations

### Unit Tests
```python
# Timeline engine
test_csv_parsing()
test_text_log_parsing()
test_gap_detection()
test_mass_event_detection()

# Anti-forensics
test_future_timestamp_detection()
test_clustering_detection()
test_tampering_risk_score()

# Memory analyzer
test_suspicious_process_detection()
test_process_anomaly_detection()
```

### Integration Tests
```python
test_full_analysis_pipeline()
test_report_generation()
test_file_upload_and_analyze()
```

### Sample Data Tests
```python
test_with_sample_logs()
test_with_sample_processes()
test_with_mixed_evidence()
```

## Deployment Notes

### Development Mode
```bash
python app.py
```
- Debug mode enabled
- Auto-reload on code changes
- Detailed error pages

### Production Mode
```bash
gunicorn -w 4 -b 0.0.0.0:5000 app:app
```
- Multiple workers
- Better performance
- Production-grade error handling

### Docker Deployment
```dockerfile
FROM python:3.9
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . /app
WORKDIR /app
CMD ["python", "app.py"]
```

## Future Enhancement Ideas

### Database Integration
- SQLite for case persistence
- PostgreSQL for multi-user
- Result caching and retrieval

### Real Volatility Integration
```python
import volatility3
# Actual memory dump processing
```

### Advanced Timeline Features
- Super timeline generation
- MACB timestamps (Modified, Accessed, Changed, Born)
- Filesystem timeline correlation

### Enhanced Detection
- Machine learning anomaly detection
- Behavioral analysis
- Network traffic correlation
- Registry analysis

### Scalability Improvements
- Celery for async processing
- Redis for result caching
- Docker containerization
- Kubernetes orchestration

## Troubleshooting Guide

### Common Issues

**Issue:** "Module not found"
**Solution:** `pip install -r requirements.txt`

**Issue:** "Permission denied on uploads/"
**Solution:** `chmod 755 uploads/`

**Issue:** "AI analysis unavailable"
**Solution:** Set ANTHROPIC_API_KEY environment variable

**Issue:** "Out of memory"
**Solution:** Process smaller files or increase system RAM

**Issue:** "Report generation fails"
**Solution:** Check reportlab installation, verify write permissions

## Code Style Guide

### Python
- PEP 8 compliance
- Type hints where appropriate
- Docstrings for all functions
- Clear variable names

### JavaScript
- ES6+ syntax
- Async/await for API calls
- Clear function names
- Comments for complex logic

### HTML/CSS
- Bootstrap conventions
- Semantic HTML5
- Responsive design
- Accessible components

---

**Document Version:** 1.0
**Last Updated:** February 2024
