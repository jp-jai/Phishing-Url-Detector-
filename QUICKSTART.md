# Quick Start Guide

## Installation (5 minutes)

### Option 1: Quick Start
```bash
cd forensic-system
pip install -r requirements.txt --break-system-packages
python app.py
```

### Option 2: With Virtual Environment (Recommended)
```bash
cd forensic-system
chmod +x run.sh
./run.sh
```

## First Investigation (10 minutes)

### 1. Start Application
- Open browser to `http://localhost:5000`
- You'll see the dashboard

### 2. Initialize Case
- Click "New Case" button
- Case ID will be displayed (e.g., CASE-20240217-143022)

### 3. Test with Sample Data

#### Upload Sample Log
1. Click "Choose Files"
2. Select `uploads/sample_log.csv`
3. Click "Upload"
4. You should see upload confirmation

#### Build Timeline
1. Click "1. Build Timeline"
2. Wait for processing (~5 seconds)
3. Check Timeline tab - you'll see 15 events
4. Metrics will show:
   - Total Events: 15
   - Time span and sources

#### Run Anti-Forensics Analysis
1. Click "2. Anti-Forensics"
2. System will detect:
   - 3 file deletion events (suspicious)
   - Potential log gaps
3. Check Anti-Forensics tab for detailed findings

#### Test Memory Analysis
1. Go to Memory Analysis tab
2. Copy content from `uploads/sample_processes.json`
3. Paste into text area
4. Click "Analyze Process List"
5. System will detect:
   - powershell.exe with no parent
   - mimikatz.exe (credential dumping tool)
   - Suspicious .exe in temp folder
   - Hidden cmd.exe process

#### AI Correlation (Optional - requires API key)
1. Add your ANTHROPIC_API_KEY to .env file
2. Click "4. AI Correlation"
3. AI will:
   - Correlate all findings
   - Generate attack narrative
   - Provide risk rating
   - List IOCs and recommendations

#### Generate Report
1. Click "Generate Report"
2. Download PDF report
3. Review comprehensive findings

## Understanding the Dashboard

### Left Sidebar
- **Case Management**: Create new cases, view case info
- **Upload Evidence**: Upload log files for analysis
- **Analysis Pipeline**: Step-by-step analysis workflow

### Main Area
- **Metrics Row**: Quick overview (events, anomalies, risk)
- **Tabs**: Different analysis views
  - Timeline: Chronological events
  - Anti-Forensics: Detected anomalies
  - Memory: Process analysis
  - AI Insights: Correlated findings

### Workflow
```
New Case → Upload Files → Build Timeline → 
Anti-Forensics → Memory Analysis → AI Correlation → 
Generate Report
```

## Sample Investigation Scenarios

### Scenario 1: Data Exfiltration Investigation
**Evidence**: Log showing mass file access followed by network connections

1. Upload log file
2. Build timeline
3. Look for:
   - Multiple file access events
   - Network connections to external IPs
   - Unusual process activity

### Scenario 2: Malware Analysis
**Evidence**: Memory dump with process list

1. Upload/paste process list
2. Run memory analysis
3. Identify:
   - Processes in unusual locations
   - Suspicious parent-child relationships
   - Known malware tools

### Scenario 3: Log Tampering Detection
**Evidence**: System logs with potential manipulation

1. Upload logs
2. Build timeline
3. Run anti-forensics detection
4. Check for:
   - Log gaps
   - Mass deletions
   - Timestamp inconsistencies

## Tips for Effective Analysis

### Timeline Analysis
- Sort events chronologically
- Look for unusual sequences
- Identify time gaps
- Note source diversity

### Anti-Forensics Detection
- **High-severity findings**: Investigate immediately
- **Medium-severity**: Correlate with other evidence
- **Log gaps**: Check if normal (maintenance) or suspicious

### Memory Analysis
- Focus on HIGH severity processes first
- Investigate processes with:
  - No parent process
  - Running from temp folders
  - Unknown/hidden paths
- Cross-reference with timeline events

### AI Insights
- Use AI narrative to understand attack flow
- IOCs can be used for:
  - Threat hunting
  - SIEM rules
  - Network monitoring
- Follow recommendations for remediation

## Troubleshooting

### "No active case" error
**Solution**: Click "New Case" first

### Timeline shows 0 events
**Solution**: 
- Check if files uploaded correctly
- Verify file format (CSV, JSON, TXT)
- Check if timestamp column exists

### AI analysis fails
**Solution**:
- Verify ANTHROPIC_API_KEY in .env
- Check internet connection
- System will use fallback analysis if AI unavailable

### Report generation fails
**Solution**:
- Ensure all analysis steps completed
- Check reports/ directory exists
- Verify write permissions

## Next Steps

### Expand Your Analysis
1. Create custom log parsers for your systems
2. Add more suspicious process indicators
3. Customize risk scoring thresholds
4. Integrate with existing SIEM

### Advanced Features
1. Modify AI prompts for better analysis
2. Add custom report sections
3. Export to other formats (MISP, STIX)
4. Automate recurring analyses

### Learning Resources
- SANS Digital Forensics courses
- Memory forensics with Volatility
- Log analysis techniques
- Incident response procedures

## Getting Help

- Check README.md for detailed documentation
- Review code comments for module details
- Examine sample files for format examples
- Test with known-good and known-bad samples

## Security Reminder

⚠️ **IMPORTANT**: 
- Only analyze systems you own or have authorization for
- Handle evidence data securely
- Maintain chain of custody
- Document all analysis steps
- Never share sensitive findings publicly

---

Happy Investigating! 🔍
