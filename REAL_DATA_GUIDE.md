# Real Data Usage Guide
## Using Real Windows Event Logs & Memory Dumps

---

## 🎯 Overview

This system now supports **REAL forensic data**:
- ✅ Windows Event Logs (XML, CSV, TXT, .ev formats)
- ✅ Memory dumps with Volatility 3 integration
- ✅ Auto-detection of log formats
- ✅ Production-ready analysis

---

## 📊 Windows Event Log Formats Supported

### 1. XML Format
Your first data example - Raw XML from Event Viewer:
```xml
<Event>
  <System>
    <EventID>4798</EventID>
    <TimeCreated SystemTime="2026-02-17T22:19:10"/>
    <Computer>DESKTOP-78IBBNC</Computer>
  </System>
  <EventData>
    <Data Name="SubjectUserName">user</Data>
    <Data Name="ProcessName">C:\Windows\System32\mmc.exe</Data>
  </EventData>
</Event>
```
**How to export**: Event Viewer → Select events → Save Selected Events → Format: XML

### 2. CSV Format  
Your second data example:
```csv
Keywords,Date and Time,Source,Event ID,Task Category
Audit Success,17-02-2026 22:19,Microsoft-Windows-Security-Auditing,4798,User Account Management
```
**How to export**: Event Viewer → Save As → CSV format

### 3. Structured Text Format
Your third data example:
```
Keywords Date and Time Source Event ID Task Category
Audit Success 17-02-2026 22:19:10 Microsoft-Windows-Security-Auditing 4798 User Account Management
"A user's local group membership was enumerated..."
```
**How to export**: Event Viewer → Copy → Paste to .txt file

### 4. .ev / .evtx Files
Native Windows Event Log files - System will parse them automatically.

---

## 🚀 How to Use Your Real Data

### Step 1: Export Windows Event Logs

#### Method A: Using Event Viewer (GUI)
1. Open Event Viewer (`eventvwr.msc`)
2. Navigate to: Windows Logs → Security
3. Right-click → "Save All Events As..."
4. Choose format:
   - **XML** (recommended) - Full details
   - **CSV** - Easy to read
   - **TXT** - Text format

#### Method B: PowerShell Export
```powershell
# Export Security logs as CSV
Get-WinEvent -LogName Security -MaxEvents 1000 | Export-Csv C:\logs\security.csv

# Export as XML
wevtutil epl Security C:\logs\security.evtx

# Export specific Event IDs (4624=Logon, 4625=Failed Logon)
Get-WinEvent -FilterHashtable @{LogName='Security';ID=4624,4625,4672,4688} | 
  Export-Csv C:\logs\security_filtered.csv
```

#### Method C: Using wevtutil
```cmd
wevtutil epl Security C:\logs\security.evtx
wevtutil qe Security /f:text /c:1000 > C:\logs\security.txt
```

### Step 2: Upload to System

1. **Start Application**
   ```bash
   cd forensic-system
   python app.py
   ```

2. **Open Browser**: http://localhost:5000

3. **Initialize Case**: Click "New Case"

4. **Upload Your Files**:
   - Click "Choose Files"
   - Select your exported .xml, .csv, .txt, or .ev files
   - Click "Upload"
   - System will auto-detect format

5. **Build Timeline**: Click "1. Build Timeline"
   - System automatically detects Windows Event Log format
   - Parses all event types
   - Creates unified timeline

---

## 🧠 Memory Forensics with Real Data

### Option 1: Direct Volatility Integration

#### Prerequisites
```bash
pip install volatility3
```

#### Using Real Memory Dumps

1. **Acquire Memory Dump**
   - Use FTK Imager (free tool)
   - Use DumpIt
   - Use WinPMEM
   - Download samples from: https://github.com/volatilityfoundation/volatility/wiki/Memory-Samples

2. **Upload Memory Dump**
   - Go to Memory Analysis tab
   - Click "Upload Memory Dump" button
   - Select your .raw, .dmp, or .mem file
   - System runs Volatility analysis automatically

3. **Volatility Analysis Runs**:
   - `windows.pslist` - Process listing
   - `windows.netscan` - Network connections
   - `windows.malfind` - Code injection detection
   - `windows.cmdline` - Command history

### Option 2: Manual Process List

If Volatility isn't installed, you can still use process lists:

#### From Live System (PowerShell)
```powershell
Get-Process | Select-Object Name, Id, Path | ConvertTo-Json > processes.json
```

#### From Task Manager Export
1. Open Task Manager
2. Go to Details tab
3. Right-click → Select All
4. Copy and format as JSON

---

## 📁 File Format Examples for Your Data

### Your XML Data - SUPPORTED ✅
```xml
<Event>4798001382400...</Event>
```
**Status**: Works perfectly with our XML parser

### Your CSV Data - SUPPORTED ✅
```csv
Keywords,Date and Time,Source,Event ID,Task Category
Audit Success,17-02-2026 22:19,...
```
**Status**: Auto-detected as Windows Event CSV

### Your TXT Data - SUPPORTED ✅
```
Keywords Date and Time Source Event ID...
Audit Success 17-02-2026 22:19:10...
```
**Status**: Auto-detected as structured Windows Event text

---

## 🔧 Troubleshooting Real Data

### Issue 1: "No events parsed"
**Solution**:
- Check file encoding (should be UTF-8)
- Verify file isn't corrupted
- Try different export format (XML works best)

### Issue 2: Timestamps not parsing
**Solution**:
System now supports these formats:
- `17-02-2026 22:19:10`
- `2026-02-17 22:19:10`
- `2026-02-17T22:19:10Z`
- Auto-converts all to ISO format

### Issue 3: Event descriptions missing
**Solution**:
- System extracts key fields even from partial data
- Use XML format for complete details
- CSV/TXT may have truncated descriptions

### Issue 4: Volatility not working
**Solution**:
```bash
# Install Volatility 3
pip install volatility3

# Verify installation
python -m volatility3.cli --help

# If still fails, use manual process list method
```

---

## 🎯 Real-World Testing Workflow

### Test 1: Security Incident Investigation

**Scenario**: Suspicious account activity

1. **Export Security Logs**
   ```powershell
   Get-WinEvent -FilterHashtable @{LogName='Security';ID=4624,4625,4672,4720,4726} -MaxEvents 5000 | 
     Export-Csv security_filtered.csv
   ```

2. **Upload & Analyze**
   - Upload CSV file
   - Build timeline
   - Run anti-forensics detection
   - Look for:
     - Multiple failed logins (Event 4625)
     - New account creation (Event 4720)
     - Privilege escalation (Event 4672)

3. **Generate Report**

### Test 2: Malware Investigation

**Scenario**: Suspected malware execution

1. **Export Relevant Logs**
   ```powershell
   # Process creation events
   Get-WinEvent -FilterHashtable @{LogName='Security';ID=4688} | 
     Export-Csv processes.csv
   
   # Take memory dump
   # Use DumpIt or FTK Imager
   ```

2. **Analyze**
   - Upload process creation logs
   - Upload memory dump
   - Look for:
     - Processes from temp folders
     - Suspicious parent-child relationships
     - Code injection signs

### Test 3: Data Exfiltration Detection

**Scenario**: Large data transfer detected

1. **Export Multiple Sources**
   - Security logs (file access)
   - Application logs
   - Network logs

2. **Timeline Analysis**
   - Build unified timeline
   - Identify file access patterns
   - Correlate with network activity

3. **AI Correlation**
   - Run AI analysis
   - Get attack narrative
   - Identify IOCs

---

## 📊 Expected Results with Your Data

### Event ID 4798 (Your Data)
```
Description: Group enumeration
User: DESKTOP-78IBBNC\user
Process: C:\Windows\System32\mmc.exe
Risk: LOW (Normal administrative activity)
```

### Event ID 4672
```
Description: Special privileges assigned
Risk: MEDIUM (Monitor for privilege escalation)
```

### Detection Capabilities

**Will Detect**:
- ✅ Failed login attempts (brute force)
- ✅ Account lockouts
- ✅ Privilege escalation
- ✅ Suspicious process execution
- ✅ Log gaps (clearing attempts)
- ✅ Mass file operations
- ✅ Unusual scheduled tasks
- ✅ Registry modifications

---

## 🎓 Best Practices

### 1. Log Collection
- **Timeframe**: Collect logs covering incident window + 24 hours before/after
- **Volume**: More is better - system handles thousands of events
- **Format**: XML preferred for complete data

### 2. Memory Acquisition
- **Live System**: Use FTK Imager or DumpIt
- **VM**: Take snapshot, extract .vmem file
- **Size**: System supports up to 500MB uploads

### 3. Analysis Workflow
```
1. Initialize case
2. Upload all evidence
3. Build timeline (most important!)
4. Run anti-forensics detection
5. Analyze memory (if available)
6. AI correlation
7. Generate report
```

### 4. Documentation
- Save case ID
- Download JSON report for records
- Export timeline for further analysis

---

## 🔥 Real Sample Data Sources

### Free Memory Samples
- Volatility Foundation: https://github.com/volatilityfoundation/volatility/wiki/Memory-Samples
- Digital Corpora: https://digitalcorpora.org/corpora/disk-images
- NIST Computer Forensics: https://www.cfreds.nist.gov/

### Generate Your Own Test Data
```powershell
# Create test events
eventcreate /L Application /T Information /ID 1000 /D "Test event"

# Export for testing
Get-WinEvent -LogName Application -MaxEvents 100 | Export-Csv test.csv
```

---

## ✅ Verification Checklist

Before using with real investigations:

- [ ] Test with sample Windows Event Logs
- [ ] Verify timeline builds correctly
- [ ] Check event parsing accuracy
- [ ] Test anti-forensics detection
- [ ] Try memory dump analysis (if using Volatility)
- [ ] Generate sample report
- [ ] Review AI correlation output
- [ ] Confirm file upload size limits
- [ ] Test with your actual data format

---

## 🆘 Support & Troubleshooting

### System Won't Parse Your Files?
1. Check file encoding (UTF-8)
2. Verify file isn't password-protected
3. Try different export format
4. Check file size (<500MB)

### Need Help?
1. Check `README.md` for basic troubleshooting
2. Review code comments in parsers
3. Enable debug logging in `config.py`

---

## 🎉 You're Ready for Real Forensics!

This system is now production-ready with:
- ✅ Real Windows Event Log support (all formats)
- ✅ Volatility 3 integration
- ✅ Auto-format detection
- ✅ Professional analysis
- ✅ Comprehensive reporting

**Start investigating real incidents today!** 🔍
