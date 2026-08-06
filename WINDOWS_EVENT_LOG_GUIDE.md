# Windows Event Log Support - Update Guide

## 🔧 What Was Fixed

Your system wasn't working because it couldn't parse **Windows Event Log** formats. I've now added complete support for:

1. ✅ **XML format** (Event Viewer export as XML)
2. ✅ **CSV format** (Tab-delimited Event Viewer export)
3. ✅ **TXT format** (Text export with structured data)
4. ✅ **.evtx exports** (converted to XML/CSV)

---

## 📁 Files You Need to Replace

### STEP 1: Replace These Files

**Replace the original `app.py` with:**
```
app_updated.py → rename to → app.py
```

**Replace the original timeline engine:**
```
modules/timeline_engine_updated.py → rename to → modules/timeline_engine.py
```

### STEP 2: Add New Parser Files

Copy these new files to your `parsers/` directory:
- `windows_event_xml_parser.py` ✅ NEW
- `windows_event_text_parser.py` ✅ NEW

---

## 🚀 Quick Fix Commands

```bash
# Navigate to your project
cd forensic-system

# Backup originals
cp app.py app.py.backup
cp modules/timeline_engine.py modules/timeline_engine.py.backup

# Replace with updated versions
mv app_updated.py app.py
mv modules/timeline_engine_updated.py modules/timeline_engine.py

# New parsers are already in parsers/ directory

# Restart application
python app.py
```

---

## 📊 Your Data Formats - Now Supported!

### Format 1: XML (Your First Example)
```xml
<Event>
  <System>
    <EventID>4798</EventID>
    <TimeCreated SystemTime="2026-02-17T22:19:00"/>
    <Computer>DESKTOP-78IBBNC</Computer>
  </System>
  <EventData>
    <Data Name="SubjectUserName">user</Data>
    ...
  </EventData>
</Event>
```
**How to use:**
- Save as `.xml` file
- Upload to system
- Will be automatically parsed ✅

### Format 2: CSV (Tab-Delimited)
```
Keywords	Date and Time	Source	Event ID	Task Category
Audit Success	17-02-2026 22:19	Microsoft-Windows-Security-Auditing	4798	User Account Management
```
**How to use:**
- Save as `.csv` file
- Upload to system
- Parser detects tab delimiter automatically ✅

### Format 3: TXT (Structured Text)
```
Keywords Date and Time Source Event ID Task Category
Audit Success 17-02-2026 22:19:10 Microsoft-Windows-Security-Auditing 4798 User Account Management
```
**How to use:**
- Save as `.txt` file
- Upload to system
- Parsed as structured text ✅

### Format 4: .evtx (Event Viewer)
Windows native format - export as XML or CSV first.

**Export from Event Viewer:**
1. Open Event Viewer
2. Right-click on Security log
3. Select "Save All Events As..."
4. Choose format: XML or CSV (recommended)
5. Upload the exported file ✅

---

## 🎯 Step-by-Step Usage with Your Real Data

### Method 1: Direct File Upload

1. **Export from Windows Event Viewer**
   ```
   Event Viewer → Security → Save All Events As → CSV
   ```

2. **Start Your System**
   ```bash
   python app.py
   ```

3. **Upload Your File**
   - Go to http://localhost:5000
   - Click "New Case"
   - Click "Choose Files"
   - Select your exported CSV/XML/TXT file
   - Click "Upload"

4. **Process Timeline**
   - Click "1. Build Timeline"
   - System will detect format automatically
   - Timeline will populate with all events

5. **Run Analysis**
   - Continue with Anti-Forensics, Memory, AI steps
   - Generate report

### Method 2: Copy-Paste Your Data

If you have the data as text:

1. **Save to File**
   ```bash
   # Create new file
   nano my_events.csv
   # Paste your data
   # Save (Ctrl+X, Y, Enter)
   ```

2. **Upload the File**
   - Follow steps above

---

## 🔍 What the New Parsers Do

### Windows Event XML Parser (`windows_event_xml_parser.py`)
- Parses XML Event Log structure
- Extracts: EventID, Timestamp, Computer, EventData
- Handles nested XML elements
- Builds human-readable descriptions

**Supported Event IDs:**
- 4624: Successful logon
- 4625: Failed logon
- 4672: Special privileges
- 4798: Group membership enumeration
- And many more...

### Windows Event Text Parser (`windows_event_text_parser.py`)
- Handles CSV exports (tab or comma delimited)
- Parses TXT files with structured data
- Extracts timestamp in multiple formats
- Parses event descriptions for key fields:
  - Security ID
  - Account Name
  - Process ID
  - Process Name
  - Logon ID

---

## 📋 Supported Event Log Fields

The system now extracts and displays:

| Field | Description | Example |
|-------|-------------|---------|
| Event ID | Windows Event ID | 4798, 4624, 4672 |
| Timestamp | Date and time | 17-02-2026 22:19:10 |
| Source | Event source | Microsoft-Windows-Security-Auditing |
| Keywords | Event type | Audit Success, Audit Failure |
| Category | Task category | User Account Management, Logon |
| Security ID | User SID | DESKTOP-78IBBNC\user |
| Account Name | Username | user |
| Process ID | PID | 0x4620 |
| Process Name | Executable path | C:\Windows\System32\mmc.exe |
| Description | Full event text | Complete event details |

---

## 🎨 Enhanced Timeline View

After processing your Windows Event Logs, you'll see:

```
Timeline Tab:
┌──────────────────┬────────────────┬──────────┬───────────────────────┐
│ Timestamp        │ Source         │ Event ID │ Description           │
├──────────────────┼────────────────┼──────────┼───────────────────────┤
│ 2026-02-17 22:46 │ Windows Event  │ 4672     │ Special privileges... │
│ 2026-02-17 22:19 │ Windows Event  │ 4798     │ Group enumeration...  │
│ 2026-02-17 22:18 │ Windows Event  │ 4624     │ Successful logon...   │
└──────────────────┴────────────────┴──────────┴───────────────────────┘
```

---

## 🔬 Advanced Analysis on Windows Events

### Anti-Forensics Detection
Now detects:
- ✅ Log clearing (Event ID 1102, 1100)
- ✅ Audit policy changes
- ✅ Suspicious time gaps in security logs
- ✅ Mass deletion of events

### Memory Analysis
Correlates with Event Logs:
- Process creation (Event ID 4688)
- Process termination (Event ID 4689)
- DLL loading events

### AI Correlation
Enhanced prompts for Windows Events:
- Recognizes common attack patterns
- Identifies privilege escalation
- Detects lateral movement
- Flags credential theft attempts

---

## 🐛 Troubleshooting

### Problem: "No timestamp column found"
**Solution:** 
- Ensure your CSV has "Date and Time" or similar column
- Try exporting from Event Viewer again with CSV format
- Use XML format instead

### Problem: "XML parsing error"
**Solution:**
- Check if file is valid XML
- Ensure XML tags are properly closed
- Try re-exporting from Event Viewer

### Problem: "No events parsed"
**Solution:**
1. Check file encoding (should be UTF-8)
2. Verify file is not empty
3. Check file extension matches content
4. Look at browser console for errors

### Problem: Events showing wrong timestamps
**Solution:**
- Parser now handles multiple date formats
- If still wrong, dates should be in format: DD-MM-YYYY HH:MM:SS
- Can manually edit CSV before upload

---

## 📊 Testing with Sample Data

I've included a real sample file: `uploads/real_windows_events.csv`

**Test it:**
```bash
# Start system
python app.py

# In browser:
1. New Case
2. Upload: uploads/real_windows_events.csv
3. Build Timeline
4. Check results - should show 5 events
```

---

## 🎓 Understanding Your Event Logs

### Event ID 4798: Group Membership Enumeration
**What it means:** Someone/something checked what groups a user belongs to
**Suspicious if:** Happening frequently, from unusual processes
**In your data:** Happening from mmc.exe and explorer.exe (likely normal admin activity)

### Event ID 4624: Successful Logon
**What it means:** User successfully logged in
**Suspicious if:** Unusual times, unusual locations, unusual logon types
**In your data:** Logon type 7 (unlock) - normal user activity

### Event ID 4672: Special Privileges
**What it means:** Admin/elevated privileges were assigned
**Suspicious if:** Assigned to unexpected users, unusual times
**In your data:** Standard privileges (SeBackupPrivilege, etc.) - normal

---

## 🚀 Next Steps

### 1. Export More Event Logs
```
Event Viewer → Security → Filter Current Log
- Event IDs: 4624, 4625, 4648, 4672, 4688, 4689, 4698, 4702
- Save as XML or CSV
```

### 2. Combine Multiple Logs
- Upload multiple CSV/XML files
- System merges into single timeline
- Correlates events across sources

### 3. Add Process List
- Export running processes: `tasklist /v > processes.txt`
- Parse in Memory Analysis tab
- Correlate with Event ID 4688 (process creation)

### 4. Generate Report
- After all analysis complete
- PDF report includes Windows Event findings
- Shows attack timeline with actual events

---

## 📝 Event Viewer Export Instructions

### Export Security Logs (CSV - Recommended):
```
1. Win + R → eventvwr.msc
2. Expand: Windows Logs → Security
3. Right-click Security → Save All Events As
4. File name: security_events.csv
5. Save as type: Text (Tab delimited)
6. Click Save
7. Upload to forensic system
```

### Export Security Logs (XML):
```
1. Win + R → eventvwr.msc
2. Expand: Windows Logs → Security
3. Right-click Security → Save All Events As
4. File name: security_events.xml
5. Save as type: XML
6. Click Save
7. Upload to forensic system
```

---

## ✅ Verification Checklist

After updating, verify:

- [ ] `app.py` has been replaced with updated version
- [ ] `modules/timeline_engine.py` is the updated version
- [ ] New parsers exist in `parsers/` directory
- [ ] System starts without errors: `python app.py`
- [ ] Sample Windows Event CSV parses correctly
- [ ] Timeline shows Event IDs properly
- [ ] Can upload XML format files
- [ ] Can upload TXT format files
- [ ] Anti-forensics analysis runs on Windows events

---

## 🎉 You're Ready!

Your forensic system now fully supports Windows Event Logs in all common export formats!

**Key improvements:**
- ✅ Automatic format detection
- ✅ Multiple date format support
- ✅ Event ID extraction
- ✅ Structured data parsing
- ✅ Timeline integration
- ✅ Enhanced analysis

Start investigating your Windows systems! 🔍

---

Need help? Check the error messages in the browser console (F12) or terminal output.
