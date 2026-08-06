# Windows Event Log Analysis Guide

## ✅ FIXED: Your Real Data Now Works!

The system has been updated to properly handle **real Windows Event Log data** in XML, CSV, and TXT formats exported from Event Viewer.

---

## 📋 Supported Formats

### 1. **CSV Format** (From Event Viewer Export)
Your CSV file with columns like:
```
Keywords, Date and Time, Source, Event ID, Task Category
```

**Example:**
```csv
Audit Success,17-02-2026 22:19,Microsoft-Windows-Security-Auditing,4798,User Account Management
```

✅ **Now Supported** - The parser automatically detects Windows Event Log CSV format

---

### 2. **TXT Format** (From Event Viewer Copy/Paste)
Your text file with format:
```
Keywords    Date and Time           Source                                  Event ID    Task Category
Audit Success    17-02-2026 22:19:10    Microsoft-Windows-Security-Auditing    4798        User Account Management
```

✅ **Now Supported** - Parses tab/space-separated Windows event data

---

### 3. **XML Format** (Native Event Log Export)
Windows Event Log XML structure:
```xml
<Event>
  <System>
    <EventID>4798</EventID>
    <TimeCreated SystemTime="2026-02-17T22:19:10.000Z"/>
    <Computer>DESKTOP-78IBBNC</Computer>
  </System>
  <EventData>...</EventData>
</Event>
```

✅ **Now Supported** - Full XML parsing with event data extraction

---

## 🚀 How to Use Your Real Data

### Step 1: Export from Event Viewer

**Option A: Export to CSV**
1. Open Event Viewer
2. Right-click on "Security" or any log
3. Select "Save All Events As..."
4. Choose format: **CSV**
5. Save the file

**Option B: Export to XML**
1. Open Event Viewer
2. Right-click on log
3. Select "Save All Events As..."
4. Choose format: **XML**
5. Save the file

**Option C: Copy as Text**
1. Select events in Event Viewer
2. Right-click → Copy → Copy Details as Text
3. Paste into a .txt file
4. Save the file

---

### Step 2: Upload to System

1. Start the forensic system:
   ```bash
   cd forensic-system
   python app.py
   ```

2. Open browser: `http://localhost:5000`

3. Click "New Case"

4. Click "Choose Files" and select your:
   - `.csv` file (CSV export)
   - `.txt` file (Text export)
   - `.xml` file (XML export)

5. Click "Upload"

6. Click "1. Build Timeline"

---

### Step 3: View Results

The system will now correctly parse:
- ✅ Event IDs (4798, 4672, 4624, etc.)
- ✅ Timestamps (17-02-2026 22:19:10)
- ✅ Sources (Microsoft-Windows-Security-Auditing)
- ✅ Task Categories
- ✅ Computer names
- ✅ Event details

---

## 🔍 Important Windows Event IDs

### Security Events
- **4624** - Successful logon
- **4625** - Failed logon attempt
- **4634** - Logoff
- **4648** - Logon using explicit credentials
- **4672** - Special privileges assigned
- **4688** - New process created
- **4689** - Process terminated
- **4698** - Scheduled task created
- **4720** - User account created
- **4726** - User account deleted
- **4732** - Member added to security-enabled local group
- **4738** - User account changed
- **4768** - Kerberos authentication ticket requested
- **4769** - Kerberos service ticket requested
- **4776** - Domain controller attempted to validate credentials
- **4798** - User's local group membership enumerated
- **5140** - Network share accessed
- **5145** - Network share object accessed

### Anti-Forensics Indicators
- **1102** - Audit log cleared (HIGH PRIORITY!)
- **4719** - System audit policy changed
- **4765** - SID History added to account
- **4946** - Windows Firewall exception list change

---

## 📊 What the System Detects

### From Your Data

**Timeline Analysis:**
- Event sequence reconstruction
- User activity patterns
- Process execution timeline
- Network share access

**Anti-Forensics Detection:**
- Event ID 1102 (log clearing) - CRITICAL
- Suspicious gaps in logging
- Mass privilege changes
- Audit policy modifications

**AI Correlation:**
- Privilege escalation patterns
- Lateral movement indicators
- Credential harvesting attempts
- Unusual administrative activity

---

## 🛠 Troubleshooting Your Data

### Problem: "No events found"

**Solution 1: Check Encoding**
Windows Event Viewer exports can be UTF-16. The system now handles:
- UTF-16-LE (Windows default)
- UTF-8
- Latin-1

**Solution 2: Check CSV Delimiter**
- System supports: comma, tab, semicolon
- Auto-detects column names

### Problem: "Timestamps not parsing"

**Supported Formats:**
```
17-02-2026 22:19:10  ✅
17-02-2026 22:19     ✅
02/17/2026 22:19:10  ✅
2026-02-17 22:19:10  ✅
2026-02-17T22:19:10Z ✅
```

### Problem: "XML parsing fails"

**Solutions:**
- Ensure `<Event>` tags are properly closed
- Check for special characters
- Try re-exporting from Event Viewer
- System will attempt auto-fix for common issues

---

## 💡 Best Practices

### 1. **Export Security Logs**
```
Event Viewer → Windows Logs → Security
Right-click → Save All Events As → CSV/XML
```

### 2. **Export System Logs**
```
Event Viewer → Windows Logs → System
Right-click → Save All Events As → CSV/XML
```

### 3. **Export Application Logs**
```
Event Viewer → Windows Logs → Application
Right-click → Save All Events As → CSV/XML
```

### 4. **Combine Multiple Logs**
Upload all files separately - the system creates a **unified timeline**

---

## 🎯 Real Investigation Example

**Scenario:** Investigating potential privilege escalation

**Steps:**
1. Export Security logs (Event IDs: 4672, 4688, 4732)
2. Upload to system
3. Build timeline
4. Look for:
   - Event 4672 (special privileges)
   - Event 4688 (new processes with high privileges)
   - Event 4732 (admin group additions)
5. Run anti-forensics check
6. Check for Event 1102 (log clearing)
7. AI correlation will identify privilege escalation patterns

---

## 📈 Expected Output

### From Your Sample Data

```
Timeline Events: 8
Time Range: 17-02-2026 22:00:00 to 22:19:10
Sources:
  - Microsoft-Windows-Security-Auditing: 8 events

Event Types:
  - Event 4798: 3 occurrences (Group membership enumeration)
  - Event 4672: 1 occurrence (Special privileges)
  - Event 4624: 1 occurrence (Successful logon)
  - Event 4625: 1 occurrence (Failed logon)
  - Event 4688: 1 occurrence (Process creation)
  - Event 4689: 1 occurrence (Process termination)
```

---

## ⚠️ Critical Events to Watch

### High Priority (Investigate Immediately)
- **1102** - Audit log cleared
- **4720** - New user created
- **4732** - User added to Administrators
- **4625** - Multiple failed logons (brute force)

### Medium Priority (Review)
- **4672** - Special privileges (if unusual user)
- **4688** - PowerShell/CMD execution
- **4798** - Group enumeration (reconnaissance)

### Informational
- **4624** - Normal logons
- **4634** - Normal logoffs

---

## 🔐 Security Analysis Features

The system now provides:

1. **Timeline Reconstruction**
   - Chronological event ordering
   - Multi-log correlation
   - Gap detection

2. **Pattern Recognition**
   - Failed logon patterns
   - Privilege escalation sequences
   - Lateral movement indicators

3. **Anti-Forensics Detection**
   - Log clearing (Event 1102)
   - Audit policy changes
   - Timestamp inconsistencies

4. **AI-Powered Insights**
   - Attack narrative generation
   - IOC identification
   - Risk assessment

---

## ✅ Your Data is Now Fully Supported!

The system has been specifically enhanced to handle:
- ✅ Windows Event Viewer CSV exports
- ✅ Windows Event Viewer TXT exports  
- ✅ Windows Event Viewer XML exports
- ✅ Multiple encoding formats
- ✅ Various timestamp formats
- ✅ All Event ID types

**Start analyzing your real forensic data now!** 🔍

---

## 📞 Still Having Issues?

1. Check file encoding (should be UTF-16 or UTF-8)
2. Verify Event IDs are present
3. Ensure timestamps are in DD-MM-YYYY or YYYY-MM-DD format
4. Try different export formats (CSV, XML, TXT)
5. Check the processing results in the dashboard

The system provides detailed error messages to help diagnose issues.
