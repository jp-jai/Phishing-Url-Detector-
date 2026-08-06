# Deployment & Testing Guide

## Complete Installation Checklist

### Prerequisites
- [ ] Python 3.8+ installed
- [ ] pip installed
- [ ] Web browser (Chrome, Firefox, Safari)
- [ ] 100MB+ free disk space

### Installation Steps

```bash
# 1. Navigate to project directory
cd forensic-system

# 2. Install Python dependencies
pip install -r requirements.txt --break-system-packages

# 3. Verify installation
python -c "import flask, pandas; print('Dependencies OK')"

# 4. Create directories
mkdir -p uploads reports

# 5. Run the application
python app.py
```

## Testing the System

### Test 1: Basic Functionality

**Objective**: Verify all components load correctly

```bash
# Start the server
python app.py

# You should see:
# * Running on http://0.0.0.0:5000
# * Debug mode: on
```

**Expected Result**: Server starts without errors

### Test 2: File Upload

**Objective**: Test file upload functionality

1. Open browser to `http://localhost:5000`
2. Click "Choose Files"
3. Select `sample_data.csv`
4. Click "Upload Files"

**Expected Result**:
- Green success message
- Investigation ID displayed
- Files uploaded count shown

### Test 3: Timeline Analysis

**Objective**: Test timeline creation

1. After uploading files, click "Timeline Analysis"
2. Wait for processing (2-5 seconds)

**Expected Result**:
- Timeline card appears
- Total events: 28
- Time range shown
- Recent events listed

### Test 4: Anti-Forensics Detection

**Objective**: Test anomaly detection

1. Click "Anti-Forensics" button
2. Wait for analysis

**Expected Result**:
- Risk score displayed (should be MEDIUM-HIGH)
- Anomalies found: 2-3
- Details include:
  - LOG_GAP (3+ hour gap)
  - MASS_DELETION (10 files in short time)

### Test 5: Memory Analysis

**Objective**: Test process analysis

1. Click "Memory Analysis"
2. Wait for processing

**Expected Result**:
- Suspicious processes found: 2-3
- Includes PowerShell and cmd.exe
- Risk assessment shown

### Test 6: AI Correlation

**Objective**: Test correlation engine

1. Click "AI Correlation"
2. Wait for processing

**Expected Result**:
- Combined risk score shown
- Investigation narrative displayed
- Key findings listed
- Recommendations provided

### Test 7: Report Generation

**Objective**: Test report creation

1. Click "Generate Investigation Report"
2. Wait for generation

**Expected Result**:
- Success message
- Download button appears
- Clicking downloads JSON file

## Validation Checklist

After all tests, verify:

- [ ] All analysis buttons work
- [ ] Results display correctly
- [ ] Risk scores are calculated
- [ ] Report downloads successfully
- [ ] No JavaScript errors in console
- [ ] No Python errors in terminal

## Performance Benchmarks

### Expected Processing Times

| Module | Small Dataset (<100 events) | Large Dataset (1000+ events) |
|--------|-----------------------------|-----------------------------|
| Timeline | < 1 second | 2-5 seconds |
| Anti-Forensics | < 1 second | 3-7 seconds |
| Memory | < 1 second | 1-2 seconds |
| Correlation | < 1 second | 2-4 seconds |
| Report | < 1 second | 1-3 seconds |

### Memory Usage

- Baseline: ~50MB
- With 100 events: ~75MB
- With 1000 events: ~150MB
- With 10000 events: ~300MB

## Deployment Scenarios

### Scenario 1: Local Development

```bash
# Run in debug mode
python app.py
# Access at http://localhost:5000
```

**Use Case**: Development, testing, learning

### Scenario 2: Local Network Deployment

```bash
# Edit app.py, change last line to:
# app.run(debug=False, host='0.0.0.0', port=5000)

python app.py
# Access from other devices at http://YOUR_IP:5000
```

**Use Case**: Team forensics lab, multiple investigators

### Scenario 3: Production Deployment (Future)

For production, use a WSGI server:

```bash
# Install gunicorn
pip install gunicorn

# Run with gunicorn
gunicorn -w 4 -b 0.0.0.0:5000 app:app
```

**Use Case**: Enterprise deployment, high availability

## Security Hardening

### Before Production Deployment

1. **Disable Debug Mode**
   ```python
   # In app.py
   app.run(debug=False, host='0.0.0.0', port=5000)
   ```

2. **Add Authentication**
   ```python
   # Add Flask-Login or similar
   from flask_login import LoginManager, login_required
   ```

3. **Set Secret Key**
   ```python
   # In config.py
   SECRET_KEY = os.environ.get('SECRET_KEY') or 'your-secret-key-here'
   ```

4. **Enable HTTPS**
   ```bash
   # Use SSL certificates
   gunicorn --certfile=cert.pem --keyfile=key.pem app:app
   ```

5. **Add Rate Limiting**
   ```bash
   pip install Flask-Limiter
   ```

6. **Validate File Types**
   - Already implemented in `allowed_file()` function
   - Extend as needed

## Monitoring & Logging

### Enable Application Logging

Add to `app.py`:

```python
import logging

logging.basicConfig(
    filename='forensic_system.log',
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)

app.logger.info('Forensic Investigation System started')
```

### Monitor System Resources

```bash
# Watch CPU and memory
htop

# Monitor disk space
df -h

# Check logs
tail -f forensic_system.log
```

## Troubleshooting

### Issue: Port 5000 already in use

**Solution**:
```python
# Change port in app.py
app.run(debug=True, host='0.0.0.0', port=5001)
```

### Issue: Permission denied creating directories

**Solution**:
```bash
# Create directories manually
sudo mkdir -p uploads reports
sudo chmod 777 uploads reports
```

### Issue: Dependencies not installing

**Solution**:
```bash
# Try with virtual environment
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### Issue: Timeline shows 0 events

**Causes & Solutions**:
1. **No timestamp column in CSV**
   - Add 'timestamp' column header
2. **Wrong timestamp format**
   - Use: YYYY-MM-DD HH:MM:SS
3. **File encoding issues**
   - Save CSV as UTF-8
4. **Empty file**
   - Verify file has data

### Issue: High memory usage

**Solutions**:
1. Process files in batches
2. Implement pagination
3. Use database instead of in-memory storage
4. Clear old investigations periodically

## Advanced Testing

### Load Testing

Test with large datasets:

```python
# Create large test file
import pandas as pd
from datetime import datetime, timedelta

events = []
start_time = datetime(2024, 1, 1, 0, 0, 0)

for i in range(10000):
    events.append({
        'timestamp': (start_time + timedelta(minutes=i)).strftime('%Y-%m-%d %H:%M:%S'),
        'event_type': 'Test Event',
        'description': f'Test event {i}'
    })

df = pd.DataFrame(events)
df.to_csv('large_test.csv', index=False)
```

### API Testing

Test endpoints with curl:

```bash
# Upload file
curl -X POST -F "files[]=@sample_data.csv" http://localhost:5000/upload

# Timeline analysis
curl -X POST http://localhost:5000/analyze/timeline

# Status check
curl http://localhost:5000/status

# Generate report
curl -X POST http://localhost:5000/report/generate
```

### Integration Testing

Create automated tests:

```python
# tests/test_system.py
import unittest
from app import app

class ForensicSystemTests(unittest.TestCase):
    def setUp(self):
        self.app = app.test_client()
    
    def test_index(self):
        response = self.app.get('/')
        self.assertEqual(response.status_code, 200)
    
    def test_status(self):
        response = self.app.get('/status')
        self.assertEqual(response.status_code, 200)

if __name__ == '__main__':
    unittest.main()
```

## Maintenance

### Regular Tasks

**Daily**:
- Monitor disk space
- Check application logs
- Verify system responsiveness

**Weekly**:
- Review investigation reports
- Clear old uploaded files
- Update dependencies

**Monthly**:
- Security audit
- Performance review
- Backup configuration

### Updating Dependencies

```bash
# Check for updates
pip list --outdated

# Update specific package
pip install --upgrade flask

# Update all packages
pip install --upgrade -r requirements.txt
```

## Scaling Considerations

### For Large Investigations

1. **Database Integration**
   - SQLite for small teams
   - PostgreSQL for enterprise
   - MongoDB for unstructured data

2. **Queue System**
   - Celery for background tasks
   - Redis for caching
   - RabbitMQ for message queuing

3. **Distributed Processing**
   - Split analysis across multiple servers
   - Load balancing
   - Horizontal scaling

## Support & Documentation

### Getting Help

1. Check README.md
2. Review QUICKSTART.md
3. Examine code comments
4. Test with sample data
5. Check logs for errors

### Reporting Issues

When reporting problems, include:
- Error message
- Python version
- Operating system
- Steps to reproduce
- Sample data (if applicable)

---

## Quick Reference Commands

```bash
# Start server
python app.py

# Install dependencies
pip install -r requirements.txt --break-system-packages

# Check Python version
python --version

# Test installation
python -c "import flask, pandas; print('OK')"

# View logs
tail -f forensic_system.log

# Stop server
Ctrl+C
```

---

**Congratulations!** Your forensic investigation system is now deployed and ready to use. Start with the sample data to familiarize yourself with the interface, then move on to analyzing real evidence files.
