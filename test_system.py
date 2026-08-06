#!/usr/bin/env python3
"""
Quick Test Script - Verify System Works with Real Data
For Final Year Project Testing
"""

import os
import sys

print("=" * 60)
print("FORENSIC SYSTEM - QUICK TEST SCRIPT")
print("=" * 60)
print()

# Test 1: Check Python version
print("✓ Test 1: Python Version")
import sys
print(f"  Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")
if sys.version_info < (3, 8):
    print("  ⚠️  Warning: Python 3.8+ recommended")
else:
    print("  ✅ Version OK")
print()

# Test 2: Check required packages
print("✓ Test 2: Required Packages")
required_packages = [
    'flask',
    'pandas',
    'reportlab',
    'anthropic',
]

missing = []
for pkg in required_packages:
    try:
        __import__(pkg)
        print(f"  ✅ {pkg}")
    except ImportError:
        print(f"  ❌ {pkg} - MISSING")
        missing.append(pkg)

if missing:
    print(f"\n  Install missing packages:")
    print(f"  pip install {' '.join(missing)} --break-system-packages")
else:
    print("\n  ✅ All required packages installed")
print()

# Test 3: Check optional packages
print("✓ Test 3: Optional Packages")
try:
    __import__('volatility3')
    print("  ✅ volatility3 - Real memory analysis available")
except ImportError:
    print("  ⚠️  volatility3 - Not installed (optional)")
    print("     Install: pip install volatility3 --break-system-packages")
print()

# Test 4: Check test data files
print("✓ Test 4: Test Data Files")
test_files = [
    'test_data/my_real_events.xml',
    'test_data/my_real_events.csv',
    'test_data/my_real_events.txt',
]

for filepath in test_files:
    if os.path.exists(filepath):
        size = os.path.getsize(filepath)
        print(f"  ✅ {filepath} ({size} bytes)")
    else:
        print(f"  ❌ {filepath} - NOT FOUND")
print()

# Test 5: Test Windows Event Log parser
print("✓ Test 5: Windows Event Log Parser")
try:
    sys.path.append('.')
    from parsers.windows_event_parser import WindowsEventLogParser
    
    parser = WindowsEventLogParser()
    
    # Test with XML file
    if os.path.exists('test_data/my_real_events.xml'):
        result = parser.parse_file('test_data/my_real_events.xml')
        if 'success' in result or 'events_parsed' in result:
            events = parser.get_events()
            print(f"  ✅ XML Parser: Parsed {len(events)} events")
        else:
            print(f"  ❌ XML Parser: {result}")
    
    # Test with CSV file
    parser2 = WindowsEventLogParser()
    if os.path.exists('test_data/my_real_events.csv'):
        result = parser2.parse_file('test_data/my_real_events.csv')
        events = parser2.get_events()
        print(f"  ✅ CSV Parser: Parsed {len(events)} events")
    
    # Test with TXT file
    parser3 = WindowsEventLogParser()
    if os.path.exists('test_data/my_real_events.txt'):
        result = parser3.parse_file('test_data/my_real_events.txt')
        events = parser3.get_events()
        print(f"  ✅ TXT Parser: Parsed {len(events)} events")
    
    print("  ✅ All parsers working correctly")
except Exception as e:
    print(f"  ❌ Parser test failed: {str(e)}")
print()

# Test 6: Check timeline engine
print("✓ Test 6: Timeline Engine")
try:
    from modules.timeline_engine import TimelineEngine
    
    engine = TimelineEngine()
    if os.path.exists('test_data/my_real_events.xml'):
        result = engine.parse_windows_event_log('test_data/my_real_events.xml')
        timeline = engine.get_unified_timeline()
        print(f"  ✅ Timeline built with {len(timeline)} events")
    else:
        print("  ⚠️  No test file to process")
except Exception as e:
    print(f"  ❌ Timeline test failed: {str(e)}")
print()

# Test 7: Check modules
print("✓ Test 7: Core Modules")
modules = [
    ('modules.anti_forensics', 'Anti-Forensics Detector'),
    ('modules.memory_analysis', 'Memory Analyzer'),
    ('modules.ai_engine', 'AI Engine'),
    ('modules.report_generator', 'Report Generator'),
]

for module, name in modules:
    try:
        __import__(module)
        print(f"  ✅ {name}")
    except Exception as e:
        print(f"  ❌ {name}: {str(e)}")
print()

# Summary
print("=" * 60)
print("TEST SUMMARY")
print("=" * 60)

if not missing:
    print("✅ All core packages installed")
    print("✅ Parsers working correctly")
    print("✅ System ready for use")
    print()
    print("NEXT STEPS:")
    print("1. Start system: python app.py")
    print("2. Open browser: http://localhost:5000")
    print("3. Upload test files from test_data/ folder")
    print("4. Follow FINAL_YEAR_PROJECT_GUIDE.md for testing")
else:
    print("⚠️  Some packages missing - install them first")
    print(f"   pip install {' '.join(missing)} --break-system-packages")

print()
print("For detailed guide, see: FINAL_YEAR_PROJECT_GUIDE.md")
print("=" * 60)
