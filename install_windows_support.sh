#!/bin/bash

# Windows Event Log Support Installation Script
# Run this to update your forensic system

echo "========================================="
echo "Windows Event Log Support Installation"
echo "========================================="
echo ""

# Check if we're in the right directory
if [ ! -f "app.py" ]; then
    echo "Error: app.py not found. Please run this script from the forensic-system directory"
    exit 1
fi

echo "Step 1: Creating backups..."
cp app.py app.py.backup
cp modules/timeline_engine.py modules/timeline_engine.py.backup
echo "✓ Backups created"

echo ""
echo "Step 2: Installing updated files..."

# Check if updated files exist
if [ -f "app_updated.py" ]; then
    mv app_updated.py app.py
    echo "✓ Updated app.py"
else
    echo "Warning: app_updated.py not found"
fi

if [ -f "modules/timeline_engine_updated.py" ]; then
    mv modules/timeline_engine_updated.py modules/timeline_engine.py
    echo "✓ Updated timeline_engine.py"
else
    echo "Warning: timeline_engine_updated.py not found"
fi

echo ""
echo "Step 3: Verifying parser files..."
if [ -f "parsers/windows_event_xml_parser.py" ]; then
    echo "✓ XML parser found"
else
    echo "✗ XML parser missing"
fi

if [ -f "parsers/windows_event_text_parser.py" ]; then
    echo "✓ Text parser found"
else
    echo "✗ Text parser missing"
fi

echo ""
echo "========================================="
echo "Installation Complete!"
echo "========================================="
echo ""
echo "What's new:"
echo "  • Windows Event Log XML support"
echo "  • Windows Event Log CSV support"
echo "  • Windows Event Log TXT support"
echo "  • Auto-format detection"
echo "  • Enhanced timeline parsing"
echo ""
echo "To test:"
echo "  1. python app.py"
echo "  2. Upload: uploads/real_windows_events.csv"
echo "  3. Build timeline"
echo ""
echo "For help: See WINDOWS_EVENT_LOG_GUIDE.md"
echo ""
