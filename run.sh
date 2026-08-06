#!/bin/bash

# Forensic Investigation System - Run Script

echo "========================================="
echo "AI-Assisted Forensic Investigation System"
echo "========================================="
echo ""

# Check if Python is installed
if ! command -v python3 &> /dev/null; then
    echo "Error: Python 3 is not installed"
    exit 1
fi

# Check if virtual environment should be used
if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv venv
fi

# Activate virtual environment
echo "Activating virtual environment..."
source venv/bin/activate

# Install dependencies
echo "Installing dependencies..."
pip install -r requirements.txt --break-system-packages

# Check if .env exists
if [ ! -f ".env" ]; then
    echo ""
    echo "Warning: .env file not found!"
    echo "Copy .env.template to .env and configure your API keys"
    echo "AI features will be disabled without ANTHROPIC_API_KEY"
    echo ""
fi

# Create necessary directories
mkdir -p uploads reports

echo ""
echo "========================================="
echo "Starting Forensic Investigation System..."
echo "========================================="
echo ""
echo "Access the application at: http://localhost:5000"
echo ""
echo "Press Ctrl+C to stop the server"
echo ""

# Run the application
python app.py
