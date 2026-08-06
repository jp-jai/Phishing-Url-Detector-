"""
Configuration file for the Forensic Investigation System
"""
import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    # Flask configuration
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'forensic-investigation-secret-key-2024'
    
    # Upload configuration
    UPLOAD_FOLDER = 'uploads'
    REPORT_FOLDER = 'reports'
    MAX_CONTENT_LENGTH = 500 * 1024 * 1024  # 500MB max file size
    ALLOWED_EXTENSIONS = {'evtx', 'csv', 'txt', 'log', 'raw', 'dmp', 'mem', 'json', 'xml', 'ev'}
    
    # AI Configuration
    ANTHROPIC_API_KEY = os.environ.get('ANTHROPIC_API_KEY')
    AI_MODEL = 'claude-sonnet-4-20250514'
    
    # Analysis thresholds
    LOG_GAP_THRESHOLD_MINUTES = 30  # Flag gaps > 30 minutes
    MASS_DELETION_THRESHOLD = 10  # Flag if > 10 files deleted in timeframe
    MASS_DELETION_WINDOW_MINUTES = 5
    
    # Risk scoring
    RISK_SCORES = {
        'LOW': (0, 30),
        'MEDIUM': (31, 70),
        'HIGH': (71, 100)
    }
    
    # Memory analysis suspicious indicators
    SUSPICIOUS_PROCESS_NAMES = [
        'powershell.exe',
        'cmd.exe',
        'wmic.exe',
        'psexec.exe',
        'mimikatz.exe',
        'procdump.exe'
    ]
    
    SUSPICIOUS_PATHS = [
        'temp',
        'tmp',
        'appdata\\local\\temp',
        'programdata'
    ]
