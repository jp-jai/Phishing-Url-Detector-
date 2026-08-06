"""
Enhanced Timeline Engine Module
Processes forensic artifacts including Windows Event Logs
"""
import pandas as pd
from datetime import datetime
import json
import os
import sys

# Add parsers directory to path
sys.path.append(os.path.join(os.path.dirname(__file__), '..', 'parsers'))

from windows_event_xml_parser import WindowsEventXMLParser
from windows_event_text_parser import WindowsEventTextParser


class TimelineEngine:
    def __init__(self):
        self.timeline_data = []
        
    def parse_csv_log(self, filepath):
        """Parse CSV log files - now with Windows Event Log support"""
        try:
            # Try Windows Event Log CSV parser first
            windows_parser = WindowsEventTextParser()
            result = windows_parser.parse_csv_file(filepath)
            
            if 'success' in result:
                events = windows_parser.get_events()
                if events:
                    self.timeline_data.extend(events)
                    return result
            
            # Fallback to generic CSV parsing
            df = pd.read_csv(filepath, encoding='utf-8-sig', delimiter=None, engine='python')
            
            # Try to identify timestamp columns
            timestamp_cols = [col for col in df.columns if 'time' in col.lower() or 'date' in col.lower()]
            
            if not timestamp_cols:
                return {"error": "No timestamp column found in CSV"}
            
            timestamp_col = timestamp_cols[0]
            
            for _, row in df.iterrows():
                event = {
                    'timestamp': self._normalize_timestamp(row[timestamp_col]),
                    'source': 'CSV Log',
                    'event_type': row.get('event_type', row.get('type', row.get('Event ID', 'Unknown'))),
                    'description': str(row.to_dict()),
                    'raw_data': row.to_dict()
                }
                self.timeline_data.append(event)
            
            return {"success": f"Parsed {len(df)} events from CSV"}
        except Exception as e:
            return {"error": f"CSV parsing error: {str(e)}"}
    
    def parse_txt_log(self, filepath):
        """Parse TXT log files - enhanced for Windows Event Logs"""
        try:
            # Try Windows Event Log TXT parser
            windows_parser = WindowsEventTextParser()
            result = windows_parser.parse_txt_file(filepath)
            
            if 'success' in result:
                events = windows_parser.get_events()
                if events:
                    self.timeline_data.extend(events)
                    return result
            
            # Fallback to line-by-line parsing
            return self._parse_text_log_fallback(filepath)
        except Exception as e:
            return {"error": f"TXT parsing error: {str(e)}"}
    
    def parse_xml_log(self, filepath):
        """Parse XML Windows Event Log files"""
        try:
            xml_parser = WindowsEventXMLParser()
            result = xml_parser.parse_xml_file(filepath)
            
            if 'success' in result:
                events = xml_parser.get_events()
                self.timeline_data.extend(events)
                return result
            else:
                return result
        except Exception as e:
            return {"error": f"XML parsing error: {str(e)}"}
    
    def parse_evtx_export(self, filepath):
        """Parse exported .evtx files (as XML or CSV)"""
        ext = filepath.rsplit('.', 1)[-1].lower()
        
        if ext == 'xml':
            return self.parse_xml_log(filepath)
        elif ext in ['csv', 'txt']:
            return self.parse_csv_log(filepath)
        else:
            return {"error": f"Unsupported EVTX export format: {ext}"}
    
    def _parse_text_log_fallback(self, filepath):
        """Fallback text log parsing"""
        try:
            events_count = 0
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                for line_num, line in enumerate(f, 1):
                    line = line.strip()
                    if not line:
                        continue
                    
                    event = {
                        'timestamp': datetime.now().isoformat(),
                        'source': 'Text Log',
                        'event_type': 'Log Entry',
                        'description': line,
                        'raw_data': {'line_number': line_num, 'content': line}
                    }
                    self.timeline_data.append(event)
                    events_count += 1
            
            return {"success": f"Parsed {events_count} lines from text log"}
        except Exception as e:
            return {"error": f"Text log parsing error: {str(e)}"}
    
    def parse_json_log(self, filepath):
        """Parse JSON log files"""
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            # Handle both single object and array of objects
            if isinstance(data, dict):
                data = [data]
            
            for entry in data:
                # Look for timestamp fields
                timestamp = entry.get('timestamp') or entry.get('time') or entry.get('datetime') or datetime.now().isoformat()
                
                event = {
                    'timestamp': self._normalize_timestamp(timestamp),
                    'source': 'JSON Log',
                    'event_type': entry.get('event_type', entry.get('type', 'Unknown')),
                    'description': entry.get('message', entry.get('description', str(entry))),
                    'raw_data': entry
                }
                self.timeline_data.append(event)
            
            return {"success": f"Parsed {len(data)} events from JSON"}
        except Exception as e:
            return {"error": f"JSON parsing error: {str(e)}"}
    
    def add_file_metadata(self, filepath):
        """Add file metadata as timeline events"""
        try:
            stat_info = os.stat(filepath)
            
            events = [
                {
                    'timestamp': datetime.fromtimestamp(stat_info.st_ctime).isoformat(),
                    'source': 'File System',
                    'event_type': 'File Created',
                    'description': f"File created: {os.path.basename(filepath)}",
                    'raw_data': {'path': filepath, 'size': stat_info.st_size}
                },
                {
                    'timestamp': datetime.fromtimestamp(stat_info.st_mtime).isoformat(),
                    'source': 'File System',
                    'event_type': 'File Modified',
                    'description': f"File modified: {os.path.basename(filepath)}",
                    'raw_data': {'path': filepath, 'size': stat_info.st_size}
                },
                {
                    'timestamp': datetime.fromtimestamp(stat_info.st_atime).isoformat(),
                    'source': 'File System',
                    'event_type': 'File Accessed',
                    'description': f"File accessed: {os.path.basename(filepath)}",
                    'raw_data': {'path': filepath, 'size': stat_info.st_size}
                }
            ]
            
            self.timeline_data.extend(events)
            return {"success": "File metadata added to timeline"}
        except Exception as e:
            return {"error": f"File metadata error: {str(e)}"}
    
    def _normalize_timestamp(self, timestamp):
        """Normalize various timestamp formats to ISO format"""
        if isinstance(timestamp, str):
            try:
                # Try parsing various formats
                for fmt in ['%Y-%m-%d %H:%M:%S', '%Y/%m/%d %H:%M:%S', '%d-%m-%Y %H:%M:%S',
                           '%Y-%m-%dT%H:%M:%S', '%Y-%m-%d %H:%M:%S.%f',
                           '%d-%m-%Y %H:%M', '%m/%d/%Y %H:%M:%S']:
                    try:
                        dt = datetime.strptime(timestamp, fmt)
                        return dt.isoformat()
                    except ValueError:
                        continue
                
                # Try pandas parsing as fallback
                return pd.to_datetime(timestamp).isoformat()
            except:
                return datetime.now().isoformat()
        elif isinstance(timestamp, (int, float)):
            return datetime.fromtimestamp(timestamp).isoformat()
        else:
            return str(timestamp)
    
    def get_unified_timeline(self):
        """Get sorted unified timeline"""
        if not self.timeline_data:
            return []
        
        # Convert to DataFrame for easy sorting
        df = pd.DataFrame(self.timeline_data)
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        df = df.sort_values('timestamp')
        
        # Convert back to list of dicts
        df['timestamp'] = df['timestamp'].dt.strftime('%Y-%m-%d %H:%M:%S')
        return df.to_dict('records')
    
    def get_timeline_statistics(self):
        """Get timeline statistics"""
        if not self.timeline_data:
            return {}
        
        df = pd.DataFrame(self.timeline_data)
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        
        return {
            'total_events': len(df),
            'start_time': df['timestamp'].min().isoformat(),
            'end_time': df['timestamp'].max().isoformat(),
            'time_span_hours': (df['timestamp'].max() - df['timestamp'].min()).total_seconds() / 3600,
            'sources': df['source'].value_counts().to_dict(),
            'event_types': df['event_type'].value_counts().to_dict()
        }
    
    def export_timeline(self, output_path):
        """Export timeline to CSV"""
        timeline = self.get_unified_timeline()
        if timeline:
            df = pd.DataFrame(timeline)
            df.to_csv(output_path, index=False)
            return {"success": f"Timeline exported to {output_path}"}
        return {"error": "No timeline data to export"}
