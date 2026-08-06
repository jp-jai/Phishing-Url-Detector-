"""
Timeline Engine Module
Processes forensic artifacts and creates unified timeline
"""
import pandas as pd
from datetime import datetime
import json
import os
import sys

# Import Windows Event Log parsers
sys.path.append(os.path.dirname(os.path.dirname(__file__)))
from parsers.windows_event_parser import WindowsEventLogParser
from parsers.raw_event_parser import RawEventLogParser
import sys
import re

# Add parsers directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'parsers'))

try:
    from windows_eventlog_parser import WindowsEventLogParser
except:
    WindowsEventLogParser = None

try:
    from windows_eventlog_xml_parser import WindowsEventLogXMLParser
except:
    WindowsEventLogXMLParser = None


class TimelineEngine:
    def __init__(self):
        self.timeline_data = []
        
    def parse_windows_event_log(self, filepath):
        """
        Parse Windows Event Log (any format - XML, CSV, TXT, malformed)
        Uses robust parser that handles your exact data format
        """
        try:
            # Try raw parser first (handles malformed XML)
            raw_parser = RawEventLogParser()
            result = raw_parser.parse_any_format(filepath)
            
            if result.get('success') and result.get('events_parsed', 0) > 0:
                # Add events to timeline
                events = raw_parser.get_events()
                self.timeline_data.extend(events)
                return result
            
            # Fallback to standard parser
            parser = WindowsEventLogParser()
            result = parser.parse_file(filepath)
            
            if 'error' in result:
                return result
            
            # Add events to timeline
            events = parser.get_events()
            self.timeline_data.extend(events)
            
            return {"success": f"Parsed {len(events)} Windows Event Log entries"}
        except Exception as e:
            return {"error": f"Windows Event Log parsing error: {str(e)}"}
    
    def parse_csv_log(self, filepath):
        """Parse CSV log files and extract timeline events"""
        try:
            # First, try Windows Event Log parser
            if WindowsEventLogParser:
                try:
                    parser = WindowsEventLogParser()
                    events = parser.parse_csv(filepath)
                    if events:
                        self.timeline_data.extend(events)
                        return {"success": f"Parsed {len(events)} Windows Event Log entries from CSV"}
                except Exception as e:
                    print(f"Windows parser failed, trying generic CSV: {e}")
            
            # Fallback to generic CSV parsing
            df = pd.read_csv(filepath)
            
            # Try to identify timestamp columns
            timestamp_cols = [col for col in df.columns if 'time' in col.lower() or 'date' in col.lower()]
            
            if not timestamp_cols:
                return {"error": "No timestamp column found in CSV"}
            
            timestamp_col = timestamp_cols[0]
            
            for _, row in df.iterrows():
                event = {
                    'timestamp': self._normalize_timestamp(row[timestamp_col]),
                    'source': 'CSV Log',
                    'event_type': row.get('event_type', row.get('type', 'Unknown')),
                    'description': str(row.to_dict()),
                    'raw_data': row.to_dict()
                }
                self.timeline_data.append(event)
            
            return {"success": f"Parsed {len(df)} events from CSV"}
        except Exception as e:
            return {"error": f"CSV parsing error: {str(e)}"}
    
    def parse_json_log(self, filepath):
        """Parse JSON log files"""
        try:
            with open(filepath, 'r') as f:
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
    
    def parse_xml_log(self, filepath):
        """Parse Windows Event Log XML files"""
        try:
            if not WindowsEventLogXMLParser:
                return {"error": "XML parser not available"}
            
            parser = WindowsEventLogXMLParser()
            events = parser.parse_xml(filepath)
            
            if events:
                self.timeline_data.extend(events)
                return {"success": f"Parsed {len(events)} events from XML"}
            else:
                return {"error": "No events found in XML file"}
        except Exception as e:
            return {"error": f"XML parsing error: {str(e)}"}
    
    def parse_text_log(self, filepath):
        """Parse simple text log files including Windows Event Log TXT exports"""
        try:
            events_count = 0
            current_event = {}
            
            with open(filepath, 'r', encoding='utf-16-le', errors='ignore') as f:
                content = f.read()
            
            # If utf-16 fails, try utf-8
            if not content or len(content) < 10:
                with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
            
            lines = content.split('\n')
            
            # Try to detect Windows Event Log format
            is_windows_log = any('Event ID' in line or 'Microsoft-Windows' in line for line in lines[:20])
            
            if is_windows_log:
                # Parse Windows Event Log TXT format
                for line_num, line in enumerate(lines, 1):
                    line = line.strip()
                    if not line:
                        continue
                    
                    # Look for timestamp pattern: DD-MM-YYYY HH:MM or DD-MM-YYYY HH:MM:SS
                    timestamp_match = re.search(r'(\d{2}-\d{2}-\d{4}\s+\d{2}:\d{2}(?::\d{2})?)', line)
                    event_id_match = re.search(r'Event ID[:\s]+(\d+)', line, re.IGNORECASE)
                    source_match = re.search(r'(Microsoft-Windows-[\w-]+)', line)
                    
                    if timestamp_match or event_id_match:
                        # Start of new event
                        if current_event and current_event.get('description'):
                            event = {
                                'timestamp': current_event.get('timestamp', datetime.now().isoformat()),
                                'source': current_event.get('source', 'Windows Event Log'),
                                'event_type': f"Event {current_event.get('event_id', 'Unknown')}",
                                'description': current_event['description'][:500],
                                'raw_data': current_event
                            }
                            self.timeline_data.append(event)
                            events_count += 1
                        
                        # Start new event
                        current_event = {
                            'timestamp': self._normalize_timestamp(timestamp_match.group(1)) if timestamp_match else datetime.now().isoformat(),
                            'event_id': event_id_match.group(1) if event_id_match else 'Unknown',
                            'source': source_match.group(1) if source_match else 'Windows',
                            'description': line,
                            'line_number': line_num
                        }
                    elif current_event:
                        # Continue current event description
                        current_event['description'] += ' | ' + line
                
                # Add last event
                if current_event and current_event.get('description'):
                    event = {
                        'timestamp': current_event.get('timestamp', datetime.now().isoformat()),
                        'source': current_event.get('source', 'Windows Event Log'),
                        'event_type': f"Event {current_event.get('event_id', 'Unknown')}",
                        'description': current_event['description'][:500],
                        'raw_data': current_event
                    }
                    self.timeline_data.append(event)
                    events_count += 1
            else:
                # Generic text log parsing
                for line_num, line in enumerate(lines, 1):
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
            
            return {"success": f"Parsed {events_count} events from text log"}
        except Exception as e:
            return {"error": f"Text log parsing error: {str(e)}"}
    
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
                           '%Y-%m-%dT%H:%M:%S', '%Y-%m-%d %H:%M:%S.%f']:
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
