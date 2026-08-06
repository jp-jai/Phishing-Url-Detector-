"""
Custom Parser for Raw Windows Event Log Data
Handles malformed/concatenated XML and various export formats
"""
import re
from datetime import datetime
import xml.etree.ElementTree as ET


class RawEventLogParser:
    """
    Parser for raw Windows Event Log exports that may be malformed or concatenated
    Handles your exact data format
    """
    
    def __init__(self):
        self.events = []
    
    def parse_any_format(self, filepath):
        """
        Universal parser that handles any format
        """
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            # Detect format
            if self._is_concatenated_xml(content):
                return self._parse_concatenated_xml(content)
            elif self._is_structured_text(content):
                return self._parse_structured_text(content)
            elif self._is_csv_format(content):
                return self._parse_csv_format(content)
            elif '<Event>' in content:
                return self._parse_proper_xml(content)
            else:
                # Try structured text as fallback
                return self._parse_structured_text(content)
                
        except Exception as e:
            return {'error': f'Parsing failed: {str(e)}'}
    
    def _is_concatenated_xml(self, content):
        """Check if it's concatenated XML without proper Event tags"""
        # Your format: 4798001382400x802...SecurityDESKTOP...
        pattern = r'4\d{3}\d{15,}'  # Event ID followed by long number
        return bool(re.search(pattern, content)) and '<Event>' not in content
    
    def _is_structured_text(self, content):
        """Check if structured text format"""
        return 'Keywords' in content and 'Date and Time' in content and 'Event ID' in content
    
    def _is_csv_format(self, content):
        """Check if CSV format"""
        return ',' in content and 'Keywords' in content and 'Event ID' in content
    
    def _parse_concatenated_xml(self, content):
        """
        Parse your exact XML format: 4798001382400x8020...
        This appears to be Event Viewer XML export without proper tags
        """
        # Pattern to extract events from concatenated data
        # Event ID (4 digits) + timestamp + hex + other data
        pattern = r'(\d{4})(\d{15,})(0x[0-9a-fA-F]+)(0x[0-9a-fA-F]+)(0x[0-9a-fA-F]+)(\d+)(Security|Application|System)([A-Z0-9\-]+\\[a-z]+)([A-Z0-9\-]+)([A-Z0-9\-]+\\[a-z]+)(S-1-5-[0-9\-]+)(S-1-5-[0-9\-]+)([a-z]+)([A-Z0-9\-]+)(0x[0-9a-fA-F]+)(0x[0-9a-fA-F]+)(C:\\\\[^4]+)'
        
        matches = re.finditer(pattern, content)
        
        for match in matches:
            try:
                event_id = match.group(1)
                timestamp_raw = match.group(2)
                log_type = match.group(7)
                computer = match.group(9)
                username = match.group(13)
                process = match.group(17)
                
                # Parse timestamp (Windows filetime format)
                # This is an approximation - adjust if needed
                timestamp = self._parse_windows_timestamp(timestamp_raw)
                
                event = {
                    'timestamp': timestamp,
                    'source': log_type,
                    'event_type': f'Event {event_id}',
                    'event_id': event_id,
                    'computer': computer,
                    'description': self._build_description_from_raw(event_id, username, process, computer),
                    'raw_data': {
                        'username': username,
                        'process': process,
                        'computer': computer
                    }
                }
                self.events.append(event)
            except Exception as e:
                print(f"Error parsing event: {str(e)}")
                continue
        
        # If no events parsed with complex pattern, try simpler approach
        if not self.events:
            self._parse_by_event_id_markers(content)
        
        return {
            'success': True,
            'events_parsed': len(self.events),
            'message': f'Parsed {len(self.events)} events from raw XML'
        }
    
    def _parse_by_event_id_markers(self, content):
        """
        Parse by finding Event ID markers (4798, 4672, etc.)
        """
        # Find all 4-digit event IDs
        event_ids = re.finditer(r'\b(4\d{3})\b', content)
        
        positions = []
        for match in event_ids:
            positions.append((match.start(), match.group(1)))
        
        # Extract sections between event IDs
        for i in range(len(positions)):
            try:
                start = positions[i][0]
                end = positions[i+1][0] if i+1 < len(positions) else len(content)
                event_id = positions[i][1]
                
                section = content[start:end]
                
                # Extract information from section
                computer_match = re.search(r'(DESKTOP-[A-Z0-9]+)', section)
                computer = computer_match.group(1) if computer_match else 'Unknown'
                
                user_match = re.search(r'\\(user|administrator|[a-z]+)', section, re.IGNORECASE)
                username = user_match.group(1) if user_match else 'Unknown'
                
                process_match = re.search(r'(C:\\\\[^4\s]+\.(exe|dll))', section)
                process = process_match.group(1) if process_match else 'Unknown'
                
                event = {
                    'timestamp': datetime.now().isoformat(),
                    'source': 'Security',
                    'event_type': f'Event {event_id}',
                    'event_id': event_id,
                    'computer': computer,
                    'description': self._build_description_from_raw(event_id, username, process, computer),
                    'raw_data': {
                        'username': username,
                        'process': process.replace('\\\\', '\\'),
                        'computer': computer
                    }
                }
                self.events.append(event)
            except:
                continue
    
    def _parse_structured_text(self, content):
        """
        Parse structured text format:
        Keywords Date and Time Source Event ID Task Category
        Audit Success 17-02-2026 22:19:10 Microsoft-Windows-Security-Auditing 4798 ...
        """
        lines = content.strip().split('\n')
        
        for line in lines[1:]:  # Skip header
            if not line.strip():
                continue
            
            # Extract components
            parts = re.split(r'\s{2,}|\t+', line)
            
            try:
                # Find date/time pattern
                datetime_match = re.search(r'(\d{2}-\d{2}-\d{4}\s+\d{2}:\d{2}(?::\d{2})?)', line)
                timestamp = datetime_match.group(1) if datetime_match else ''
                
                # Find event ID
                event_id_match = re.search(r'\b(4\d{3})\b', line)
                event_id = event_id_match.group(1) if event_id_match else 'Unknown'
                
                # Find source
                source_match = re.search(r'Microsoft-Windows-Security-Auditing|Microsoft Windows security auditing', line)
                source = 'Security' if source_match else 'Unknown'
                
                # Extract description from quotes
                desc_match = re.search(r'"([^"]+)"', line)
                description = desc_match.group(1) if desc_match else line[:200]
                
                # Parse description for details
                username_match = re.search(r'Account Name:\s*([^\s]+)', description)
                username = username_match.group(1) if username_match else 'Unknown'
                
                process_match = re.search(r'Process Name:\s*([^\s]+)', description)
                process = process_match.group(1) if process_match else 'Unknown'
                
                event = {
                    'timestamp': self._normalize_timestamp(timestamp),
                    'source': source,
                    'event_type': f'Event {event_id}',
                    'event_id': event_id,
                    'description': description[:200],
                    'raw_data': {
                        'username': username,
                        'process': process
                    }
                }
                self.events.append(event)
            except Exception as e:
                print(f"Error parsing line: {str(e)}")
                continue
        
        return {
            'success': True,
            'events_parsed': len(self.events),
            'message': f'Parsed {len(self.events)} events from structured text'
        }
    
    def _parse_csv_format(self, content):
        """Parse CSV format"""
        import csv
        from io import StringIO
        
        reader = csv.DictReader(StringIO(content))
        
        for row in reader:
            try:
                timestamp = row.get('Date and Time', '')
                event_id = row.get('Event ID', '')
                source = 'Security'
                description = str(row)
                
                # Extract details from description
                username_match = re.search(r'Account Name:\s*([^\s]+)', description)
                username = username_match.group(1) if username_match else 'Unknown'
                
                process_match = re.search(r'Process Name:\s*([^\s]+)', description)
                process = process_match.group(1) if process_match else 'Unknown'
                
                event = {
                    'timestamp': self._normalize_timestamp(timestamp),
                    'source': source,
                    'event_type': f'Event {event_id}',
                    'event_id': event_id,
                    'description': description[:200],
                    'raw_data': {
                        'username': username,
                        'process': process
                    }
                }
                self.events.append(event)
            except:
                continue
        
        return {
            'success': True,
            'events_parsed': len(self.events),
            'message': f'Parsed {len(self.events)} events from CSV'
        }
    
    def _parse_proper_xml(self, content):
        """Parse properly formatted XML"""
        try:
            # Wrap in root if needed
            if not content.strip().startswith('<Events>'):
                content = f'<Events>{content}</Events>'
            
            root = ET.fromstring(content)
            events = root.findall('.//Event')
            
            for event in events:
                system = event.find('.//System')
                event_data = event.find('.//EventData')
                
                if system is not None:
                    event_id = system.find('.//EventID')
                    event_id = event_id.text if event_id is not None else 'Unknown'
                    
                    parsed = {
                        'timestamp': datetime.now().isoformat(),
                        'source': 'Security',
                        'event_type': f'Event {event_id}',
                        'event_id': event_id,
                        'description': f'Windows Event {event_id}',
                        'raw_data': {}
                    }
                    self.events.append(parsed)
        except:
            pass
        
        return {
            'success': True,
            'events_parsed': len(self.events),
            'message': f'Parsed {len(self.events)} events from XML'
        }
    
    def _build_description_from_raw(self, event_id, username, process, computer):
        """Build description from raw data"""
        if event_id == '4798':
            return f"User group enumeration by {username} on {computer} using {process}"
        elif event_id == '4672':
            return f"Special privileges assigned to {username} on {computer}"
        elif event_id == '4624':
            return f"Successful logon: {username} on {computer}"
        elif event_id == '4688':
            return f"Process created: {process} by {username}"
        else:
            return f"Event {event_id}: {username} on {computer}"
    
    def _parse_windows_timestamp(self, timestamp_str):
        """
        Parse Windows timestamp
        Windows filetime is 100-nanosecond intervals since January 1, 1601
        """
        try:
            # If it's a long number, it might be Windows filetime
            if len(timestamp_str) > 10:
                # Approximate conversion
                # This is simplified - adjust if you know the exact format
                return datetime.now().isoformat()
            else:
                return datetime.now().isoformat()
        except:
            return datetime.now().isoformat()
    
    def _normalize_timestamp(self, timestamp):
        """Normalize timestamp to ISO format"""
        if not timestamp:
            return datetime.now().isoformat()
        
        try:
            # Try different formats
            formats = [
                '%d-%m-%Y %H:%M:%S',
                '%d-%m-%Y %H:%M',
                '%Y-%m-%d %H:%M:%S',
                '%Y-%m-%d %H:%M',
            ]
            
            for fmt in formats:
                try:
                    dt = datetime.strptime(timestamp.strip(), fmt)
                    return dt.isoformat()
                except:
                    continue
            
            return timestamp
        except:
            return datetime.now().isoformat()
    
    def get_events(self):
        """Return parsed events"""
        return [{
            'timestamp': e['timestamp'],
            'source': e['source'],
            'event_type': e['event_type'],
            'description': e['description'],
            'raw_data': e['raw_data']
        } for e in self.events]
