"""
Windows Event Log Parser - Real Data Support
Handles XML, CSV, and structured text formats from Windows Event Viewer
"""
import xml.etree.ElementTree as ET
from datetime import datetime
import re
import csv
from io import StringIO


class WindowsEventLogParser:
    def __init__(self):
        self.events = []
    
    def parse_file(self, filepath):
        """
        Auto-detect format and parse Windows Event Log file
        Supports: XML, CSV, TXT (structured)
        """
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            # Detect format
            if '<Event' in content:
                return self.parse_xml_format(content)
            elif content.strip().startswith('Keywords'):
                return self.parse_structured_text(content)
            elif ',' in content and 'Date and Time' in content:
                return self.parse_csv_format(content)
            else:
                return self.parse_structured_text(content)
                
        except Exception as e:
            return {'error': f'File parsing failed: {str(e)}'}
    
    def parse_xml_format(self, content):
        """Parse XML format event logs"""
        try:
            # Extract individual Event blocks
            event_pattern = r'<Event[^>]*>(.*?)</Event>'
            event_matches = re.findall(event_pattern, content, re.DOTALL)
            
            if not event_matches:
                # Try wrapping in root element
                if not content.strip().startswith('<Events>'):
                    content = f'<Events>{content}</Events>'
                root = ET.fromstring(content)
                event_matches = root.findall('.//Event')
            
            for event_match in event_matches:
                if isinstance(event_match, str):
                    event_xml = f'<Event>{event_match}</Event>'
                    try:
                        event = ET.fromstring(event_xml)
                    except:
                        continue
                else:
                    event = event_match
                
                parsed = self._parse_xml_event(event)
                if parsed:
                    self.events.append(parsed)
            
            return {
                'success': True,
                'events_parsed': len(self.events),
                'message': f'Parsed {len(self.events)} XML events'
            }
        except Exception as e:
            return {'error': f'XML parsing error: {str(e)}'}
    
    def parse_structured_text(self, content):
        """
        Parse structured text format from Event Viewer export
        Format: Keywords Date and Time Source Event ID Task Category ...
        """
        try:
            lines = content.strip().split('\n')
            
            # Skip header line if present
            start_idx = 0
            if lines[0].startswith('Keywords'):
                start_idx = 1
            
            for line in lines[start_idx:]:
                line = line.strip()
                if not line:
                    continue
                
                # Parse structured line
                parsed = self._parse_structured_line(line)
                if parsed:
                    self.events.append(parsed)
            
            return {
                'success': True,
                'events_parsed': len(self.events),
                'message': f'Parsed {len(self.events)} text events'
            }
        except Exception as e:
            return {'error': f'Text parsing error: {str(e)}'}
    
    def parse_csv_format(self, content):
        """Parse CSV format event logs"""
        try:
            # Use csv reader
            reader = csv.DictReader(StringIO(content))
            
            for row in reader:
                parsed = self._parse_csv_row(row)
                if parsed:
                    self.events.append(parsed)
            
            return {
                'success': True,
                'events_parsed': len(self.events),
                'message': f'Parsed {len(self.events)} CSV events'
            }
        except Exception as e:
            return {'error': f'CSV parsing error: {str(e)}'}
    
    def _parse_xml_event(self, event):
        """Parse single XML event"""
        try:
            # Find System section
            system = event.find('.//{*}System')
            if system is None:
                system = event.find('.//System')
            
            if system is not None:
                event_id = system.find('.//{*}EventID')
                if event_id is None:
                    event_id = system.find('.//EventID')
                event_id = event_id.text if event_id is not None else 'Unknown'
                
                time_elem = system.find('.//{*}TimeCreated')
                if time_elem is None:
                    time_elem = system.find('.//TimeCreated')
                timestamp = time_elem.get('SystemTime') if time_elem is not None else None
                
                provider = system.find('.//{*}Provider')
                if provider is None:
                    provider = system.find('.//Provider')
                source = provider.get('Name') if provider is not None else 'Unknown'
                
                computer = system.find('.//{*}Computer')
                if computer is None:
                    computer = system.find('.//Computer')
                computer = computer.text if computer is not None else 'Unknown'
            else:
                event_id = 'Unknown'
                timestamp = None
                source = 'Unknown'
                computer = 'Unknown'
            
            # Find EventData
            event_data = event.find('.//{*}EventData')
            if event_data is None:
                event_data = event.find('.//EventData')
            
            data_items = {}
            if event_data is not None:
                for data in event_data:
                    name = data.get('Name', 'Data')
                    value = data.text or ''
                    data_items[name] = value
            
            description = self._build_description(event_id, data_items)
            
            return {
                'timestamp': self._normalize_timestamp(timestamp),
                'source': source,
                'event_type': f'Event {event_id}',
                'event_id': event_id,
                'computer': computer,
                'description': description,
                'raw_data': data_items
            }
        except Exception as e:
            print(f"XML event parse error: {str(e)}")
            return None
    
    def _parse_structured_line(self, line):
        """
        Parse structured text line
        Format: Audit Success 17-02-2026 22:19:10 Microsoft-Windows-Security-Auditing 4798 ...
        """
        try:
            # Split by tab or multiple spaces
            parts = re.split(r'\t+|\s{2,}', line)
            
            if len(parts) < 5:
                return None
            
            keywords = parts[0]
            date_time = parts[1] if len(parts) > 1 else ''
            
            # Try to find time component
            time_part = ''
            source = ''
            event_id = ''
            
            # Look for time pattern (HH:MM:SS or HH:MM)
            for i, part in enumerate(parts[2:], start=2):
                if re.match(r'\d{2}:\d{2}(:\d{2})?', part):
                    time_part = part
                    date_time = f"{date_time} {time_part}"
                    source = parts[i+1] if i+1 < len(parts) else ''
                    event_id = parts[i+2] if i+2 < len(parts) else ''
                    break
            
            # If no time found, continue parsing
            if not time_part:
                source = parts[2] if len(parts) > 2 else ''
                event_id = parts[3] if len(parts) > 3 else ''
            
            # Find description in quotes
            description_match = re.search(r'"([^"]*)"', line)
            description = description_match.group(1) if description_match else line
            
            # Parse description for key information
            data_items = self._extract_data_from_description(description)
            
            return {
                'timestamp': self._normalize_timestamp(date_time),
                'source': source or 'Security',
                'event_type': f'Event {event_id}',
                'event_id': event_id,
                'keywords': keywords,
                'description': description[:200],
                'raw_data': data_items
            }
        except Exception as e:
            print(f"Structured line parse error: {str(e)}")
            return None
    
    def _parse_csv_row(self, row):
        """Parse CSV row"""
        try:
            date_time = row.get('Date and Time', '')
            event_id = row.get('Event ID', '')
            source = row.get('Source', 'Security')
            keywords = row.get('Keywords', '')
            description = row.get('Task Category', '') + ' ' + str(row)
            
            # Try to extract more details from description
            data_items = self._extract_data_from_description(str(row))
            
            return {
                'timestamp': self._normalize_timestamp(date_time),
                'source': source,
                'event_type': f'Event {event_id}',
                'event_id': event_id,
                'keywords': keywords,
                'description': description[:200],
                'raw_data': data_items
            }
        except Exception as e:
            print(f"CSV row parse error: {str(e)}")
            return None
    
    def _extract_data_from_description(self, description):
        """Extract structured data from description text"""
        data = {}
        
        # Extract Subject information
        subject_match = re.search(r'Subject:.*?Security ID:\s*([^\s]+).*?Account Name:\s*([^\s]+)', description, re.DOTALL)
        if subject_match:
            data['SubjectUserSid'] = subject_match.group(1)
            data['SubjectUserName'] = subject_match.group(2)
        
        # Extract Process information
        process_match = re.search(r'Process.*?Process Name:\s*([^\s]+)', description, re.DOTALL)
        if process_match:
            data['ProcessName'] = process_match.group(1)
        
        # Extract Logon ID
        logon_match = re.search(r'Logon ID:\s*(0x[0-9a-fA-F]+)', description)
        if logon_match:
            data['LogonId'] = logon_match.group(1)
        
        return data
    
    def _build_description(self, event_id, data_items):
        """Build human-readable description"""
        event_id = str(event_id)
        
        if event_id == '4798':
            subject = data_items.get('SubjectUserName', 'Unknown')
            target = data_items.get('TargetUserName', subject)
            process = data_items.get('CallerProcessName', 'Unknown')
            return f"Group enumeration: {subject} enumerated {target} using {process}"
        
        elif event_id == '4672':
            user = data_items.get('SubjectUserName', 'Unknown')
            return f"Special privileges assigned to {user}"
        
        elif event_id == '4624':
            user = data_items.get('TargetUserName', 'Unknown')
            logon_type = data_items.get('LogonType', 'Unknown')
            ip = data_items.get('IpAddress', 'local')
            return f"Successful logon: {user} (Type {logon_type}) from {ip}"
        
        elif event_id == '4625':
            user = data_items.get('TargetUserName', 'Unknown')
            ip = data_items.get('IpAddress', 'local')
            return f"Failed logon: {user} from {ip}"
        
        elif event_id == '4688':
            process = data_items.get('NewProcessName', 'Unknown')
            user = data_items.get('SubjectUserName', 'Unknown')
            return f"Process created: {process} by {user}"
        
        elif event_id == '4689':
            process = data_items.get('ProcessName', 'Unknown')
            return f"Process terminated: {process}"
        
        else:
            # Generic description from data
            items = [f"{k}:{v}" for k, v in list(data_items.items())[:3] if v]
            return ' | '.join(items) if items else f"Event {event_id}"
    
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
                '%Y-%m-%dT%H:%M:%S',
                '%Y-%m-%dT%H:%M:%S.%fZ',
            ]
            
            timestamp = str(timestamp).replace('Z', '').strip()
            
            for fmt in formats:
                try:
                    dt = datetime.strptime(timestamp, fmt)
                    return dt.isoformat()
                except:
                    continue
            
            return timestamp
        except:
            return datetime.now().isoformat()
    
    def get_events(self):
        """Return parsed events in timeline format"""
        timeline_events = []
        for event in self.events:
            timeline_events.append({
                'timestamp': event['timestamp'],
                'source': event['source'],
                'event_type': event['event_type'],
                'description': event['description'],
                'raw_data': event['raw_data']
            })
        return timeline_events
