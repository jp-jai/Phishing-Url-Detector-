"""
Windows Event Log CSV/TXT Parser
Handles CSV and TXT format Windows Event Logs exported from Event Viewer
"""
import csv
import re
from datetime import datetime


class WindowsEventTextParser:
    def __init__(self):
        self.events = []
    
    def parse_csv_file(self, filepath):
        """Parse Windows Event Log CSV file"""
        try:
            with open(filepath, 'r', encoding='utf-8-sig', errors='ignore') as f:
                # Try to detect delimiter
                sample = f.read(1024)
                f.seek(0)
                
                # Check if it's tab-separated
                if '\t' in sample and sample.count('\t') > sample.count(','):
                    delimiter = '\t'
                else:
                    delimiter = ','
                
                reader = csv.DictReader(f, delimiter=delimiter)
                
                for row in reader:
                    parsed_event = self._parse_csv_row(row)
                    if parsed_event:
                        self.events.append(parsed_event)
            
            return {"success": f"Parsed {len(self.events)} events from CSV"}
        except Exception as e:
            return {"error": f"CSV parsing error: {str(e)}"}
    
    def parse_txt_file(self, filepath):
        """Parse Windows Event Log TXT file (structured format)"""
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            # Try to detect if it's tab-delimited structure
            lines = content.strip().split('\n')
            
            if len(lines) < 2:
                return {"error": "File too short or empty"}
            
            # Check if first line looks like headers
            first_line = lines[0]
            if 'Keywords' in first_line or 'Event ID' in first_line:
                # Tab-delimited format
                events = self._parse_tabular_txt(lines)
            else:
                # Try freeform parsing
                events = self._parse_freeform_txt(content)
            
            self.events.extend(events)
            return {"success": f"Parsed {len(events)} events from TXT"}
        except Exception as e:
            return {"error": f"TXT parsing error: {str(e)}"}
    
    def _parse_csv_row(self, row):
        """Parse a single CSV row"""
        try:
            # Common field mappings for Windows Event Logs
            event_id = (row.get('Event ID') or row.get('EventID') or 
                       row.get('Id') or 'Unknown')
            
            # Parse timestamp
            date_time = (row.get('Date and Time') or row.get('DateTime') or 
                        row.get('Date') or row.get('Time') or '')
            timestamp = self._parse_timestamp(date_time)
            
            # Get source
            source = (row.get('Source') or row.get('Provider') or 
                     'Windows Event Log')
            
            # Get category/task
            category = (row.get('Task Category') or row.get('Category') or 
                       row.get('Task') or 'General')
            
            # Get keywords (often indicates success/failure)
            keywords = row.get('Keywords') or ''
            
            # Get full event description
            description = self._extract_description(row)
            
            # Parse key fields from description
            parsed_fields = self._parse_event_description(description, event_id)
            
            return {
                'timestamp': timestamp,
                'source': source,
                'event_type': f'EventID {event_id}',
                'event_id': event_id,
                'category': category,
                'keywords': keywords,
                'description': description[:200],  # Truncate for display
                'raw_data': {
                    'full_description': description,
                    'keywords': keywords,
                    **parsed_fields
                }
            }
        except Exception as e:
            print(f"Error parsing CSV row: {e}")
            return None
    
    def _parse_tabular_txt(self, lines):
        """Parse tab-delimited TXT format"""
        events = []
        try:
            # First line is header
            headers = lines[0].split('\t')
            headers = [h.strip() for h in headers]
            
            for line in lines[1:]:
                if not line.strip():
                    continue
                
                values = line.split('\t')
                row = dict(zip(headers, values))
                
                parsed_event = self._parse_csv_row(row)
                if parsed_event:
                    events.append(parsed_event)
        except Exception as e:
            print(f"Error in tabular parsing: {e}")
        
        return events
    
    def _parse_freeform_txt(self, content):
        """Parse freeform text format"""
        events = []
        
        # Try to split by common separators
        blocks = re.split(r'\n\s*\n|\n-{5,}', content)
        
        for block in blocks:
            if not block.strip():
                continue
            
            # Extract event information using regex
            event_info = {}
            
            # Event ID
            event_id_match = re.search(r'Event\s*ID[:\s]+(\d+)', block, re.IGNORECASE)
            if event_id_match:
                event_info['event_id'] = event_id_match.group(1)
            
            # Timestamp
            time_match = re.search(r'(\d{1,2}[-/]\d{1,2}[-/]\d{4}\s+\d{1,2}:\d{2}(?::\d{2})?)', block)
            if time_match:
                event_info['timestamp'] = self._parse_timestamp(time_match.group(1))
            
            # Source
            source_match = re.search(r'Source[:\s]+([\w-]+)', block, re.IGNORECASE)
            if source_match:
                event_info['source'] = source_match.group(1)
            
            if event_info:
                events.append({
                    'timestamp': event_info.get('timestamp', datetime.now().isoformat()),
                    'source': event_info.get('source', 'Windows Event Log'),
                    'event_type': f"EventID {event_info.get('event_id', 'Unknown')}",
                    'event_id': event_info.get('event_id', 'Unknown'),
                    'description': block[:200],
                    'raw_data': {'full_text': block}
                })
        
        return events
    
    def _parse_timestamp(self, date_string):
        """Parse various timestamp formats"""
        if not date_string:
            return datetime.now().isoformat()
        
        date_string = date_string.strip()
        
        # Common formats in Windows Event Logs
        formats = [
            '%d-%m-%Y %H:%M:%S',
            '%d-%m-%Y %H:%M',
            '%m/%d/%Y %H:%M:%S',
            '%m/%d/%Y %I:%M:%S %p',
            '%Y-%m-%d %H:%M:%S',
            '%d/%m/%Y %H:%M:%S',
        ]
        
        for fmt in formats:
            try:
                dt = datetime.strptime(date_string, fmt)
                return dt.isoformat()
            except ValueError:
                continue
        
        # If all else fails, return current time
        return datetime.now().isoformat()
    
    def _extract_description(self, row):
        """Extract event description from row"""
        # Look for common description fields
        for field in row.keys():
            if any(keyword in field.lower() for keyword in ['description', 'message', 'details']):
                return row[field]
        
        # If no description field, combine all non-standard fields
        exclude_fields = {'Keywords', 'Date and Time', 'Source', 'Event ID', 
                         'Task Category', 'Computer', 'Level'}
        
        parts = []
        for key, value in row.items():
            if key not in exclude_fields and value:
                parts.append(f"{key}: {value}")
        
        return ' | '.join(parts)
    
    def _parse_event_description(self, description, event_id):
        """Extract structured data from event description"""
        fields = {}
        
        # Extract Security ID
        sid_match = re.search(r'Security ID[:\s]+([\w\\-]+)', description)
        if sid_match:
            fields['security_id'] = sid_match.group(1)
        
        # Extract Account Name
        account_match = re.search(r'Account Name[:\s]+([\w]+)', description)
        if account_match:
            fields['account_name'] = account_match.group(1)
        
        # Extract Process ID
        pid_match = re.search(r'Process ID[:\s]+(0x[\da-fA-F]+)', description)
        if pid_match:
            fields['process_id'] = pid_match.group(1)
        
        # Extract Process Name
        process_match = re.search(r'Process Name[:\s]+([^\n]+)', description)
        if process_match:
            fields['process_name'] = process_match.group(1).strip()
        
        # Extract Logon ID
        logon_match = re.search(r'Logon ID[:\s]+(0x[\da-fA-F]+)', description)
        if logon_match:
            fields['logon_id'] = logon_match.group(1)
        
        # Extract Computer/Domain
        computer_match = re.search(r'Account Domain[:\s]+([\w-]+)', description)
        if computer_match:
            fields['domain'] = computer_match.group(1)
        
        return fields
    
    def get_events(self):
        """Return parsed events"""
        return self.events
