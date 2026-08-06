"""
Windows Event Log XML Parser
Handles XML format from Windows Event Logs (.evtx exports)
"""
import xml.etree.ElementTree as ET
from datetime import datetime
import re


class WindowsEventLogXMLParser:
    def __init__(self):
        self.events = []
    
    def parse_xml(self, filepath):
        """
        Parse Windows Event Log XML export
        """
        try:
            # Read file content
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            # Windows Event Log XML often has multiple root elements, wrap them
            if not content.strip().startswith('<?xml'):
                # Add XML wrapper if missing
                content = '<?xml version="1.0" encoding="utf-8"?>\n<Events>\n' + content + '\n</Events>'
            elif '<Events>' not in content:
                # Wrap multiple <Event> tags
                content = content.replace('<?xml version="1.0" encoding="utf-8"?>', 
                                        '<?xml version="1.0" encoding="utf-8"?>\n<Events>')
                content += '\n</Events>'
            
            # Parse XML
            try:
                root = ET.fromstring(content)
            except ET.ParseError:
                # Try to fix common XML issues
                content = self._fix_xml_content(content)
                root = ET.fromstring(content)
            
            events = []
            
            # Find all Event elements
            event_elements = root.findall('.//Event') if root.tag == 'Events' else [root]
            
            for event_elem in event_elements:
                try:
                    event_data = self._parse_event_element(event_elem)
                    if event_data:
                        events.append(event_data)
                except Exception as e:
                    print(f"Error parsing event: {e}")
                    continue
            
            self.events = events
            return events
            
        except Exception as e:
            raise Exception(f"Failed to parse Windows Event Log XML: {str(e)}")
    
    def _parse_event_element(self, event_elem):
        """Parse individual Event XML element"""
        event = {}
        
        # Extract System information
        system = event_elem.find('.//System')
        if system is not None:
            # Event ID
            event_id_elem = system.find('.//EventID')
            event['event_id'] = event_id_elem.text if event_id_elem is not None else 'Unknown'
            
            # Timestamp
            time_created = system.find('.//TimeCreated')
            if time_created is not None:
                timestamp = time_created.get('SystemTime', '')
                event['timestamp'] = self._parse_timestamp(timestamp)
            else:
                event['timestamp'] = datetime.now().isoformat()
            
            # Source/Provider
            provider = system.find('.//Provider')
            if provider is not None:
                event['source'] = provider.get('Name', 'Windows')
            else:
                event['source'] = 'Windows'
            
            # Computer
            computer = system.find('.//Computer')
            event['computer'] = computer.text if computer is not None else 'Unknown'
            
            # Task Category
            task = system.find('.//Task')
            event['task'] = task.text if task is not None else ''
            
            # Keywords
            keywords = system.find('.//Keywords')
            event['keywords'] = keywords.text if keywords is not None else ''
        
        # Extract EventData
        event_data_elem = event_elem.find('.//EventData')
        event_data_parts = []
        
        if event_data_elem is not None:
            for data in event_data_elem.findall('.//Data'):
                name = data.get('Name', 'Data')
                value = data.text or ''
                if value:
                    event_data_parts.append(f"{name}: {value}")
        
        # Build description
        description_parts = [
            f"Event ID: {event.get('event_id', 'Unknown')}",
            f"Source: {event.get('source', 'Windows')}"
        ]
        
        if event.get('task'):
            description_parts.append(f"Task: {event['task']}")
        
        if event_data_parts:
            description_parts.append(' | '.join(event_data_parts[:5]))  # Limit to first 5 fields
        
        description = ' | '.join(description_parts)
        
        return {
            'timestamp': event.get('timestamp', datetime.now().isoformat()),
            'source': event.get('source', 'Windows Event Log'),
            'event_type': f"Event {event.get('event_id', 'Unknown')}",
            'description': description[:500],  # Limit length
            'raw_data': event
        }
    
    def _parse_timestamp(self, timestamp_str):
        """Parse Windows Event Log timestamp"""
        try:
            # Windows format: 2026-02-17T22:19:10.1234567Z
            dt = datetime.fromisoformat(timestamp_str.replace('Z', '+00:00'))
            return dt.isoformat()
        except:
            try:
                dt = datetime.strptime(timestamp_str, '%Y-%m-%dT%H:%M:%S.%fZ')
                return dt.isoformat()
            except:
                return datetime.now().isoformat()
    
    def _fix_xml_content(self, content):
        """Attempt to fix common XML parsing issues"""
        # Remove null bytes
        content = content.replace('\x00', '')
        
        # Fix unclosed tags (basic attempt)
        if content.count('<Event>') != content.count('</Event>'):
            # Add missing closing tags
            open_count = content.count('<Event>')
            close_count = content.count('</Event>')
            if open_count > close_count:
                content += '</Event>' * (open_count - close_count)
        
        return content
