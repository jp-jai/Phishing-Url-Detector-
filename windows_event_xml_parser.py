"""
Windows Event Log XML Parser
Handles XML format Windows Event Logs
"""
import xml.etree.ElementTree as ET
from datetime import datetime
import re


class WindowsEventXMLParser:
    def __init__(self):
        self.events = []
    
    def parse_xml_file(self, filepath):
        """Parse Windows Event Log XML file"""
        try:
            tree = ET.parse(filepath)
            root = tree.getroot()
            
            # Handle different XML structures
            if root.tag == 'Events':
                events = root.findall('.//Event')
            else:
                events = [root] if root.tag == 'Event' else root.findall('.//Event')
            
            for event in events:
                parsed_event = self._parse_event_element(event)
                if parsed_event:
                    self.events.append(parsed_event)
            
            return {"success": f"Parsed {len(self.events)} events from XML"}
        except Exception as e:
            return {"error": f"XML parsing error: {str(e)}"}
    
    def parse_xml_string(self, xml_string):
        """Parse XML string containing Windows Event Log data"""
        try:
            # Clean up the XML string
            xml_string = xml_string.strip()
            
            # If it doesn't have root element, wrap it
            if not xml_string.startswith('<?xml') and not xml_string.startswith('<Events>'):
                xml_string = f'<Events>{xml_string}</Events>'
            
            root = ET.fromstring(xml_string)
            
            # Find all Event elements
            events = root.findall('.//Event') if root.tag == 'Events' else [root]
            
            for event in events:
                parsed_event = self._parse_event_element(event)
                if parsed_event:
                    self.events.append(parsed_event)
            
            return {"success": f"Parsed {len(self.events)} events from XML string"}
        except Exception as e:
            return {"error": f"XML string parsing error: {str(e)}"}
    
    def _parse_event_element(self, event):
        """Parse individual Event XML element"""
        try:
            # Extract System information
            system = event.find('./System') or event.find('.//System')
            if system is None:
                return None
            
            event_id = self._get_text(system, 'EventID')
            time_created = self._get_attribute(system, 'TimeCreated', 'SystemTime')
            computer = self._get_text(system, 'Computer')
            channel = self._get_text(system, 'Channel')
            
            # Extract EventData
            event_data = {}
            event_data_elem = event.find('./EventData') or event.find('.//EventData')
            if event_data_elem is not None:
                for data in event_data_elem.findall('Data'):
                    name = data.get('Name', 'Data')
                    value = data.text or ''
                    event_data[name] = value
            
            # Build description
            description = self._build_description(event_id, event_data)
            
            return {
                'timestamp': time_created or datetime.now().isoformat(),
                'source': 'Windows Event Log (XML)',
                'event_type': f'EventID {event_id}',
                'event_id': event_id,
                'computer': computer,
                'channel': channel,
                'description': description,
                'raw_data': event_data
            }
        except Exception as e:
            print(f"Error parsing event element: {e}")
            return None
    
    def _get_text(self, element, tag):
        """Safely get text from XML element"""
        child = element.find(tag)
        return child.text if child is not None else None
    
    def _get_attribute(self, element, tag, attribute):
        """Safely get attribute from XML element"""
        child = element.find(tag)
        return child.get(attribute) if child is not None else None
    
    def _build_description(self, event_id, event_data):
        """Build human-readable description from event data"""
        if event_id == '4798':
            return (f"User account enumeration: "
                   f"Subject={event_data.get('SubjectUserName', 'Unknown')}, "
                   f"Target={event_data.get('TargetUserName', 'Unknown')}, "
                   f"Process={event_data.get('ProcessName', 'Unknown')}")
        elif event_id == '4672':
            return f"Special privileges assigned to {event_data.get('SubjectUserName', 'Unknown')}"
        elif event_id == '4624':
            return f"Successful logon: User={event_data.get('TargetUserName', 'Unknown')}"
        elif event_id == '4625':
            return f"Failed logon: User={event_data.get('TargetUserName', 'Unknown')}"
        else:
            return f"Event {event_id}: {', '.join(f'{k}={v}' for k, v in list(event_data.items())[:3])}"
    
    def get_events(self):
        """Return parsed events"""
        return self.events
