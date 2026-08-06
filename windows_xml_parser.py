"""
Windows Event Log XML Parser
Parses Windows Security Event Logs in XML format
"""
import xml.etree.ElementTree as ET
from datetime import datetime
import re


class WindowsEventXMLParser:
    def __init__(self):
        self.events = []
    
    def parse_xml_log(self, filepath):
        """Parse Windows Event Log XML format"""
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
            
            # Handle concatenated XML events (no root element)
            # Wrap in root element if needed
            if not content.strip().startswith('<?xml'):
                content = '<?xml version="1.0"?><Events>' + content + '</Events>'
            elif '<Events>' not in content:
                # Multiple <Event> tags without wrapper
                content = content.replace('<?xml version="1.0"?>', '', 1)
                content = '<?xml version="1.0"?><Events>' + content + '</Events>'
            
            root = ET.fromstring(content)
            
            # Find all Event elements
            events = root.findall('.//Event')
            if not events:
                # Try without namespace
                events = root.findall('Event')
            
            for event in events:
                parsed_event = self._parse_single_event(event)
                if parsed_event:
                    self.events.append(parsed_event)
            
            return {
                'success': True,
                'events_parsed': len(self.events),
                'message': f'Parsed {len(self.events)} events from XML'
            }
        except Exception as e:
            return {'error': f'XML parsing error: {str(e)}'}
    
    def _parse_single_event(self, event_elem):
        """Parse a single Event XML element"""
        try:
            # Extract System information
            system = event_elem.find('.//{*}System') or event_elem.find('System')
            if system is None:
                return None
            
            # Get Event ID
            event_id_elem = system.find('.//{*}EventID') or system.find('EventID')
            event_id = event_id_elem.text if event_id_elem is not None else 'Unknown'
            
            # Get TimeCreated
            time_elem = system.find('.//{*}TimeCreated') or system.find('TimeCreated')
            timestamp = 'Unknown'
            if time_elem is not None:
                timestamp = time_elem.get('SystemTime') or datetime.now().isoformat()
            
            # Get Provider/Source
            provider_elem = system.find('.//{*}Provider') or system.find('Provider')
            source = 'Unknown'
            if provider_elem is not None:
                source = provider_elem.get('Name', 'Unknown')
            
            # Get Computer
            computer_elem = system.find('.//{*}Computer') or system.find('Computer')
            computer = computer_elem.text if computer_elem is not None else 'Unknown'
            
            # Get Security UserID
            security_elem = system.find('.//{*}Security') or system.find('Security')
            user_id = 'N/A'
            if security_elem is not None:
                user_id = security_elem.get('UserID', 'N/A')
            
            # Extract EventData
            event_data = event_elem.find('.//{*}EventData') or event_elem.find('EventData')
            description_parts = []
            event_details = {}
            
            if event_data is not None:
                for data in event_data.findall('.//{*}Data') or event_data.findall('Data'):
                    name = data.get('Name', 'Unknown')
                    value = data.text or ''
                    event_details[name] = value
                    description_parts.append(f"{name}: {value}")
            
            # Build description
            description = f"Event {event_id} on {computer}"
            if description_parts:
                description += " - " + ", ".join(description_parts[:3])  # First 3 fields
            
            return {
                'timestamp': self._normalize_timestamp(timestamp),
                'event_id': event_id,
                'source': source,
                'computer': computer,
                'user_id': user_id,
                'description': description,
                'event_details': event_details,
                'event_type': self._get_event_type(event_id)
            }
        except Exception as e:
            print(f"Error parsing event: {e}")
            return None
    
    def _normalize_timestamp(self, timestamp_str):
        """Convert various Windows timestamp formats to ISO format"""
        try:
            # Try ISO format
            if 'T' in timestamp_str:
                dt = datetime.fromisoformat(timestamp_str.replace('Z', '+00:00'))
                return dt.strftime('%Y-%m-%d %H:%M:%S')
            # Try Windows format: 17-02-2026 22:19:10
            elif '-' in timestamp_str and ':' in timestamp_str:
                # Parse DD-MM-YYYY HH:MM:SS
                dt = datetime.strptime(timestamp_str, '%d-%m-%Y %H:%M:%S')
                return dt.strftime('%Y-%m-%d %H:%M:%S')
            else:
                return timestamp_str
        except:
            return timestamp_str
    
    def _get_event_type(self, event_id):
        """Map Event ID to event type"""
        event_map = {
            '4624': 'Successful Logon',
            '4625': 'Failed Logon',
            '4634': 'Logoff',
            '4648': 'Logon using explicit credentials',
            '4672': 'Special Privileges Assigned',
            '4688': 'Process Creation',
            '4689': 'Process Termination',
            '4698': 'Scheduled Task Created',
            '4702': 'Scheduled Task Updated',
            '4720': 'User Account Created',
            '4726': 'User Account Deleted',
            '4732': 'Member Added to Security Group',
            '4733': 'Member Removed from Security Group',
            '4740': 'User Account Locked Out',
            '4767': 'User Account Unlocked',
            '4776': 'Credential Validation',
            '4798': 'Group Membership Enumerated',
            '5140': 'Network Share Accessed',
            '5145': 'Network Share Object Checked'
        }
        return event_map.get(str(event_id), f'Event {event_id}')
    
    def get_timeline_events(self):
        """Convert parsed events to timeline format"""
        timeline_events = []
        
        for event in self.events:
            timeline_event = {
                'timestamp': event['timestamp'],
                'source': 'Windows Security Log',
                'event_type': event['event_type'],
                'description': f"{event['event_type']} - {event['description']}",
                'raw_data': event
            }
            timeline_events.append(timeline_event)
        
        return timeline_events
