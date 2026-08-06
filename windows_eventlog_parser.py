"""
Windows Event Log CSV Parser
Handles CSV exports from Windows Event Viewer
"""
import pandas as pd
from datetime import datetime
import re


class WindowsEventLogParser:
    def __init__(self):
        self.events = []
    
    def parse_csv(self, filepath):
        """
        Parse Windows Event Log CSV export
        Expected columns: Keywords, Date and Time, Source, Event ID, Task Category, Description
        """
        try:
            # Try different encodings
            for encoding in ['utf-16', 'utf-8', 'latin1']:
                try:
                    df = pd.read_csv(filepath, encoding=encoding)
                    break
                except:
                    continue
            
            # Common Windows Event Log column names (case-insensitive matching)
            timestamp_cols = ['Date and Time', 'DateTime', 'Date', 'TimeCreated', 'Time']
            event_id_cols = ['Event ID', 'EventID', 'Id']
            source_cols = ['Source', 'Provider', 'ProviderName']
            category_cols = ['Task Category', 'Category', 'Task']
            
            # Find actual column names
            df_columns_lower = {col.lower(): col for col in df.columns}
            
            timestamp_col = None
            for col in timestamp_cols:
                if col.lower() in df_columns_lower:
                    timestamp_col = df_columns_lower[col.lower()]
                    break
            
            event_id_col = None
            for col in event_id_cols:
                if col.lower() in df_columns_lower:
                    event_id_col = df_columns_lower[col.lower()]
                    break
            
            source_col = None
            for col in source_cols:
                if col.lower() in df_columns_lower:
                    source_col = df_columns_lower[col.lower()]
                    break
            
            # Get description/message column (usually the longest text field)
            desc_col = None
            for col in df.columns:
                if col.lower() not in ['keywords', 'date and time', 'source', 'event id', 'task category', 'computer']:
                    desc_col = col
                    break
            
            if not timestamp_col:
                # Try to parse without explicit timestamp
                timestamp_col = df.columns[1] if len(df.columns) > 1 else df.columns[0]
            
            events = []
            for idx, row in df.iterrows():
                try:
                    # Parse timestamp
                    timestamp_str = str(row.get(timestamp_col, ''))
                    timestamp = self._parse_windows_timestamp(timestamp_str)
                    
                    # Extract event details
                    event_id = str(row.get(event_id_col, 'Unknown')) if event_id_col else 'Unknown'
                    source = str(row.get(source_col, 'Windows')) if source_col else 'Windows'
                    
                    # Build description
                    description_parts = []
                    if event_id_col:
                        description_parts.append(f"Event ID: {event_id}")
                    if desc_col and desc_col in row:
                        desc_text = str(row[desc_col])[:200]  # Limit length
                        description_parts.append(desc_text)
                    
                    description = " | ".join(description_parts) if description_parts else str(row.to_dict())[:200]
                    
                    event = {
                        'timestamp': timestamp,
                        'source': source,
                        'event_type': f"Event {event_id}",
                        'description': description,
                        'raw_data': {
                            'event_id': event_id,
                            'source': source,
                            'row_data': row.to_dict()
                        }
                    }
                    events.append(event)
                    
                except Exception as e:
                    print(f"Error parsing row {idx}: {e}")
                    continue
            
            self.events = events
            return events
            
        except Exception as e:
            raise Exception(f"Failed to parse Windows Event Log CSV: {str(e)}")
    
    def _parse_windows_timestamp(self, timestamp_str):
        """Parse various Windows timestamp formats"""
        # Common Windows formats
        formats = [
            '%d-%m-%Y %H:%M:%S',  # 17-02-2026 22:19:10
            '%d-%m-%Y %H:%M',     # 17-02-2026 22:19
            '%m/%d/%Y %H:%M:%S',  # 02/17/2026 22:19:10
            '%Y-%m-%d %H:%M:%S',  # 2026-02-17 22:19:10
            '%d/%m/%Y %H:%M:%S',  # 17/02/2026 22:19:10
        ]
        
        for fmt in formats:
            try:
                dt = datetime.strptime(timestamp_str.strip(), fmt)
                return dt.isoformat()
            except:
                continue
        
        # Fallback to pandas
        try:
            dt = pd.to_datetime(timestamp_str)
            return dt.isoformat()
        except:
            return datetime.now().isoformat()
