"""
Anti-Forensics Detection Module
Detects evidence tampering and anti-forensic techniques
"""
import pandas as pd
from datetime import datetime, timedelta
from config import Config


class AntiForensicsDetector:
    def __init__(self, timeline_data):
        self.timeline_data = timeline_data
        self.anomalies = []
        
    def detect_log_gaps(self):
        """Detect suspicious gaps in timeline"""
        if not self.timeline_data:
            return []
        
        df = pd.DataFrame(self.timeline_data)
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        df = df.sort_values('timestamp')
        
        gaps = []
        for i in range(1, len(df)):
            time_diff = (df.iloc[i]['timestamp'] - df.iloc[i-1]['timestamp']).total_seconds() / 60
            
            if time_diff > Config.LOG_GAP_THRESHOLD_MINUTES:
                gap = {
                    'type': 'LOG_GAP',
                    'severity': 'MEDIUM' if time_diff < 120 else 'HIGH',
                    'gap_minutes': time_diff,
                    'start_time': df.iloc[i-1]['timestamp'].isoformat(),
                    'end_time': df.iloc[i]['timestamp'].isoformat(),
                    'description': f"Suspicious {time_diff:.1f} minute gap in logs",
                    'risk_score': min(100, int(time_diff / 2))
                }
                gaps.append(gap)
                self.anomalies.append(gap)
        
        return gaps
    
    def detect_mass_deletion(self):
        """Detect mass file deletion events"""
        if not self.timeline_data:
            return []
        
        df = pd.DataFrame(self.timeline_data)
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        
        # Look for deletion events
        deletion_events = df[df['event_type'].str.contains('delete|remove', case=False, na=False)]
        
        if deletion_events.empty:
            return []
        
        deletion_events = deletion_events.sort_values('timestamp')
        mass_deletions = []
        
        window = timedelta(minutes=Config.MASS_DELETION_WINDOW_MINUTES)
        
        i = 0
        while i < len(deletion_events):
            window_start = deletion_events.iloc[i]['timestamp']
            window_end = window_start + window
            
            # Count deletions in window
            deletions_in_window = deletion_events[
                (deletion_events['timestamp'] >= window_start) & 
                (deletion_events['timestamp'] <= window_end)
            ]
            
            if len(deletions_in_window) >= Config.MASS_DELETION_THRESHOLD:
                anomaly = {
                    'type': 'MASS_DELETION',
                    'severity': 'HIGH',
                    'count': len(deletions_in_window),
                    'start_time': window_start.isoformat(),
                    'end_time': deletions_in_window['timestamp'].max().isoformat(),
                    'description': f"{len(deletions_in_window)} files deleted in {Config.MASS_DELETION_WINDOW_MINUTES} minutes",
                    'risk_score': min(100, len(deletions_in_window) * 8)
                }
                mass_deletions.append(anomaly)
                self.anomalies.append(anomaly)
                i += len(deletions_in_window)
            else:
                i += 1
        
        return mass_deletions
    
    def detect_timestamp_manipulation(self):
        """Detect timestamp anomalies"""
        if not self.timeline_data:
            return []
        
        manipulations = []
        
        for event in self.timeline_data:
            raw_data = event.get('raw_data', {})
            
            # Check for modified time before created time
            if isinstance(raw_data, dict):
                created = raw_data.get('created_time') or raw_data.get('ctime')
                modified = raw_data.get('modified_time') or raw_data.get('mtime')
                
                if created and modified:
                    try:
                        created_dt = pd.to_datetime(created)
                        modified_dt = pd.to_datetime(modified)
                        
                        if modified_dt < created_dt:
                            anomaly = {
                                'type': 'TIMESTAMP_MANIPULATION',
                                'severity': 'HIGH',
                                'description': 'Modified time earlier than created time',
                                'event': event['description'],
                                'timestamp': event['timestamp'],
                                'risk_score': 85
                            }
                            manipulations.append(anomaly)
                            self.anomalies.append(anomaly)
                    except:
                        pass
            
            # Check for future timestamps
            try:
                event_time = pd.to_datetime(event['timestamp'])
                if event_time > datetime.now():
                    anomaly = {
                        'type': 'FUTURE_TIMESTAMP',
                        'severity': 'MEDIUM',
                        'description': 'Event timestamp in the future',
                        'event': event['description'],
                        'timestamp': event['timestamp'],
                        'risk_score': 60
                    }
                    manipulations.append(anomaly)
                    self.anomalies.append(anomaly)
            except:
                pass
        
        return manipulations
    
    def detect_log_clearing(self):
        """Detect log clearing attempts"""
        if not self.timeline_data:
            return []
        
        df = pd.DataFrame(self.timeline_data)
        
        # Look for log clearing indicators
        clear_indicators = [
            'cleared', 'wiped', 'purged', 'event log cleared',
            'audit log disabled', 'logging stopped'
        ]
        
        clearings = []
        for _, event in df.iterrows():
            desc_lower = str(event['description']).lower()
            for indicator in clear_indicators:
                if indicator in desc_lower:
                    anomaly = {
                        'type': 'LOG_CLEARING',
                        'severity': 'HIGH',
                        'description': f"Possible log clearing detected: {indicator}",
                        'event': event['description'],
                        'timestamp': event['timestamp'],
                        'risk_score': 90
                    }
                    clearings.append(anomaly)
                    self.anomalies.append(anomaly)
                    break
        
        return clearings
    
    def run_full_analysis(self):
        """Run all anti-forensics detection checks"""
        results = {
            'log_gaps': self.detect_log_gaps(),
            'mass_deletions': self.detect_mass_deletion(),
            'timestamp_manipulations': self.detect_timestamp_manipulation(),
            'log_clearings': self.detect_log_clearing(),
            'total_anomalies': len(self.anomalies),
            'overall_risk_score': self._calculate_overall_risk()
        }
        
        return results
    
    def _calculate_overall_risk(self):
        """Calculate overall risk score from all anomalies"""
        if not self.anomalies:
            return 0
        
        # Weight different anomaly types
        weights = {
            'LOG_CLEARING': 1.5,
            'TIMESTAMP_MANIPULATION': 1.3,
            'MASS_DELETION': 1.2,
            'LOG_GAP': 1.0,
            'FUTURE_TIMESTAMP': 0.8
        }
        
        weighted_scores = []
        for anomaly in self.anomalies:
            weight = weights.get(anomaly['type'], 1.0)
            weighted_scores.append(anomaly['risk_score'] * weight)
        
        if weighted_scores:
            avg_score = sum(weighted_scores) / len(weighted_scores)
            return min(100, int(avg_score))
        
        return 0
    
    def get_severity_summary(self):
        """Get summary of anomalies by severity"""
        severity_counts = {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0}
        
        for anomaly in self.anomalies:
            severity = anomaly.get('severity', 'MEDIUM')
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        return severity_counts
