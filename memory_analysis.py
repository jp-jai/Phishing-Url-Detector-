"""
Memory Analysis Module
Analyzes process lists and memory dumps for suspicious activity
"""
import json
import re
from config import Config


class MemoryAnalyzer:
    def __init__(self):
        self.processes = []
        self.suspicious_findings = []
        
    def parse_process_list(self, data):
        """Parse process list from various formats"""
        if isinstance(data, str):
            # Try to parse as JSON first
            try:
                data = json.loads(data)
            except:
                # Parse as text output (simulated volatility output)
                return self._parse_text_process_list(data)
        
        if isinstance(data, list):
            self.processes = data
        elif isinstance(data, dict) and 'processes' in data:
            self.processes = data['processes']
        
        return {"success": f"Loaded {len(self.processes)} processes"}
    
    def _parse_text_process_list(self, text):
        """Parse text-based process list"""
        lines = text.strip().split('\n')
        processes = []
        
        for line in lines:
            # Simple parsing - assumes tab or space-separated values
            parts = re.split(r'\s+', line.strip())
            if len(parts) >= 3:
                process = {
                    'name': parts[0],
                    'pid': parts[1],
                    'ppid': parts[2] if len(parts) > 2 else 'N/A',
                    'path': parts[3] if len(parts) > 3 else 'N/A'
                }
                processes.append(process)
        
        self.processes = processes
        return {"success": f"Parsed {len(processes)} processes from text"}
    
    def detect_suspicious_processes(self):
        """Detect suspicious processes based on various indicators"""
        suspicious = []
        
        for proc in self.processes:
            suspicion_score = 0
            reasons = []
            
            proc_name = str(proc.get('name', '')).lower()
            proc_path = str(proc.get('path', '')).lower()
            
            # Check against known suspicious process names
            for susp_name in Config.SUSPICIOUS_PROCESS_NAMES:
                if susp_name.lower() in proc_name:
                    suspicion_score += 30
                    reasons.append(f"Known suspicious process: {susp_name}")
            
            # Check for suspicious paths
            for susp_path in Config.SUSPICIOUS_PATHS:
                if susp_path.lower() in proc_path:
                    suspicion_score += 20
                    reasons.append(f"Running from suspicious location: {susp_path}")
            
            # Check for hidden processes (no path)
            if proc.get('path') in ['N/A', '', None, 'unknown']:
                suspicion_score += 25
                reasons.append("No executable path (possibly hidden)")
            
            # Check for unusual parent-child relationships
            ppid = str(proc.get('ppid', ''))
            if proc_name in ['powershell.exe', 'cmd.exe'] and ppid == '0':
                suspicion_score += 40
                reasons.append("Shell running without parent process")
            
            # Check for processes with random-looking names
            if proc_name and len(proc_name) > 10 and proc_name.count('.') == 1:
                if sum(c.isdigit() for c in proc_name) > len(proc_name) * 0.3:
                    suspicion_score += 15
                    reasons.append("Random-looking process name")
            
            if suspicion_score > 0:
                finding = {
                    'process_name': proc.get('name'),
                    'pid': proc.get('pid'),
                    'ppid': proc.get('ppid'),
                    'path': proc.get('path'),
                    'suspicion_score': min(100, suspicion_score),
                    'reasons': reasons,
                    'severity': self._get_severity(suspicion_score)
                }
                suspicious.append(finding)
                self.suspicious_findings.append(finding)
        
        return suspicious
    
    def detect_injection_signs(self):
        """Detect signs of code injection"""
        injections = []
        
        for proc in self.processes:
            proc_name = str(proc.get('name', '')).lower()
            
            # Check for common injection targets
            common_targets = ['explorer.exe', 'svchost.exe', 'lsass.exe', 'csrss.exe']
            
            if any(target in proc_name for target in common_targets):
                # In real implementation, you'd check for unusual DLLs, memory regions, etc.
                # For this simulation, we'll flag if there are suspicious indicators in metadata
                if proc.get('unusual_dlls') or proc.get('injected'):
                    finding = {
                        'type': 'CODE_INJECTION',
                        'process_name': proc.get('name'),
                        'pid': proc.get('pid'),
                        'description': f"Possible code injection in {proc.get('name')}",
                        'severity': 'HIGH',
                        'risk_score': 85
                    }
                    injections.append(finding)
                    self.suspicious_findings.append(finding)
        
        return injections
    
    def detect_credential_dumping(self):
        """Detect signs of credential dumping"""
        dumping_signs = []
        
        credential_tools = ['mimikatz', 'procdump', 'pwdump', 'gsecdump']
        
        for proc in self.processes:
            proc_name = str(proc.get('name', '')).lower()
            
            # Check for known credential dumping tools
            for tool in credential_tools:
                if tool in proc_name:
                    finding = {
                        'type': 'CREDENTIAL_DUMPING',
                        'process_name': proc.get('name'),
                        'pid': proc.get('pid'),
                        'description': f"Credential dumping tool detected: {tool}",
                        'severity': 'HIGH',
                        'risk_score': 95
                    }
                    dumping_signs.append(finding)
                    self.suspicious_findings.append(finding)
            
            # Check for suspicious access to lsass.exe
            if 'lsass' in proc_name and proc.get('accessed_by'):
                finding = {
                    'type': 'LSASS_ACCESS',
                    'process_name': proc.get('name'),
                    'pid': proc.get('pid'),
                    'description': "Suspicious access to LSASS process",
                    'severity': 'HIGH',
                    'risk_score': 80
                }
                dumping_signs.append(finding)
                self.suspicious_findings.append(finding)
        
        return dumping_signs
    
    def analyze_network_connections(self, connections_data=None):
        """Analyze network connections from memory"""
        if not connections_data:
            return []
        
        suspicious_connections = []
        
        for conn in connections_data:
            suspicion_score = 0
            reasons = []
            
            remote_ip = conn.get('remote_ip', '')
            remote_port = conn.get('remote_port', 0)
            process = conn.get('process', '')
            
            # Check for connections to suspicious ports
            suspicious_ports = [4444, 5555, 6666, 7777, 8888, 31337]
            if remote_port in suspicious_ports:
                suspicion_score += 40
                reasons.append(f"Connection to suspicious port: {remote_port}")
            
            # Check for connections from unusual processes
            if any(susp in process.lower() for susp in ['powershell', 'cmd', 'wscript']):
                suspicion_score += 30
                reasons.append(f"Network connection from script interpreter: {process}")
            
            if suspicion_score > 0:
                finding = {
                    'type': 'SUSPICIOUS_CONNECTION',
                    'remote_ip': remote_ip,
                    'remote_port': remote_port,
                    'process': process,
                    'suspicion_score': suspicion_score,
                    'reasons': reasons,
                    'severity': self._get_severity(suspicion_score)
                }
                suspicious_connections.append(finding)
        
        return suspicious_connections
    
    def run_full_analysis(self):
        """Run complete memory analysis"""
        results = {
            'total_processes': len(self.processes),
            'suspicious_processes': self.detect_suspicious_processes(),
            'injection_signs': self.detect_injection_signs(),
            'credential_dumping_signs': self.detect_credential_dumping(),
            'total_findings': len(self.suspicious_findings),
            'risk_score': self._calculate_risk_score()
        }
        
        return results
    
    def _calculate_risk_score(self):
        """Calculate overall risk score from findings"""
        if not self.suspicious_findings:
            return 0
        
        scores = []
        for finding in self.suspicious_findings:
            score = finding.get('suspicion_score') or finding.get('risk_score', 0)
            scores.append(score)
        
        if scores:
            return min(100, int(sum(scores) / len(scores)))
        
        return 0
    
    def _get_severity(self, score):
        """Convert score to severity level"""
        if score >= 70:
            return 'HIGH'
        elif score >= 40:
            return 'MEDIUM'
        else:
            return 'LOW'
    
    def get_severity_summary(self):
        """Get summary of findings by severity"""
        severity_counts = {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0}
        
        for finding in self.suspicious_findings:
            severity = finding.get('severity', 'MEDIUM')
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        return severity_counts
