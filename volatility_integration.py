"""
Volatility Integration Module
Real memory forensics using Volatility Framework
Supports Volatility 3
"""
import subprocess
import json
import os
import re


class VolatilityAnalyzer:
    """
    Real Volatility 3 integration for memory forensics
    Requires: pip install volatility3
    """
    
    def __init__(self, memory_image_path):
        self.memory_image = memory_image_path
        self.vol_path = self._find_volatility()
        self.results = {}
    
    def _find_volatility(self):
        """Find volatility3 executable"""
        # Try common locations
        locations = [
            'vol.py',
            'vol',
            'volatility3',
            'python -m volatility3.cli',
            '/usr/local/bin/vol.py',
            '/usr/bin/vol.py'
        ]
        
        for loc in locations:
            try:
                result = subprocess.run(
                    f"{loc} --help",
                    shell=True,
                    capture_output=True,
                    timeout=5
                )
                if result.returncode == 0:
                    return loc
            except:
                continue
        
        # Default to vol.py
        return 'python -m volatility3.cli'
    
    def run_plugin(self, plugin_name):
        """Run a Volatility plugin"""
        try:
            cmd = f"{self.vol_path} -f {self.memory_image} {plugin_name}"
            
            result = subprocess.run(
                cmd,
                shell=True,
                capture_output=True,
                text=True,
                timeout=300  # 5 minute timeout
            )
            
            if result.returncode == 0:
                return result.stdout
            else:
                return f"Error: {result.stderr}"
        except subprocess.TimeoutExpired:
            return "Error: Plugin execution timed out"
        except Exception as e:
            return f"Error: {str(e)}"
    
    def analyze_processes(self):
        """
        Run windows.pslist to get process listing
        Returns structured process data
        """
        output = self.run_plugin('windows.pslist')
        
        processes = []
        lines = output.split('\n')
        
        # Skip header lines
        data_started = False
        for line in lines:
            if 'PID' in line and 'PPID' in line:
                data_started = True
                continue
            
            if not data_started or not line.strip():
                continue
            
            # Parse process line
            # Format: PID  PPID  ImageFileName  Offset  Threads  Handles  SessionId  Wow64  CreateTime  ExitTime
            parts = line.split()
            if len(parts) >= 3:
                try:
                    process = {
                        'pid': parts[0],
                        'ppid': parts[1],
                        'name': parts[2],
                        'offset': parts[3] if len(parts) > 3 else '',
                        'threads': parts[4] if len(parts) > 4 else '',
                        'handles': parts[5] if len(parts) > 5 else '',
                        'path': parts[2]  # Will be updated with cmdline
                    }
                    processes.append(process)
                except:
                    continue
        
        self.results['processes'] = processes
        return processes
    
    def analyze_network_connections(self):
        """
        Get network connections from memory
        windows.netscan or windows.netstat
        """
        # Try netscan first (works for most Windows versions)
        output = self.run_plugin('windows.netscan')
        
        if 'Error' in output:
            # Try netstat as fallback
            output = self.run_plugin('windows.netstat')
        
        connections = []
        lines = output.split('\n')
        
        data_started = False
        for line in lines:
            if 'Offset' in line or 'Proto' in line:
                data_started = True
                continue
            
            if not data_started or not line.strip():
                continue
            
            # Parse connection info
            # Look for IP addresses and ports
            ip_pattern = r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d+)'
            matches = re.findall(ip_pattern, line)
            
            if matches:
                conn = {
                    'local_addr': matches[0][0] if len(matches) > 0 else '',
                    'local_port': matches[0][1] if len(matches) > 0 else '',
                    'remote_addr': matches[1][0] if len(matches) > 1 else '',
                    'remote_port': matches[1][1] if len(matches) > 1 else '',
                    'state': 'ESTABLISHED' if 'ESTABLISHED' in line else 'LISTENING',
                    'pid': self._extract_pid_from_line(line)
                }
                connections.append(conn)
        
        self.results['network'] = connections
        return connections
    
    def detect_injected_code(self):
        """
        Detect code injection using windows.malfind
        """
        output = self.run_plugin('windows.malfind')
        
        injections = []
        current_process = None
        
        lines = output.split('\n')
        for line in lines:
            # Look for process information
            if line.startswith('Process'):
                # Extract process name and PID
                match = re.search(r'Process (\d+)', line)
                if match:
                    current_process = match.group(1)
            
            # Look for suspicious memory regions
            if 'PAGE_EXECUTE' in line or 'MEM_PRIVATE' in line:
                if current_process:
                    injections.append({
                        'pid': current_process,
                        'description': line.strip(),
                        'type': 'Code Injection Detected'
                    })
        
        self.results['injections'] = injections
        return injections
    
    def dump_suspicious_processes(self, output_dir='dumps'):
        """
        Dump suspicious processes for further analysis
        """
        os.makedirs(output_dir, exist_ok=True)
        
        suspicious_pids = []
        # Identify suspicious processes
        if 'processes' in self.results:
            for proc in self.results['processes']:
                if any(susp in proc['name'].lower() for susp in ['powershell', 'cmd', 'mimikatz']):
                    suspicious_pids.append(proc['pid'])
        
        dumped = []
        for pid in suspicious_pids[:5]:  # Limit to 5 processes
            try:
                output = self.run_plugin(f'windows.pslist --pid {pid} --dump')
                if 'Error' not in output:
                    dumped.append(pid)
            except:
                continue
        
        return dumped
    
    def analyze_registry(self):
        """
        Analyze registry for persistence mechanisms
        windows.registry.userassist, windows.registry.hivelist
        """
        # Get registry hives
        output = self.run_plugin('windows.registry.hivelist')
        
        hives = []
        lines = output.split('\n')
        for line in lines:
            if '\\' in line:  # Registry path
                hives.append(line.strip())
        
        self.results['registry_hives'] = hives
        return hives
    
    def get_command_history(self):
        """
        Extract command line history
        windows.cmdline
        """
        output = self.run_plugin('windows.cmdline')
        
        commands = []
        lines = output.split('\n')
        
        current_pid = None
        for line in lines:
            # Extract PID and command
            match = re.search(r'(\d+)\s+(.+)', line)
            if match:
                commands.append({
                    'pid': match.group(1),
                    'command': match.group(2).strip()
                })
        
        self.results['commands'] = commands
        return commands
    
    def run_full_analysis(self):
        """
        Run comprehensive memory analysis
        """
        print("Starting Volatility analysis...")
        
        # 1. Process analysis
        print("Analyzing processes...")
        processes = self.analyze_processes()
        
        # 2. Network connections
        print("Analyzing network connections...")
        connections = self.analyze_network_connections()
        
        # 3. Code injection detection
        print("Detecting code injection...")
        injections = self.detect_injected_code()
        
        # 4. Command history
        print("Extracting command history...")
        commands = self.get_command_history()
        
        return {
            'processes': processes,
            'network_connections': connections,
            'injections': injections,
            'commands': commands,
            'total_processes': len(processes),
            'suspicious_connections': len([c for c in connections if c['remote_addr'] and c['remote_addr'] != '0.0.0.0']),
            'injection_count': len(injections)
        }
    
    def _extract_pid_from_line(self, line):
        """Extract PID from line"""
        match = re.search(r'\b(\d{1,5})\b', line)
        return match.group(1) if match else ''
    
    def export_results(self, output_file):
        """Export results to JSON"""
        with open(output_file, 'w') as f:
            json.dump(self.results, f, indent=2)
        
        return output_file


def analyze_memory_dump(memory_path):
    """
    Convenience function to analyze a memory dump
    """
    analyzer = VolatilityAnalyzer(memory_path)
    results = analyzer.run_full_analysis()
    
    # Convert to format compatible with existing system
    processes = []
    for proc in results.get('processes', []):
        processes.append({
            'name': proc['name'],
            'pid': proc['pid'],
            'ppid': proc['ppid'],
            'path': proc.get('path', 'N/A')
        })
    
    return {
        'success': True,
        'processes': processes,
        'network_connections': results.get('network_connections', []),
        'injections': results.get('injections', []),
        'message': f"Analyzed {len(processes)} processes from memory dump"
    }
