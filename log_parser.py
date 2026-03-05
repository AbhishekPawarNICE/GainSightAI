"""
Apache Log Parser Module
Parses Apache access logs and extracts key metrics for analysis
"""

import re
from datetime import datetime
from typing import Dict, List, Optional


class ApacheLogParser:
    """Parse and analyze Apache access logs."""
    
    def __init__(self, log_format: str = 'combined'):
        """
        Initialize parser with Apache log format.
        
        Args:
            log_format: 'combined' or 'common' Apache log format
        """
        # Custom Apache log format regex
        # Format: IP [timestamp] response_time "METHOD URL PROTOCOL" status bytes"referer""user-agent" session_id Host=host SetCookie=cookie
        self.pattern = re.compile(
            r'(?P<ip>[\d\.]+)\s+\[(?P<timestamp>[^\]]+)\]\s+(?P<response_time>\d+)\s+'
            r'"(?P<method>\S+)\s+(?P<url>\S+)\s+(?P<protocol>[^"]+)"\s+'
            r'(?P<status>\d+)\s+(?P<bytes>\S+)'
            r'"(?P<referer>[^"]*)"'
            r'"(?P<user_agent>[^"]*)"'
        )
        
    def parse_line(self, line: str) -> Optional[Dict]:
        """
        Parse a single log line.
        
        Returns:
            Dictionary with parsed fields or None if parsing fails
        """
        try:
            match = self.pattern.match(line.strip())
            if not match:
                return None
            
            groups = match.groupdict()
            
            return {
                'ip': groups['ip'],
                'timestamp': self._convert_timestamp(groups['timestamp']),
                'method': groups['method'],
                'url': groups['url'],
                'status': int(groups['status']),
                'bytes': int(groups['bytes']) if groups['bytes'] != '-' else 0,
                'referer': groups['referer'] if groups['referer'] != '-' else '',
                'user_agent': groups['user_agent'],
                'response_time': int(groups['response_time']) if groups.get('response_time') else 0,
                'request_time': self._parse_timestamp(self._convert_timestamp(groups['timestamp']))
            }
        except Exception as e:
            # Return None for unparseable lines
            return None
    
    def _convert_timestamp(self, timestamp_str: str) -> str:
        """Convert Apache timestamp to ISO format."""
        try:
            # Apache format: 11/Dec/2025:10:30:45 +0000
            dt = datetime.strptime(timestamp_str.split()[0], '%d/%b/%Y:%H:%M:%S')
            return dt.isoformat()
        except:
            return datetime.now().isoformat()
    
    def _parse_timestamp(self, timestamp_str: str) -> datetime:
        """Convert timestamp string to datetime object."""
        try:
            return datetime.fromisoformat(timestamp_str)
        except:
            return datetime.now()
    
    def parse_file(self, filepath: str, tail_lines: Optional[int] = None) -> List[Dict]:
        """
        Parse log file and return list of parsed entries.
        
        Args:
            filepath: Path to Apache log file
            tail_lines: If specified, only parse last N lines
            
        Returns:
            List of parsed log entries
        """
        entries = []
        
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                if tail_lines:
                    # Read only last N lines for performance
                    lines = self._tail(f, tail_lines)
                else:
                    lines = f.readlines()
                
                for line in lines:
                    if line.strip():
                        parsed = self.parse_line(line)
                        if parsed:
                            entries.append(parsed)
        except Exception as e:
            print(f"Error reading file: {e}")
            
        return entries
    
    def _tail(self, file, n: int) -> List[str]:
        """Get last N lines from file efficiently."""
        lines = []
        file.seek(0, 2)  # Go to end
        file_size = file.tell()
        
        block_size = 1024
        block_num = -1
        
        while len(lines) < n and file_size > 0:
            if abs(block_num * block_size) > file_size:
                file.seek(0)
                lines = file.readlines()
                break
            else:
                file.seek(block_num * block_size, 2)
                lines = file.readlines()
                block_num -= 1
                
        return lines[-n:]
    
    def get_metrics(self, entries: List[Dict]) -> Dict:
        """
        Calculate metrics from parsed log entries.
        
        Returns:
            Dictionary with calculated metrics
        """
        if not entries:
            return {}
        
        total_requests = len(entries)
        status_codes = {}
        methods = {}
        ips = {}
        total_bytes = 0
        errors = 0
        
        for entry in entries:
            # Status code distribution
            status = entry['status']
            status_codes[status] = status_codes.get(status, 0) + 1
            
            # HTTP method distribution
            method = entry['method']
            methods[method] = methods.get(method, 0) + 1
            
            # IP address frequency
            ip = entry['ip']
            ips[ip] = ips.get(ip, 0) + 1
            
            # Total bytes transferred
            total_bytes += entry['bytes']
            
            # Error count (4xx and 5xx)
            if status >= 400:
                errors += 1
        
        return {
            'total_requests': total_requests,
            'status_codes': status_codes,
            'methods': methods,
            'top_ips': sorted(ips.items(), key=lambda x: x[1], reverse=True)[:10],
            'total_bytes': total_bytes,
            'error_count': errors,
            'error_rate': (errors / total_requests * 100) if total_requests > 0 else 0
        }
