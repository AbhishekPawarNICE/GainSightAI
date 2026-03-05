"""
MCP Server for Apache Log Analysis
Provides structured tools for AI-powered log analysis
"""

import asyncio
from typing import Any, List, Dict
from mcp.server import Server
from mcp.types import Tool, TextContent
from log_parser import ApacheLogParser
import json


class LogAnalysisMCPServer:
    """MCP Server providing log analysis tools."""
    
    def __init__(self):
        self.server = Server("log-analysis-server")
        self.parser = ApacheLogParser()
        self.current_log_path = None
        self.cached_entries = []
        self.cached_metrics = None
        self.cache_timestamp = None
        
        # Register tools
        self._register_tools()
    
    def _register_tools(self):
        import logging
        logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
        """Register MCP tools for log analysis."""
        
        @self.server.list_tools()
        async def list_tools() -> List[Tool]:
            """List available tools."""
            return [
                Tool(
                    name="parse_logs",
                    description="Parse Apache log file and extract structured data",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "filepath": {
                                "type": "string",
                                "description": "Path to Apache log file"
                            },
                            "tail_lines": {
                                "type": "integer",
                                "description": "Number of recent lines to parse (optional)"
                            }
                        },
                        "required": ["filepath"]
                    }
                ),
                Tool(
                    name="get_metrics",
                    description="Calculate metrics from parsed logs",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "filepath": {
                                "type": "string",
                                "description": "Path to Apache log file"
                            }
                        },
                        "required": ["filepath"]
                    }
                ),
                Tool(
                    name="detect_anomalies",
                    description="Detect anomalies in log patterns (high error rates, unusual IPs, traffic spikes)",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "filepath": {
                                "type": "string",
                                "description": "Path to Apache log file"
                            },
                            "threshold": {
                                "type": "number",
                                "description": "Error rate threshold for anomaly detection"
                            }
                        },
                        "required": ["filepath"]
                    }
                ),
                Tool(
                    name="analyze_traffic_patterns",
                    description="Analyze traffic patterns and identify trends",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "filepath": {
                                "type": "string",
                                "description": "Path to Apache log file"
                            }
                        },
                        "required": ["filepath"]
                    }
                ),
                Tool(
                    name="quick_summary",
                    description="Get a quick summary of recent logs (last 100 entries) for fast analysis",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "filepath": {
                                "type": "string",
                                "description": "Path to Apache log file"
                            },
                            "count": {
                                "type": "integer",
                                "description": "Number of recent entries to analyze (default 100)"
                            }
                        },
                        "required": ["filepath"]
                    }
                ),
                Tool(
                    name="get_error_logs",
                    description="Quickly extract only error logs (4xx and 5xx status codes)",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "filepath": {
                                "type": "string",
                                "description": "Path to Apache log file"
                            },
                            "limit": {
                                "type": "integer",
                                "description": "Maximum number of error entries to return (default 50)"
                            }
                        },
                        "required": ["filepath"]
                    }
                )
            ]
        
        @self.server.call_tool()
        async def call_tool(name: str, arguments: Any) -> List[TextContent]:
            """Handle tool calls and log AI/ollama contributions."""
            import logging
            logging.info(f"[MCP TOOL] Invoked: {name} | Arguments: {arguments}")
            
            if name == "parse_logs":
                filepath = arguments.get("filepath")
                tail_lines = arguments.get("tail_lines")
                logging.info(f"[MCP TOOL: parse_logs] Parsing logs from {filepath} (tail_lines={tail_lines})")
                entries = self.parser.parse_file(filepath, tail_lines)
                self.cached_entries = entries
                self.current_log_path = filepath
                logging.info(f"[MCP TOOL: parse_logs] Parsed {len(entries)} log entries.")
                return [TextContent(
                    type="text",
                    text=json.dumps({
                        "success": True,
                        "entries_count": len(entries),
                        "sample": entries[:5] if entries else []
                    }, indent=2)
                )]
            
            elif name == "get_metrics":
                filepath = arguments.get("filepath")
                logging.info(f"[MCP TOOL: get_metrics] Calculating metrics for {filepath}")
                # Use cached metrics if available and recent
                import time
                current_time = time.time()
                if (filepath == self.current_log_path and 
                    self.cached_metrics and 
                    self.cache_timestamp and 
                    (current_time - self.cache_timestamp) < 10):  # Cache for 10 seconds
                    logging.info(f"[MCP TOOL: get_metrics] Using cached metrics")
                    return [TextContent(
                        type="text",
                        text=json.dumps(self.cached_metrics, indent=2)
                    )]
                
                if filepath != self.current_log_path or not self.cached_entries:
                    # Only parse last 5000 lines for faster metrics
                    entries = self.parser.parse_file(filepath, tail_lines=5000)
                    self.cached_entries = entries
                    self.current_log_path = filepath
                metrics = self.parser.get_metrics(self.cached_entries)
                self.cached_metrics = metrics
                self.cache_timestamp = current_time
                logging.info(f"[MCP TOOL: get_metrics] Metrics calculated: {metrics}")
                return [TextContent(
                    type="text",
                    text=json.dumps(metrics, indent=2)
                )]
            
            elif name == "detect_anomalies":
                filepath = arguments.get("filepath")
                threshold = arguments.get("threshold", 10.0)
                logging.info(f"[MCP TOOL: detect_anomalies] Detecting anomalies in {filepath} with threshold {threshold}")
                if filepath != self.current_log_path or not self.cached_entries:
                    # Reduce to 500 lines for faster anomaly detection
                    entries = self.parser.parse_file(filepath, tail_lines=500)
                    self.cached_entries = entries
                anomalies = self._detect_anomalies(self.cached_entries, threshold)
                logging.info(f"[MCP TOOL: detect_anomalies] Anomalies detected: {anomalies}")
                # Log Ollama contribution if available
                try:
                    from ollama_analyzer import OllamaAnalyzer
                    ollama = OllamaAnalyzer()
                    logging.info(f"[MCP TOOL: detect_anomalies] Ollama model used: {ollama.model}")
                except Exception as e:
                    logging.warning(f"Ollama not available: {e}")
                return [TextContent(
                    type="text",
                    text=json.dumps(anomalies, indent=2)
                )]
            
            elif name == "analyze_traffic_patterns":
                filepath = arguments.get("filepath")
                logging.info(f"[MCP TOOL: analyze_traffic_patterns] Analyzing traffic patterns for {filepath}")
                if filepath != self.current_log_path or not self.cached_entries:
                    # Reduce to 500 lines for faster pattern analysis
                    entries = self.parser.parse_file(filepath, tail_lines=500)
                    self.cached_entries = entries
                patterns = self._analyze_patterns(self.cached_entries)
                logging.info(f"[MCP TOOL: analyze_traffic_patterns] Traffic patterns: {patterns}")
                # Log Ollama contribution if available
                try:
                    from ollama_analyzer import OllamaAnalyzer
                    ollama = OllamaAnalyzer()
                    logging.info(f"[MCP TOOL: analyze_traffic_patterns] Ollama model used: {ollama.model}")
                except Exception as e:
                    logging.warning(f"Ollama not available: {e}")
                return [TextContent(
                    type="text",
                    text=json.dumps(patterns, indent=2)
                )]
            
            elif name == "quick_summary":
                filepath = arguments.get("filepath")
                count = arguments.get("count", 100)
                logging.info(f"[MCP TOOL: quick_summary] Getting quick summary for {filepath} (last {count} entries)")
                entries = self.parser.parse_file(filepath, tail_lines=count)
                metrics = self.parser.get_metrics(entries)
                summary = {
                    "total_entries_analyzed": len(entries),
                    "error_count": metrics.get('error_count', 0),
                    "error_rate": metrics.get('error_rate', 0),
                    "total_requests": metrics.get('total_requests', 0),
                    "top_status_codes": dict(list(metrics.get('status_codes', {}).items())[:5]),
                    "top_ips": metrics.get('top_ips', [])[:3]
                }
                logging.info(f"[MCP TOOL: quick_summary] Summary: {summary}")
                return [TextContent(
                    type="text",
                    text=json.dumps(summary, indent=2)
                )]
            
            elif name == "get_error_logs":
                filepath = arguments.get("filepath")
                limit = arguments.get("limit", 50)
                logging.info(f"[MCP TOOL: get_error_logs] Extracting error logs from {filepath} (limit={limit})")
                # Parse only recent logs to find errors faster
                entries = self.parser.parse_file(filepath, tail_lines=1000)
                error_entries = [e for e in entries if e['status'] >= 400][:limit]
                error_summary = {
                    "total_errors_found": len(error_entries),
                    "error_entries": error_entries,
                    "status_code_breakdown": {}
                }
                for entry in error_entries:
                    status = entry['status']
                    error_summary['status_code_breakdown'][status] = error_summary['status_code_breakdown'].get(status, 0) + 1
                logging.info(f"[MCP TOOL: get_error_logs] Found {len(error_entries)} error entries")
                return [TextContent(
                    type="text",
                    text=json.dumps(error_summary, indent=2)
                )]
            
            else:
                logging.warning(f"[MCP TOOL] Unknown tool called: {name}")
                return [TextContent(
                    type="text",
                    text=json.dumps({"error": f"Unknown tool: {name}"})
                )]
    
    def _detect_anomalies(self, entries: List[Dict], threshold: float) -> Dict:
        """Detect anomalies in log data."""
        metrics = self.parser.get_metrics(entries)
        anomalies = []
        
        # High error rate
        if metrics.get('error_rate', 0) > threshold:
            anomalies.append({
                "type": "high_error_rate",
                "severity": "high",
                "message": f"Error rate is {metrics['error_rate']:.2f}%, exceeding threshold of {threshold}%"
            })
        
        # Suspicious IP activity (single IP with many requests)
        top_ips = metrics.get('top_ips', [])
        if top_ips:
            top_ip, count = top_ips[0]
            if count > len(entries) * 0.3:  # More than 30% from single IP
                anomalies.append({
                    "type": "suspicious_ip",
                    "severity": "medium",
                    "message": f"IP {top_ip} accounts for {count} requests ({count/len(entries)*100:.1f}%)",
                    "ip": top_ip
                })
        
        # High 404 rate
        status_codes = metrics.get('status_codes', {})
        not_found_count = status_codes.get(404, 0)
        if not_found_count > len(entries) * 0.2:  # More than 20% 404s
            anomalies.append({
                "type": "high_404_rate",
                "severity": "medium",
                "message": f"High 404 rate: {not_found_count} requests ({not_found_count/len(entries)*100:.1f}%)"
            })
        
        return {
            "anomalies_found": len(anomalies),
            "anomalies": anomalies
        }
    
    def _analyze_patterns(self, entries: List[Dict]) -> Dict:
        """Analyze traffic patterns."""
        if not entries:
            return {}
        
        # Time-based patterns
        hour_distribution = {}
        url_patterns = {}
        
        for entry in entries:
            # Hour distribution
            hour = entry['request_time'].hour
            hour_distribution[hour] = hour_distribution.get(hour, 0) + 1
            
            # URL patterns
            url = entry['url']
            url_patterns[url] = url_patterns.get(url, 0) + 1
        
        # Find peak hours
        peak_hour = max(hour_distribution.items(), key=lambda x: x[1]) if hour_distribution else (0, 0)
        
        # Top URLs
        top_urls = sorted(url_patterns.items(), key=lambda x: x[1], reverse=True)[:10]
        
        return {
            "peak_hour": {
                "hour": peak_hour[0],
                "requests": peak_hour[1]
            },
            "hour_distribution": hour_distribution,
            "top_urls": [{"url": url, "count": count} for url, count in top_urls]
        }
    
    async def run(self, transport='stdio'):
        """Run the MCP server."""
        if transport == 'stdio':
            from mcp.server.stdio import stdio_server
            async with stdio_server() as (read_stream, write_stream):
                await self.server.run(
                    read_stream,
                    write_stream,
                    self.server.create_initialization_options()
                )


# Run server if executed directly
if __name__ == "__main__":
    server = LogAnalysisMCPServer()
    asyncio.run(server.run())
