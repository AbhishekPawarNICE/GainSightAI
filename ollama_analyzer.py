"""
Ollama AI Integration Module
Provides AI-powered insights using local LLM through Ollama
"""

import ollama
from typing import Dict, List, Optional
import json


class OllamaAnalyzer:
    """AI-powered log analysis using Ollama."""
    
    def __init__(self, model: str = "llama2"):
        """
        Initialize Ollama analyzer.
        
        Args:
            model: Ollama model name (e.g., 'llama2', 'mistral', 'codellama')
        """
        self.model = model
        self.client = ollama.Client()
        
    def check_connection(self) -> bool:
        """Check if Ollama is running and accessible."""
        try:
            self.client.list()
            return True
        except Exception as e:
            print(f"Ollama connection error: {e}")
            return False
    
    def generate_insights(self, metrics: Dict, anomalies: Dict) -> str:
        """
        Generate AI insights from log metrics and anomalies.
        
        Args:
            metrics: Dictionary of log metrics
            anomalies: Dictionary of detected anomalies
            
        Returns:
            AI-generated insights text
        """
        prompt = f"""Apache log analysis:

Metrics:
- Requests: {metrics.get('total_requests', 0)}
- Error Rate: {metrics.get('error_rate', 0):.2f}%
- Status Codes: {metrics.get('status_codes', {})}

Anomalies: {anomalies.get('anomalies_found', 0)} found

Provide brief:
1. Traffic health
2. Key issue
3. Quick action"""

        try:
            response = self.client.generate(
                model=self.model,
                prompt=prompt,
                stream=False
            )
            return response['response']
        except Exception as e:
            return f"Error generating insights: {str(e)}"
    
    def analyze_traffic_trends(self, patterns: Dict) -> str:
        """
        Analyze traffic patterns and generate trend insights.
        
        Args:
            patterns: Dictionary of traffic patterns
            
        Returns:
            AI-generated trend analysis
        """
        prompt = f"""Traffic patterns:

Peak Hour: {patterns.get('peak_hour', {}).get('hour', 0)}h ({patterns.get('peak_hour', {}).get('requests', 0)} req)
Top URLs: {patterns.get('top_urls', [])[:3]}

Briefly identify:
1. Peak usage time
2. Most accessed resource
3. Optimization tip"""

        try:
            response = self.client.generate(
                model=self.model,
                prompt=prompt,
                stream=False
            )
            return response['response']
        except Exception as e:
            return f"Error analyzing trends: {str(e)}"
    
    def security_analysis(self, entries: List[Dict], anomalies: Dict) -> str:
        """
        Perform security analysis on log entries.
        
        Args:
            entries: List of parsed log entries
            anomalies: Detected anomalies
            
        Returns:
            Security analysis report
        """
        # Extract security-relevant data - limit to last 50 entries for speed
        suspicious_patterns = []
        
        for entry in entries[-50:]:
            # Look for SQL injection attempts
            if 'SELECT' in entry['url'].upper() or 'UNION' in entry['url'].upper():
                suspicious_patterns.append(f"SQL injection: {entry['url'][:30]} from {entry['ip']}")
            
            # Look for directory traversal
            if '../' in entry['url'] or '..\\' in entry['url']:
                suspicious_patterns.append(f"Directory traversal: {entry['url'][:30]} from {entry['ip']}")
            
            # Look for suspicious user agents
            ua = entry['user_agent'].lower()
            if 'bot' in ua or 'crawler' in ua or 'scanner' in ua:
                suspicious_patterns.append(f"Bot/Scanner: {ua[:30]} from {entry['ip']}")
        
        # Limit to 10 patterns
        suspicious_patterns = suspicious_patterns[:10]
        
        prompt = f"""Security analysis:

Suspicious Patterns ({len(suspicious_patterns)}):
{chr(10).join(suspicious_patterns)}

Anomalies: {anomalies.get('anomalies_found', 0)}

Briefly provide:
1. Risk level
2. Main threat
3. Quick fix"""

        try:
            response = self.client.generate(
                model=self.model,
                prompt=prompt,
                stream=False
            )
            return response['response']
        except Exception as e:
            return f"Error performing security analysis: {str(e)}"
    
    def generate_summary(self, log_data: Dict) -> str:
        """
        Generate a high-level executive summary.
        
        Args:
            log_data: Complete log analysis data
            
        Returns:
            Executive summary
        """
        prompt = f"""Create an executive summary of this web server activity:

{json.dumps(log_data, indent=2)}

Provide a concise summary covering:
1. Overall health status
2. Key metrics
3. Top 3 priorities
4. Business impact

Keep it brief and executive-friendly."""

        try:
            response = self.client.generate(
                model=self.model,
                prompt=prompt,
                stream=False
            )
            return response['response']
        except Exception as e:
            return f"Error generating summary: {str(e)}"
    
    def chat(self, question: str, context: Dict) -> str:
        """
        Interactive chat about log data.
        
        Args:
            question: User's question
            context: Current log analysis context
            
        Returns:
            AI response
        """
        # Convert context to JSON-serializable format
        serializable_context = self._make_serializable(context)
        
        prompt = f"""You are an Apache web server expert. Answer the following question based on the current log analysis:

Current Context:
{json.dumps(serializable_context, indent=2)}

Question: {question}

Provide a clear, helpful answer."""

        try:
            response = self.client.generate(
                model=self.model,
                prompt=prompt,
                stream=False
            )
            return response['response']
        except Exception as e:
            return f"Error: {str(e)}"
    
    def _make_serializable(self, obj):
        """Convert datetime and other non-serializable objects to strings."""
        from datetime import datetime
        
        if isinstance(obj, datetime):
            return obj.isoformat()
        elif isinstance(obj, dict):
            return {key: self._make_serializable(value) for key, value in obj.items()}
        elif isinstance(obj, list):
            return [self._make_serializable(item) for item in obj]
        else:
            return obj
