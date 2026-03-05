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
        prompt = f"""You are an expert web server analyst. Analyze the following Apache log metrics and anomalies, then provide actionable insights.

Metrics:
- Total Requests: {metrics.get('total_requests', 0)}
- Error Rate: {metrics.get('error_rate', 0):.2f}%
- Total Bytes Transferred: {metrics.get('total_bytes', 0)} bytes
- Top Status Codes: {metrics.get('status_codes', {})}
- HTTP Methods: {metrics.get('methods', {})}

Anomalies Detected:
{json.dumps(anomalies, indent=2)}

Provide:
1. Summary of current traffic health
2. Key concerns or issues
3. Recommended actions
4. Potential security risks

Keep your response concise and actionable."""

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
        prompt = f"""Analyze these web traffic patterns and provide insights:

Traffic Patterns:
{json.dumps(patterns, indent=2)}

Identify:
1. Peak usage times and patterns
2. Most accessed resources
3. Usage trends
4. Optimization opportunities

Be specific and actionable."""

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
        # Extract security-relevant data
        suspicious_patterns = []
        
        for entry in entries[-100:]:  # Analyze last 100 entries
            # Look for SQL injection attempts
            if 'SELECT' in entry['url'].upper() or 'UNION' in entry['url'].upper():
                suspicious_patterns.append(f"Potential SQL injection: {entry['url']} from {entry['ip']}")
            
            # Look for directory traversal
            if '../' in entry['url'] or '..\\' in entry['url']:
                suspicious_patterns.append(f"Directory traversal attempt: {entry['url']} from {entry['ip']}")
            
            # Look for suspicious user agents
            ua = entry['user_agent'].lower()
            if 'bot' in ua or 'crawler' in ua or 'scanner' in ua:
                suspicious_patterns.append(f"Bot/Scanner detected: {ua[:50]} from {entry['ip']}")
        
        prompt = f"""Perform a security analysis on these web server logs:

Suspicious Patterns Found:
{chr(10).join(suspicious_patterns[:20])}

Detected Anomalies:
{json.dumps(anomalies, indent=2)}

Provide:
1. Security risk assessment
2. Potential attack vectors identified
3. Recommended security measures
4. Priority of threats

Be specific about the threats and countermeasures."""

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
