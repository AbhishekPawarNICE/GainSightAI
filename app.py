"""
GainSightAI - Apache Log Analysis Dashboard
Streamlit-based dashboard for real-time log analysis with AI insights
"""

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime, timedelta
import time
from pathlib import Path
import yaml

from log_parser import ApacheLogParser
from live_monitor import LiveLogMonitor
from ollama_analyzer import OllamaAnalyzer


# Page configuration
st.set_page_config(
    page_title="GainSightAI - Apache Log Analyzer",
    page_icon="📊",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS
st.markdown("""
<style>
    .metric-card {
        background-color: #f0f2f6;
        padding: 20px;
        border-radius: 10px;
        margin: 10px 0;
    }
    .alert-high {
        background-color: #ffebee;
        padding: 10px;
        border-left: 4px solid #f44336;
        margin: 10px 0;
    }
    .alert-medium {
        background-color: #fff3e0;
        padding: 10px;
        border-left: 4px solid #ff9800;
        margin: 10px 0;
    }
    .insight-box {
        background-color: #e3f2fd;
        padding: 15px;
        border-radius: 5px;
        margin: 10px 0;
    }
</style>
""", unsafe_allow_html=True)


# Initialize session state
if 'monitor' not in st.session_state:
    st.session_state.monitor = None
if 'analyzer' not in st.session_state:
    st.session_state.analyzer = None
if 'parser' not in st.session_state:
    st.session_state.parser = ApacheLogParser()
if 'last_update' not in st.session_state:
    st.session_state.last_update = datetime.now()
if 'alert_history' not in st.session_state:
    st.session_state.alert_history = []
if 'generated_insights' not in st.session_state:
    st.session_state.generated_insights = None
if 'generated_anomalies' not in st.session_state:
    st.session_state.generated_anomalies = None
if 'generated_trends' not in st.session_state:
    st.session_state.generated_trends = None
if 'security_report' not in st.session_state:
    st.session_state.security_report = None
if 'chat_history' not in st.session_state:
    st.session_state.chat_history = []
if 'error_summary' not in st.session_state:
    st.session_state.error_summary = None
if 'recent_summary' not in st.session_state:
    st.session_state.recent_summary = None
if 'anomaly_report' not in st.session_state:
    st.session_state.anomaly_report = None


def load_config():
    """Load configuration from config.yaml."""
    config_path = Path("config.yaml")
    if config_path.exists():
        with open(config_path, 'r') as f:
            return yaml.safe_load(f)
    return {
        'log_file': 'live_apache.log',
        'ollama_model': 'llama2',
        'refresh_interval': 5,
        'error_threshold': 10.0
    }


def init_monitor(log_file: str, max_recent: int = 10000):
    """Initialize log monitor."""
    if st.session_state.monitor is None:
        st.session_state.monitor = LiveLogMonitor(log_file, max_recent)
        st.session_state.monitor.start()


def init_analyzer(model: str):
    """Initialize Ollama analyzer."""
    if st.session_state.analyzer is None:
        st.session_state.analyzer = OllamaAnalyzer(model)


def display_metrics(metrics: dict):
    """Display key metrics."""
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.metric("Total Requests", f"{metrics.get('total_requests', 0):,}")
    
    with col2:
        error_rate = metrics.get('error_rate', 0)
        st.metric("Error Rate", f"{error_rate:.2f}%", 
                 delta=f"{'⚠️' if error_rate > 5 else '✅'}")
    
    with col3:
        total_mb = metrics.get('total_bytes', 0) / (1024 * 1024)
        st.metric("Data Transferred", f"{total_mb:.2f} MB")
    
    with col4:
        st.metric("Error Count", metrics.get('error_count', 0))

import pandas as pd
import numpy as np
import plotly.express as px

def create_status_chart(metrics: dict):
    """Create status code distribution chart with categorical X-axis."""
    status_codes = metrics.get('status_codes', {})
    if not status_codes:
        return None

    # Build DataFrame
    df = pd.DataFrame(list(status_codes.items()), columns=['Status Code', 'Count'])

    # Sanitize Count values
    df['Count'] = pd.to_numeric(df['Count'], errors='coerce')
    df = df[df['Count'].notna() & (df['Count'] > 0)]

    # Strict validation: keep only valid HTTP status codes that are 3-digit integers
    def validate_code(x):
        # Accept integer types
        if isinstance(x, (int, np.integer)):
            return str(x) if 100 <= x <= 599 else None

        # Accept floats ONLY if whole numbers
        if isinstance(x, float) and x.is_integer():
            xi = int(x)
            return str(xi) if 100 <= xi <= 599 else None

        # Accept strings ONLY if exactly 3 digits
        if isinstance(x, str) and x.isdigit() and len(x) == 3:
            xi = int(x)
            return str(xi) if 100 <= xi <= 599 else None

        return None

    df['Status Code'] = df['Status Code'].apply(validate_code)
    df = df[df['Status Code'].notna()]

    if df.empty:
        return None

    # Group by status code STRING (categorical)
    df = df.groupby('Status Code', as_index=False)['Count'].sum()

    # Sort by numeric value but keep as strings
    df = df.sort_values(by='Status Code', key=lambda x: x.astype(int))

    # Create bar chart with categorical X-axis
    fig = px.bar(
        df,
        x='Status Code',          # <-- categorical axis
        y='Count',
        title='HTTP Status Code Distribution',
        color='Count',
        color_continuous_scale='Blues',
        text='Count',
        log_y=df['Count'].max() > 100
    )

    fig.update_traces(textposition='outside')

    fig.update_layout(
        yaxis_title='Requests',
        xaxis_title='Status Code',
        showlegend=False,
        xaxis=dict(type='category')   # <-- forces categorical axis
    )

    return fig

def create_traffic_timeline(entries: list):
    """Create traffic timeline chart."""
    if not entries:
        return None
    df = pd.DataFrame(entries)
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    df_grouped = df.groupby(df['timestamp'].dt.floor('1min')).size().reset_index()
    df_grouped.columns = ['Time', 'Requests']
    fig = px.line(
        df_grouped,
        x='Time',
        y='Requests',
        title='Traffic Timeline (Requests per Minute)',
        markers=True
    )
    fig.update_traces(line=dict(width=2), marker=dict(size=6))
    fig.update_layout(yaxis_title='Requests', xaxis_title='Time', showlegend=False)
    return fig


def create_top_ips_chart(metrics: dict):
    """Create top IPs chart."""
    top_ips = metrics.get('top_ips', [])
    if not top_ips:
        return None
    df = pd.DataFrame(top_ips[:10], columns=['IP Address', 'Requests'])
    df = df.sort_values('Requests', ascending=True)
    fig = px.bar(
        df,
        x='Requests',
        y='IP Address',
        orientation='h',
        title='Top 10 IP Addresses',
        color='Requests',
        color_continuous_scale='Viridis',
        text='Requests',
        log_x=True if df['Requests'].max() > 100 else False
    )
    fig.update_traces(textposition='outside')
    fig.update_layout(xaxis_title='Requests', yaxis_title='IP Address', showlegend=False)
    return fig


def display_anomalies(anomalies: dict):
    """Display detected anomalies."""
    anomaly_list = anomalies.get('anomalies', [])
    
    if not anomaly_list:
        st.success("✅ No anomalies detected")
        return
    
    st.warning(f"⚠️ {len(anomaly_list)} anomalies detected")
    
    for anomaly in anomaly_list:
        severity = anomaly.get('severity', 'low')
        message = anomaly.get('message', '')
        
        if severity == 'high':
            st.markdown(f'<div class="alert-high">🔴 <strong>HIGH:</strong> {message}</div>', 
                       unsafe_allow_html=True)
        else:
            st.markdown(f'<div class="alert-medium">🟡 <strong>MEDIUM:</strong> {message}</div>', 
                       unsafe_allow_html=True)


def main():
    """Main application."""
    
    # Load config
    config = load_config()
    
    # Sidebar
    st.sidebar.title("⚙️ Configuration")
    
    log_file = st.sidebar.text_input(
        "Log File Path",
        value=config.get('log_file', 'live_apache.log')
    )
    
    ollama_model = st.sidebar.selectbox(
        "Ollama Model",
        ['llama2', 'mistral', 'codellama', 'llama3'],
        index=0
    )
    
    refresh_interval = st.sidebar.slider(
        "Refresh Interval (seconds)",
        min_value=1,
        max_value=30,
        value=config.get('refresh_interval', 5)
    )
    
    auto_refresh = st.sidebar.checkbox("Auto Refresh", value=True)
    
    st.sidebar.divider()

    # Monitoring status indicator
    # Track monitoring status in session state for reliable UI updates
    if 'monitoring_active' not in st.session_state:
        st.session_state.monitoring_active = False
    # Update monitoring_active based on monitor object
    if st.session_state.monitor is not None and getattr(st.session_state.monitor, 'is_running', False):
        st.session_state.monitoring_active = True
    else:
        st.session_state.monitoring_active = False
    monitoring_active = st.session_state.monitoring_active

    if monitoring_active:
        st.sidebar.markdown('<span style="color:green;font-weight:bold;font-size:16px;">🟢 Monitoring Active</span>', unsafe_allow_html=True)
    else:
        st.sidebar.markdown('<span style="color:red;font-weight:bold;font-size:16px;">🔴 Monitoring Stopped</span>', unsafe_allow_html=True)

    # Last updated time
    last_update = st.session_state.get('last_update', None)
    if last_update:
        st.sidebar.markdown(f'<span style="font-size:13px;">Last updated: <b>{last_update.strftime("%Y-%m-%d %H:%M:%S")}</b></span>', unsafe_allow_html=True)

    # Single Start/Stop monitoring toggle button
    if monitoring_active:
        stop_btn = st.sidebar.button("🔴 Stop Monitoring", key="stop_monitor", help="Click to stop monitoring", width='stretch')
        if stop_btn:
            st.session_state.monitor.stop()
            if hasattr(st.session_state.monitor, 'is_running'):
                st.session_state.monitor.is_running = False
            st.session_state.monitor = None
            st.session_state.monitoring_active = False
            try:
                st.toast("Monitoring stopped", icon="🔴")
            except Exception:
                st.sidebar.info("Monitoring stopped")
            st.rerun()
    else:
        start_btn = st.sidebar.button("🟢 Start Monitoring", key="start_monitor", help="Click to start monitoring", width='stretch')
        if start_btn:
            init_monitor(log_file, config.get('max_recent_logs', 10000))
            init_analyzer(ollama_model)
            st.session_state.monitoring_active = True
            try:
                st.toast("Monitoring started", icon="🟢")
            except Exception:
                st.sidebar.success("Monitoring started!")
            st.rerun()
    
    # Help section in sidebar
    st.sidebar.divider()
    with st.sidebar.expander("❓ Help & Info", expanded=False):
        st.markdown("""
        **How to use:**
        - Click **Start Monitoring** to begin live log analysis.
        - Click **Stop Monitoring** to halt updates.
        - Use the refresh interval slider to control update speed.
        - Latest log entries are shown at the top of the Live Logs tab.
        - Status indicator shows if monitoring is active.
        
        **Troubleshooting:**
        - If no logs appear, check the log file path in the sidebar.
        - Ensure the log file exists and is being updated.
        - If you see errors, check file permissions and configuration.
        - For AI features, ensure Ollama is running and the model is available.
        """)

    # Main content
    st.title("📊 GainSightAI - Apache Log Analyzer")
    st.markdown("Real-time Apache log analysis with AI-powered insights")
    
    # Tabs
    tab1, tab2, tab3, tab4, tab5 = st.tabs([
        "📈 Dashboard", 
        "🔍 Live Logs", 
        "🤖 AI Insights",
        "🔒 Security",
        "💬 Chat"
    ])
    
    # Initialize components only if monitoring is active
    if st.session_state.monitoring_active:
        init_monitor(log_file, config.get('max_recent_logs', 10000))
        init_analyzer(ollama_model)
    
    # Only refresh metrics and graphs if monitoring is active
    if st.session_state.monitoring_active and st.session_state.monitor:
        entries = st.session_state.parser.parse_file(log_file)
        metrics = st.session_state.parser.get_metrics(entries)
        recent_entries = st.session_state.monitor.get_recent_entries()
    else:
        entries = []
        metrics = {}
        recent_entries = []
    
    # Dashboard Tab
    with tab1:
        st.header("Real-time Metrics")

        display_metrics(metrics)

        # --- URL Classification Table and Top URLs ---
        if entries:
            rcp_entries = [e for e in entries if '/TV4/remoting' in e.get('url', '')]
            webstation_entries = [e for e in entries if '/TV4/remoting' not in e.get('url', '')]
            rcp_count = len(rcp_entries)
            webstation_count = len(webstation_entries)
            col_url1, col_url2 = st.columns(2)
            with col_url1:
                st.metric("Webstation", webstation_count)
                # Top 5 URLs by execution time for Webstation
                if webstation_entries:
                    top_webstation = sorted(webstation_entries, key=lambda e: e.get('response_time', 0), reverse=True)[:5]
                    webstation_df = pd.DataFrame([
                        {"URL": e.get('url', ''), "Execution Time": e.get('response_time', 0)} for e in top_webstation
                    ])
                    st.markdown("<b>Top 5 URLs</b>", unsafe_allow_html=True)
                    st.dataframe(webstation_df, width=700, hide_index=True)
            with col_url2:
                st.metric("RCP", rcp_count)
                # Top 5 URLs by execution time for RCP
                if rcp_entries:
                    top_rcp = sorted(rcp_entries, key=lambda e: e.get('response_time', 0), reverse=True)[:5]
                    rcp_df = pd.DataFrame([
                        {"URL": e.get('url', ''), "Execution Time": e.get('response_time', 0)} for e in top_rcp
                    ])
                    st.markdown("<b>Top 5 URLs</b>", unsafe_allow_html=True)
                    st.dataframe(rcp_df, width=700, hide_index=True)

        st.divider()

        col1, col2 = st.columns(2)

        with col1:
            # Status code chart
            status_chart = create_status_chart(metrics)
            if status_chart:
                st.plotly_chart(status_chart, width='stretch')

            # Top IPs chart
            top_ips_chart = create_top_ips_chart(metrics)
            if top_ips_chart:
                st.plotly_chart(top_ips_chart, width='stretch')

        with col2:
            # Traffic timeline
            timeline_chart = create_traffic_timeline(recent_entries[-200:] if recent_entries else [])
            if timeline_chart:
                st.plotly_chart(timeline_chart, width='stretch')

            # HTTP Methods
            methods = metrics.get('methods', {})
            if methods:
                method_df = pd.DataFrame(
                    list(methods.items()),
                    columns=['Method', 'Count']
                )
                fig = px.pie(method_df, values='Count', names='Method', title='HTTP Methods')
                st.plotly_chart(fig, width='stretch')
    
    # Live Logs Tab
    with tab2:
        st.header("Live Log Stream")
        
        if recent_entries:
            # Display recent entries
            num_entries = len(recent_entries)

            # Only show slider if there are more than 10 entries
            if num_entries > 10:
                max_slider = min(100, num_entries)
                min_slider = 10
                default_value = min(50, num_entries)
                recent_count = st.slider("Show recent entries", min_slider, max_slider, default_value)
            else:
                # Show all entries if 10 or fewer
                recent_count = num_entries
                st.info(f"Showing all {num_entries} entries")

            # Get latest entries first
            latest_entries = recent_entries[-recent_count:]
            latest_entries.reverse()  # Reverse to show latest first

            df = pd.DataFrame(latest_entries)
            # Always include response_time column, fill missing with 0
            if 'response_time' not in df.columns:
                df['response_time'] = 0
            columns = ['timestamp', 'ip', 'method', 'url', 'status', 'bytes', 'response_time']
            df = df[columns]

            # Auto-scroll note
            st.markdown("<span style='font-size:12px;color:gray;'>Latest entries are always shown at the top. Scroll down for older logs.</span>", unsafe_allow_html=True)
            st.dataframe(df, width='stretch', height=400)
        else:
            st.info("No log entries available")
    
    # AI Insights Tab
    with tab3:
        st.header("🤖 AI-Powered Insights")
        
        # All buttons at the top
        st.subheader("Analysis Options")
        col1, col2, col3, col4, col5 = st.columns(5)
        
        with col1:
            if st.button("📊 Generate Insights", width='stretch'):
                with st.spinner("Analyzing logs with AI..."):
                    from mcp_server import LogAnalysisMCPServer
                    mcp = LogAnalysisMCPServer()
                    anomalies = mcp._detect_anomalies(entries, config.get('error_threshold', 10.0))
                    
                    if st.session_state.analyzer:
                        insights = st.session_state.analyzer.generate_insights(metrics, anomalies)
                        st.session_state.generated_insights = insights
                        st.session_state.generated_anomalies = anomalies
                        st.rerun()
        
        with col2:
            if st.button("🚨 Error Summary", width='stretch'):
                with st.spinner("Analyzing errors..."):
                    # Filter error entries (4xx and 5xx)
                    error_entries = [e for e in entries if e['status'] >= 400]
                    
                    if error_entries and st.session_state.analyzer:
                        error_metrics = st.session_state.parser.get_metrics(error_entries)
                        prompt = f"""Analyze these error logs and provide insights:

Total Errors: {len(error_entries)}
Error Status Codes: {error_metrics.get('status_codes', {})}
Top IPs with Errors: {error_metrics.get('top_ips', [])[:5]}

Provide:
1. Most common errors and their causes
2. Affected resources/URLs
3. Recommended fixes
4. Priority actions"""
                        
                        from ollama_analyzer import OllamaAnalyzer
                        response = st.session_state.analyzer.client.generate(
                            model=st.session_state.analyzer.model,
                            prompt=prompt,
                            stream=False
                        )
                        st.session_state.error_summary = response['response']
                        st.rerun()
                    elif not error_entries:
                        st.session_state.error_summary = "✅ No errors found in the current logs!"
                        st.rerun()
        
        with col3:
            if st.button("⏱️ Last 5 Min Summary", width='stretch'):
                with st.spinner("Analyzing recent activity..."):
                    # Filter last 5 minutes
                    five_min_ago = datetime.now() - timedelta(minutes=5)
                    recent_entries = [e for e in entries if e['request_time'] >= five_min_ago]
                    
                    if recent_entries and st.session_state.analyzer:
                        recent_metrics = st.session_state.parser.get_metrics(recent_entries)
                        prompt = f"""Summarize the last 5 minutes of activity:

Total Requests: {len(recent_entries)}
Status Codes: {recent_metrics.get('status_codes', {})}
HTTP Methods: {recent_metrics.get('methods', {})}
Error Rate: {recent_metrics.get('error_rate', 0):.2f}%
Data Transferred: {recent_metrics.get('total_bytes', 0) / 1024:.2f} KB

Provide a concise summary of:
1. Activity level
2. Any issues or anomalies
3. Notable patterns"""
                        
                        response = st.session_state.analyzer.client.generate(
                            model=st.session_state.analyzer.model,
                            prompt=prompt,
                            stream=False
                        )
                        st.session_state.recent_summary = response['response']
                        st.rerun()
                    elif not recent_entries:
                        st.session_state.recent_summary = "📭 No activity in the last 5 minutes."
                        st.rerun()
        
        with col4:
            if st.button("🔍 Detect Anomalies", width='stretch'):
                with st.spinner("Detecting anomalies..."):
                    from mcp_server import LogAnalysisMCPServer
                    mcp = LogAnalysisMCPServer()
                    anomalies = mcp._detect_anomalies(entries, config.get('error_threshold', 10.0))
                    
                    if st.session_state.analyzer and anomalies.get('anomalies'):
                        prompt = f"""Analyze these detected anomalies:

{anomalies}

Provide:
1. Severity assessment
2. Potential impact
3. Root cause analysis
4. Immediate actions needed"""
                        
                        response = st.session_state.analyzer.client.generate(
                            model=st.session_state.analyzer.model,
                            prompt=prompt,
                            stream=False
                        )
                        st.session_state.anomaly_report = response['response']
                        st.session_state.generated_anomalies = anomalies
                        st.rerun()
                    else:
                        st.session_state.anomaly_report = "✅ No anomalies detected!"
                        st.session_state.generated_anomalies = anomalies
                        st.rerun()
        
        with col5:
            if st.button("🔄 Traffic Trends", width='stretch'):
                with st.spinner("Analyzing traffic patterns..."):
                    from mcp_server import LogAnalysisMCPServer
                    mcp = LogAnalysisMCPServer()
                    patterns = mcp._analyze_patterns(entries)
                    
                    if st.session_state.analyzer:
                        trends = st.session_state.analyzer.analyze_traffic_trends(patterns)
                        st.session_state.generated_trends = trends
                        st.rerun()
        
        # Clear button in its own row
        st.markdown("")
        col_clear1, col_clear2, col_clear3 = st.columns([2, 1, 2])
        with col_clear2:
            if st.button("🗑️ Clear All Results", width='stretch', key="clear_all_insights", type="secondary"):
                st.session_state.generated_insights = None
                st.session_state.generated_anomalies = None
                st.session_state.generated_trends = None
                st.session_state.error_summary = None
                st.session_state.recent_summary = None
                st.session_state.anomaly_report = None
                st.rerun()
        
        st.divider()
        
        # Display results below buttons
        
        # Generated Insights
        if st.session_state.generated_insights:
            st.subheader("📊 Overall Insights")
            st.markdown('<div class="insight-box">', unsafe_allow_html=True)
            st.markdown(st.session_state.generated_insights)
            st.markdown('</div>', unsafe_allow_html=True)
            
            if st.session_state.generated_anomalies:
                st.subheader("Anomaly Detection")
                display_anomalies(st.session_state.generated_anomalies)
            st.divider()
        
        # Error Summary
        if st.session_state.error_summary:
            st.subheader("🚨 Error Analysis")
            st.markdown('<div class="insight-box">', unsafe_allow_html=True)
            st.markdown(st.session_state.error_summary)
            st.markdown('</div>', unsafe_allow_html=True)
            st.divider()
        
        # Recent Summary
        if st.session_state.recent_summary:
            st.subheader("⏱️ Last 5 Minutes Activity")
            st.markdown('<div class="insight-box">', unsafe_allow_html=True)
            st.markdown(st.session_state.recent_summary)
            st.markdown('</div>', unsafe_allow_html=True)
            st.divider()
        
        # Anomaly Report
        if st.session_state.anomaly_report:
            st.subheader("🔍 Anomaly Analysis")
            st.markdown('<div class="insight-box">', unsafe_allow_html=True)
            st.markdown(st.session_state.anomaly_report)
            st.markdown('</div>', unsafe_allow_html=True)
            
            if st.session_state.generated_anomalies:
                st.subheader("Detected Anomalies")
                display_anomalies(st.session_state.generated_anomalies)
            st.divider()
        
        # Traffic Trends
        if st.session_state.generated_trends:
            st.subheader("🔄 Traffic Pattern Analysis")
            st.markdown('<div class="insight-box">', unsafe_allow_html=True)
            st.markdown(st.session_state.generated_trends)
            st.markdown('</div>', unsafe_allow_html=True)
    
    # Security Tab
    with tab4:
        st.header("🔒 Security Analysis")
        
        if st.button("Run Security Analysis"):
            with st.spinner("Performing security analysis..."):
                from mcp_server import LogAnalysisMCPServer
                mcp = LogAnalysisMCPServer()
                anomalies = mcp._detect_anomalies(entries, 5.0)
                
                if st.session_state.analyzer:
                    security_report = st.session_state.analyzer.security_analysis(entries, anomalies)
                    st.session_state.security_report = security_report
        
        # Display stored security report
        if st.session_state.security_report:
            st.markdown('<div class="insight-box">', unsafe_allow_html=True)
            st.markdown(st.session_state.security_report)
            st.markdown('</div>', unsafe_allow_html=True)
    
    # Chat Tab
    with tab5:
        st.header("💬 Ask AI About Your Logs")
        
        # Display chat history
        for chat in st.session_state.chat_history:
            st.markdown(f"**Q:** {chat['question']}")
            st.markdown(f"**A:** {chat['answer']}")
            st.divider()
        
        question = st.text_input("Ask a question about your Apache logs:", key="chat_input")
        
        col1, col2 = st.columns([1, 5])
        with col1:
            ask_button = st.button("Ask")
        with col2:
            if st.button("Clear Chat"):
                st.session_state.chat_history = []
                st.rerun()
        
        if ask_button and question:
            with st.spinner("Thinking..."):
                context = {
                    'metrics': metrics,
                    'recent_entries': entries[-100:] if entries else []
                }
                
                if st.session_state.analyzer:
                    answer = st.session_state.analyzer.chat(question, context)
                    st.session_state.chat_history.append({
                        'question': question,
                        'answer': answer
                    })
                    st.rerun()
    
    # Auto refresh only if monitoring is active
    if auto_refresh and st.session_state.monitoring_active:
        time.sleep(refresh_interval)
        st.rerun()


if __name__ == "__main__":
    main()
