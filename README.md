# GainSightAI - Apache Log Analyzer

An AI-powered Apache log analysis tool built with Streamlit, MCP (Model Context Protocol), and Ollama for real-time insights.

## 🎯 Features

- **Real-time Log Monitoring**: Watch Apache log files as they grow
- **AI-Powered Insights**: Use local LLMs via Ollama for intelligent analysis
- **Interactive Dashboard**: Beautiful Streamlit interface with live charts
- **Anomaly Detection**: Automatically detect suspicious patterns and security threats
- **MCP Integration**: Structured AI interactions using Model Context Protocol
- **Security Analysis**: Identify potential attacks and vulnerabilities
- **Traffic Analytics**: Understand usage patterns and trends

## 📋 Prerequisites

1. **Python 3.8+**
2. **Ollama** - Install from [ollama.ai](https://ollama.ai)
3. **Apache Log File** - Sample provided in `loggerSetup/`

## 🚀 Installation

### 1. Install Dependencies

```powershell
pip install -r requirements.txt
```

### 2. Install Ollama Model

```powershell
ollama pull llama2
```

Or use other models:
```powershell
ollama pull mistral
ollama pull codellama
```

### 3. Configure Settings

Edit `config.yaml` to set your preferences:
- Log file path
- Ollama model
- Refresh intervals
- Alert thresholds

## 🎮 Usage

### Start the Dashboard

```powershell
streamlit run app.py
```

The dashboard will open in your browser at `http://localhost:8501`

### Generate Live Logs (for testing)

Use the logger setup to simulate live Apache logs:

```powershell
cd loggerSetup
python logger.py
```

This will stream the sample Apache log file to `live_apache.log` with randomized delays.

## 📊 Dashboard Features

### 1. Dashboard Tab
- Real-time metrics (requests, error rate, data transferred)
- HTTP status code distribution
- Traffic timeline
- Top IP addresses
- HTTP method breakdown

### 2. Live Logs Tab
- Real-time log stream
- Filterable table view
- Recent entries display

### 3. AI Insights Tab
- Generate AI-powered insights about your traffic
- Anomaly detection and alerts
- Traffic trend analysis
- Actionable recommendations

### 4. Security Tab
- Security threat analysis
- Attack pattern detection
- Risk assessment
- Security recommendations

### 5. Chat Tab
- Interactive AI assistant
- Ask questions about your logs
- Get contextual answers

## 🔧 Components

### `log_parser.py`
Parses Apache access logs and extracts structured data.

### `live_monitor.py`
Real-time file monitoring using watchdog for live log updates.

### `ollama_analyzer.py`
AI analysis using Ollama for generating insights and recommendations.

### `mcp_server.py`
MCP server providing structured tools for log analysis.

### `app.py`
Main Streamlit dashboard application.

### `loggerSetup/logger.py`
Utility to simulate live Apache logs from a static file.

## 🎯 Use Cases

1. **DevOps Monitoring**: Track application health in real-time
2. **Security Auditing**: Detect suspicious activity and potential attacks
3. **Performance Analysis**: Identify bottlenecks and optimization opportunities
4. **Traffic Insights**: Understand user behavior and usage patterns
5. **Incident Response**: Quickly investigate issues with AI assistance

## 📝 Configuration Options

Edit `config.yaml`:

```yaml
log_file: "loggerSetup/live_apache.log"
ollama_model: "llama2"
refresh_interval: 5
error_threshold: 10.0
```

## 🔐 Security Features

- SQL injection detection
- Directory traversal detection
- Bot/scanner identification
- Suspicious IP tracking
- Abnormal traffic pattern detection

## 🤖 AI Models

Supported Ollama models:
- **llama2**: General purpose, good balance
- **mistral**: Faster, efficient
- **codellama**: Better for technical analysis
- **llama3**: Latest, most capable (if available)

## 📈 Performance Tips

1. Use `tail_lines` parameter to limit parsed entries for large files
2. Adjust `refresh_interval` based on your needs
3. Use smaller Ollama models for faster responses
4. Monitor memory usage with very large log files

## 🐛 Troubleshooting

### Ollama not connecting
```powershell
# Check if Ollama is running
ollama list

# Start Ollama service if needed
ollama serve
```

### Log file not found
- Ensure the path in `config.yaml` is correct
- Use absolute paths if needed
- Check file permissions

### Slow dashboard
- Reduce `refresh_interval`
- Limit log entries with `tail_lines`
- Use a faster Ollama model

## 📦 Project Structure

```
GainSightAI/
├── app.py                 # Main Streamlit app
├── log_parser.py          # Apache log parser
├── live_monitor.py        # Real-time file monitoring
├── ollama_analyzer.py     # AI analysis module
├── mcp_server.py          # MCP server
├── config.yaml            # Configuration
├── requirements.txt       # Python dependencies
├── README.md             # This file
└── loggerSetup/
    ├── logger.py         # Log simulator
    └── apache_access.2025.12.11.log  # Sample logs
```

## 🙏 Credits

Built with:
- [Streamlit](https://streamlit.io/)
- [Ollama](https://ollama.ai/)
- [Model Context Protocol (MCP)](https://modelcontextprotocol.io/)
- [Plotly](https://plotly.com/)

## 📄 License

MIT License - Feel free to use and modify!

---

**Happy Analyzing! 📊🔍🤖**
