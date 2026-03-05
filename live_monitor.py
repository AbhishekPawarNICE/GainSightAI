"""
Live Log Monitor
Real-time Apache log file monitoring and analysis
"""

import time
from pathlib import Path
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from typing import Callable, List, Dict
from log_parser import ApacheLogParser
import threading


class LogFileHandler(FileSystemEventHandler):
    """Handle file system events for log files."""
    
    def __init__(self, log_file: str, callback: Callable):
        """
        Initialize handler.
        
        Args:
            log_file: Path to log file to monitor
            callback: Function to call when log file is modified
        """
        self.log_file = Path(log_file).resolve()
        self.callback = callback
        self.last_position = 0
        
        # Get initial file size
        if self.log_file.exists():
            self.last_position = self.log_file.stat().st_size
    
    def on_modified(self, event):
        """Called when file is modified."""
        if Path(event.src_path).resolve() == self.log_file:
            self._read_new_lines()
    
    def _read_new_lines(self):
        """Read new lines from log file since last read."""
        try:
            current_size = self.log_file.stat().st_size
            
            # File was truncated
            if current_size < self.last_position:
                self.last_position = 0
            
            # Read new content
            if current_size > self.last_position:
                with open(self.log_file, 'r', encoding='utf-8', errors='ignore') as f:
                    f.seek(self.last_position)
                    new_lines = f.readlines()
                    self.last_position = f.tell()
                    
                    if new_lines:
                        self.callback(new_lines)
        except Exception as e:
            print(f"Error reading log file: {e}")


class LiveLogMonitor:
    """Monitor Apache log file in real-time."""
    
    def __init__(self, log_file: str, max_recent: int = 10000):
        """
        Initialize live log monitor.
        
        Args:
            log_file: Path to Apache log file
            max_recent: Maximum number of recent entries to keep in memory
        """
        self.log_file = log_file
        self.parser = ApacheLogParser()
        self.observer = None
        self.is_running = False
        self.callbacks = []
        self.recent_entries = []
        self.max_recent = max_recent
        self.lock = threading.Lock()
    
    def add_callback(self, callback: Callable[[List[Dict]], None]):
        """
        Add callback function to be called when new log entries arrive.
        
        Args:
            callback: Function that takes list of parsed log entries
        """
        self.callbacks.append(callback)
    
    def _on_new_lines(self, lines: List[str]):
        """Process new log lines."""
        parsed_entries = []
        
        for line in lines:
            if line.strip():
                entry = self.parser.parse_line(line)
                if entry:
                    parsed_entries.append(entry)
        
        if parsed_entries:
            with self.lock:
                # Add to recent entries
                self.recent_entries.extend(parsed_entries)
                
                # Keep only max_recent entries
                if len(self.recent_entries) > self.max_recent:
                    self.recent_entries = self.recent_entries[-self.max_recent:]
            
            # Call all registered callbacks
            for callback in self.callbacks:
                try:
                    callback(parsed_entries)
                except Exception as e:
                    print(f"Error in callback: {e}")
    
    def start(self):
        """Start monitoring log file."""
        if self.is_running:
            return
        
        log_path = Path(self.log_file)
        
        if not log_path.exists():
            print(f"Warning: Log file {self.log_file} does not exist yet. Will monitor for creation.")
        
        # Create file system observer
        event_handler = LogFileHandler(self.log_file, self._on_new_lines)
        self.observer = Observer()
        
        # Watch the directory containing the log file
        watch_dir = log_path.parent if log_path.parent.exists() else Path.cwd()
        self.observer.schedule(event_handler, str(watch_dir), recursive=False)
        
        self.observer.start()
        self.is_running = True
        print(f"Started monitoring {self.log_file}")
    
    def stop(self):
        """Stop monitoring log file."""
        if self.observer and self.is_running:
            self.observer.stop()
            self.observer.join()
            self.is_running = False
            print("Stopped monitoring")
    
    def get_recent_entries(self, count: int = None) -> List[Dict]:
        """
        Get recent log entries.
        
        Args:
            count: Number of entries to return (default: all recent)
            
        Returns:
            List of recent parsed log entries
        """
        with self.lock:
            if count:
                return self.recent_entries[-count:]
            return self.recent_entries.copy()
    
    def get_live_metrics(self) -> Dict:
        """
        Get current metrics from recent entries.
        
        Returns:
            Dictionary of current metrics
        """
        with self.lock:
            entries = self.recent_entries.copy()
        
        return self.parser.get_metrics(entries)


class LogStreamSimulator:
    """Simulate live log streaming (for testing with static files)."""
    
    def __init__(self, source_file: str, dest_file: str, delay: float = 0.5):
        """
        Initialize simulator.
        
        Args:
            source_file: Source log file to read from
            dest_file: Destination file to stream to
            delay: Delay between lines (seconds)
        """
        self.source_file = source_file
        self.dest_file = dest_file
        self.delay = delay
        self.is_running = False
        self.thread = None
    
    def _stream_logs(self):
        """Stream logs from source to destination."""
        try:
            # Clear destination file
            with open(self.dest_file, 'w') as f:
                f.write('')
            
            # Stream lines
            with open(self.source_file, 'r', encoding='utf-8', errors='ignore') as src:
                with open(self.dest_file, 'a', encoding='utf-8') as dst:
                    for line in src:
                        if not self.is_running:
                            break
                        
                        dst.write(line)
                        dst.flush()
                        time.sleep(self.delay)
        except Exception as e:
            print(f"Error streaming logs: {e}")
    
    def start(self):
        """Start streaming logs."""
        if self.is_running:
            return
        
        self.is_running = True
        self.thread = threading.Thread(target=self._stream_logs, daemon=True)
        self.thread.start()
        print(f"Started streaming {self.source_file} -> {self.dest_file}")
    
    def stop(self):
        """Stop streaming logs."""
        self.is_running = False
        if self.thread:
            self.thread.join(timeout=2)
        print("Stopped streaming")


# Example usage
if __name__ == "__main__":
    def on_new_entries(entries):
        print(f"Received {len(entries)} new entries")
        for entry in entries[:3]:
            print(f"  {entry['ip']} - {entry['method']} {entry['url']} - {entry['status']}")
    
    # Monitor live log file
    monitor = LiveLogMonitor("live_apache.log")
    monitor.add_callback(on_new_entries)
    monitor.start()
    
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        monitor.stop()
