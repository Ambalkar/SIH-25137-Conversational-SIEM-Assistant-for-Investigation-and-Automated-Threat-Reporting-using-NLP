"""
Advanced Logging System for NLP-SIEM
Comprehensive logging with structured data, correlation, and real-time analysis
"""

import logging
import json
import asyncio
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Callable
from dataclasses import dataclass, asdict
from collections import defaultdict, deque
import threading
import time
import os
from pathlib import Path
import gzip
import shutil
from concurrent.futures import ThreadPoolExecutor
import psutil
import socket

@dataclass
class LogEntry:
    """Structured log entry"""
    timestamp: datetime
    level: str
    component: str
    message: str
    metadata: Dict[str, Any]
    correlation_id: str
    session_id: str
    user_id: str = ""
    ip_address: str = ""
    user_agent: str = ""
    request_id: str = ""
    execution_time: float = 0.0
    error_details: Dict[str, Any] = None
    stack_trace: str = ""

    def __post_init__(self):
        if self.error_details is None:
            self.error_details = {}

@dataclass
class LogMetrics:
    """Log metrics for monitoring"""
    total_entries: int = 0
    error_count: int = 0
    warning_count: int = 0
    info_count: int = 0
    debug_count: int = 0
    entries_per_second: float = 0.0
    average_execution_time: float = 0.0
    top_components: Dict[str, int] = None
    top_error_types: Dict[str, int] = None

    def __post_init__(self):
        if self.top_components is None:
            self.top_components = {}
        if self.top_error_types is None:
            self.top_error_types = {}

class AsyncLogHandler(logging.Handler):
    """Asynchronous log handler for high-performance logging"""

    def __init__(self, max_queue_size: int = 10000):
        super().__init__()
        self.log_queue = asyncio.Queue(maxsize=max_queue_size)
        self.is_running = False
        self.worker_task = None
        self.log_buffer = []
        self.buffer_size = 100
        self.flush_interval = 5  # seconds

    async def start(self):
        """Start the async logging worker"""
        if not self.is_running:
            self.is_running = True
            self.worker_task = asyncio.create_task(self._process_logs())

    async def stop(self):
        """Stop the async logging worker"""
        self.is_running = False
        if self.worker_task:
            await self.worker_task
        await self._flush_buffer()

    async def _process_logs(self):
        """Process logs from the queue"""
        while self.is_running:
            try:
                # Wait for logs or flush interval
                log_entry = await asyncio.wait_for(
                    self.log_queue.get(),
                    timeout=self.flush_interval
                )

                self.log_buffer.append(log_entry)

                if len(self.log_buffer) >= self.buffer_size:
                    await self._flush_buffer()

            except asyncio.TimeoutError:
                # Flush buffer periodically
                if self.log_buffer:
                    await self._flush_buffer()
            except Exception as e:
                print(f"Error processing log: {e}")

    async def _flush_buffer(self):
        """Flush log buffer to storage"""
        if not self.log_buffer:
            return

        try:
            # Write to file
            await self._write_to_file(self.log_buffer)

            # Send to external systems if configured
            await self._send_to_external_systems(self.log_buffer)

            self.log_buffer.clear()

        except Exception as e:
            print(f"Error flushing log buffer: {e}")

    async def _write_to_file(self, entries: List[LogEntry]):
        """Write log entries to file"""
        log_file = self._get_log_file_path()

        try:
            with open(log_file, 'a', encoding='utf-8') as f:
                for entry in entries:
                    json.dump(asdict(entry), f, default=str)
                    f.write('\n')

            # Rotate log file if too large
            await self._rotate_log_file(log_file)

        except Exception as e:
            print(f"Error writing to log file: {e}")

    async def _send_to_external_systems(self, entries: List[LogEntry]):
        """Send logs to external monitoring systems"""
        # This would integrate with systems like ELK, Splunk, etc.
        pass

    def _get_log_file_path(self) -> str:
        """Get current log file path"""
        log_dir = Path("logs")
        log_dir.mkdir(exist_ok=True)

        today = datetime.now().strftime("%Y-%m-%d")
        return str(log_dir / f"nlp-siem-{today}.log")

    async def _rotate_log_file(self, log_file: str):
        """Rotate log file if it gets too large"""
        try:
            file_size = os.path.getsize(log_file)
            max_size = 100 * 1024 * 1024  # 100MB

            if file_size > max_size:
                # Compress old log file
                compressed_file = f"{log_file}.{int(time.time())}.gz"
                with open(log_file, 'rb') as f_in:
                    with gzip.open(compressed_file, 'wb') as f_out:
                        shutil.copyfileobj(f_in, f_out)

                # Clear original file
                open(log_file, 'w').close()

        except Exception as e:
            print(f"Error rotating log file: {e}")

    def emit(self, record: logging.LogRecord):
        """Emit a log record"""
        try:
            # Create log entry
            log_entry = LogEntry(
                timestamp=datetime.fromtimestamp(record.created),
                level=record.levelname,
                component=record.name,
                message=record.getMessage(),
                metadata=getattr(record, 'metadata', {}),
                correlation_id=getattr(record, 'correlation_id', ''),
                session_id=getattr(record, 'session_id', ''),
                user_id=getattr(record, 'user_id', ''),
                ip_address=getattr(record, 'ip_address', ''),
                user_agent=getattr(record, 'user_agent', ''),
                request_id=getattr(record, 'request_id', ''),
                execution_time=getattr(record, 'execution_time', 0.0),
                error_details=getattr(record, 'error_details', {}),
                stack_trace=getattr(record, 'stack_trace', '')
            )

            # Add to queue (non-blocking)
            try:
                self.log_queue.put_nowait(log_entry)
            except asyncio.QueueFull:
                # Drop oldest log if queue is full
                try:
                    self.log_queue.get_nowait()
                    self.log_queue.put_nowait(log_entry)
                except:
                    pass

        except Exception as e:
            print(f"Error emitting log record: {e}")

class StructuredLogger:
    """Main structured logging class"""

    def __init__(self, name: str = "nlp-siem"):
        self.name = name
        self.logger = logging.getLogger(name)
        self.logger.setLevel(logging.DEBUG)

        # Remove existing handlers
        self.logger.handlers.clear()

        # Add async handler
        self.async_handler = AsyncLogHandler()
        self.logger.addHandler(self.async_handler)

        # Add console handler for development
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO)
        formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        console_handler.setFormatter(formatter)
        self.logger.addHandler(console_handler)

        # Start async logging
        asyncio.run(self.async_handler.start())

        # Metrics tracking
        self.metrics = LogMetrics()
        self._start_metrics_collection()

    def _start_metrics_collection(self):
        """Start collecting metrics"""
        def collect_metrics():
            while True:
                try:
                    self._update_metrics()
                    time.sleep(60)  # Update every minute
                except Exception as e:
                    print(f"Error collecting metrics: {e}")

        metrics_thread = threading.Thread(target=collect_metrics, daemon=True)
        metrics_thread.start()

    def _update_metrics(self):
        """Update log metrics"""
        # This would read from log files and update metrics
        # For now, we'll use a simplified approach
        pass

    def log_with_context(self, level: str, message: str, **kwargs):
        """Log with additional context"""
        # Generate correlation ID if not provided
        correlation_id = kwargs.get('correlation_id', f"{self.name}-{int(time.time())}")

        # Create log record with extra fields
        extra_fields = {
            'metadata': kwargs.get('metadata', {}),
            'correlation_id': correlation_id,
            'session_id': kwargs.get('session_id', ''),
            'user_id': kwargs.get('user_id', ''),
            'ip_address': kwargs.get('ip_address', ''),
            'user_agent': kwargs.get('user_agent', ''),
            'request_id': kwargs.get('request_id', ''),
            'execution_time': kwargs.get('execution_time', 0.0),
            'error_details': kwargs.get('error_details', {}),
            'stack_trace': kwargs.get('stack_trace', '')
        }

        # Log the message
        self.logger.log(
            getattr(logging, level.upper()),
            message,
            extra=extra_fields
        )

    def info(self, message: str, **kwargs):
        """Log info message"""
        self.log_with_context('info', message, **kwargs)

    def warning(self, message: str, **kwargs):
        """Log warning message"""
        self.log_with_context('warning', message, **kwargs)

    def error(self, message: str, **kwargs):
        """Log error message"""
        self.log_with_context('error', message, **kwargs)

    def debug(self, message: str, **kwargs):
        """Log debug message"""
        self.log_with_context('debug', message, **kwargs)

    def critical(self, message: str, **kwargs):
        """Log critical message"""
        self.log_with_context('critical', message, **kwargs)

    def log_request(self, method: str, path: str, status_code: int,
                   execution_time: float, ip_address: str = "",
                   user_agent: str = "", user_id: str = ""):
        """Log HTTP request"""
        self.info(
            f"{method} {path} - {status_code}",
            metadata={
                'method': method,
                'path': path,
                'status_code': status_code,
                'execution_time': execution_time
            },
            ip_address=ip_address,
            user_agent=user_agent,
            user_id=user_id,
            execution_time=execution_time
        )

    def log_security_event(self, event_type: str, details: Dict[str, Any],
                          severity: str = "info", user_id: str = "",
                          ip_address: str = ""):
        """Log security event"""
        self.log_with_context(
            severity.lower(),
            f"Security Event: {event_type}",
            metadata=details,
            user_id=user_id,
            ip_address=ip_address
        )

    def log_ml_prediction(self, model_name: str, prediction: Any,
                         confidence: float, execution_time: float):
        """Log ML model prediction"""
        self.info(
            f"ML Prediction: {model_name}",
            metadata={
                'model_name': model_name,
                'prediction': prediction,
                'confidence': confidence,
                'execution_time': execution_time
            },
            execution_time=execution_time
        )

    def get_metrics(self) -> LogMetrics:
        """Get current log metrics"""
        return self.metrics

    def get_recent_logs(self, hours: int = 1, component: str = None) -> List[LogEntry]:
        """Get recent log entries"""
        # This would read from log files
        # For now, return empty list
        return []

    def search_logs(self, query: str, start_time: datetime = None,
                   end_time: datetime = None, level: str = None) -> List[LogEntry]:
        """Search log entries"""
        # This would implement log search functionality
        # For now, return empty list
        return []

    async def shutdown(self):
        """Shutdown the logger"""
        await self.async_handler.stop()

# Global logger instance
logger = StructuredLogger()

def get_logger() -> StructuredLogger:
    """Get the global logger instance"""
    return logger

def log_request_middleware(func):
    """Decorator to log HTTP requests"""
    def wrapper(*args, **kwargs):
        start_time = time.time()

        try:
            result = func(*args, **kwargs)
            execution_time = time.time() - start_time

            # Extract request information if available
            ip_address = ""
            user_agent = ""
            user_id = ""

            # This would extract from request object in a real web framework
            logger.log_request(
                method=getattr(args[0] if args else None, 'method', 'UNKNOWN'),
                path=getattr(args[0] if args else None, 'path', 'UNKNOWN'),
                status_code=200,
                execution_time=execution_time,
                ip_address=ip_address,
                user_agent=user_agent,
                user_id=user_id
            )

            return result

        except Exception as e:
            execution_time = time.time() - start_time
            logger.error(
                f"Request failed: {str(e)}",
                error_details={'error_type': type(e).__name__, 'error_message': str(e)},
                execution_time=execution_time
            )
            raise

    return wrapper

# Performance monitoring
class PerformanceMonitor:
    """Monitor system performance"""

    def __init__(self):
        self.cpu_percent = 0.0
        self.memory_percent = 0.0
        self.disk_usage = 0.0
        self.network_io = {'bytes_sent': 0, 'bytes_recv': 0}

    def update_metrics(self):
        """Update performance metrics"""
        self.cpu_percent = psutil.cpu_percent()
        self.memory_percent = psutil.virtual_memory().percent
        self.disk_usage = psutil.disk_usage('/').percent

        # Network I/O
        network = psutil.net_io_counters()
        self.network_io = {
            'bytes_sent': network.bytes_sent,
            'bytes_recv': network.bytes_recv
        }

    def get_metrics(self) -> Dict[str, Any]:
        """Get current performance metrics"""
        self.update_metrics()
        return {
            'cpu_percent': self.cpu_percent,
            'memory_percent': self.memory_percent,
            'disk_usage': self.disk_usage,
            'network_io': self.network_io,
            'timestamp': datetime.now().isoformat()
        }

# Global performance monitor
performance_monitor = PerformanceMonitor()
