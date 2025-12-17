# log_analyzer/main.py
"""
Distributed Log Analyzer with Anomaly Detection
A production-ready log analysis system demonstrating:
- Multi-threaded log ingestion
- Custom parsing engine
- Statistical anomaly detection
- Real-time monitoring
"""

import threading
import queue
import time
import json
import re
from datetime import datetime
from collections import defaultdict, deque
from typing import Dict, List, Optional
import statistics
from dataclasses import dataclass, asdict
from abc import ABC, abstractmethod

# ==================== Data Structures ====================

@dataclass
class LogEntry:
    """Represents a single log entry"""
    timestamp: str
    level: str
    service: str
    message: str
    response_time: Optional[int] = None
    source_ip: Optional[str] = None
    user_id: Optional[str] = None
    
    def to_dict(self):
        return asdict(self)

@dataclass
class Anomaly:
    """Represents a detected anomaly"""
    log_entry: LogEntry
    anomaly_type: str
    severity: str
    confidence: float
    detected_at: str
    
    def to_dict(self):
        return {
            'log_entry': self.log_entry.to_dict(),
            'anomaly_type': self.anomaly_type,
            'severity': self.severity,
            'confidence': self.confidence,
            'detected_at': self.detected_at
        }

# ==================== Parser Engine ====================

class LogParser(ABC):
    """Abstract base class for log parsers"""
    
    @abstractmethod
    def parse(self, log_line: str) -> Optional[LogEntry]:
        pass

class CommonLogParser(LogParser):
    """Parser for common log format (Apache, Nginx style)"""
    
    def __init__(self):
        # Pattern: [timestamp] LEVEL service: message (response_time=XXms)
        self.pattern = re.compile(
            r'\[(.*?)\]\s+(\w+)\s+(\S+):\s+(.*?)(?:\s+\(response_time=(\d+)ms\))?$'
        )
    
    def parse(self, log_line: str) -> Optional[LogEntry]:
        match = self.pattern.match(log_line.strip())
        if match:
            timestamp, level, service, message, response_time = match.groups()
            return LogEntry(
                timestamp=timestamp,
                level=level,
                service=service,
                message=message,
                response_time=int(response_time) if response_time else None
            )
        return None

class JSONLogParser(LogParser):
    """Parser for JSON formatted logs"""
    
    def parse(self, log_line: str) -> Optional[LogEntry]:
        try:
            data = json.loads(log_line)
            return LogEntry(
                timestamp=data.get('timestamp', datetime.now().isoformat()),
                level=data.get('level', 'INFO'),
                service=data.get('service', 'unknown'),
                message=data.get('message', ''),
                response_time=data.get('response_time'),
                source_ip=data.get('source_ip'),
                user_id=data.get('user_id')
            )
        except json.JSONDecodeError:
            return None

class ParserFactory:
    """Factory to select appropriate parser based on log format"""
    
    @staticmethod
    def get_parser(log_format: str) -> LogParser:
        if log_format.lower() == 'json':
            return JSONLogParser()
        else:
            return CommonLogParser()

# ==================== Anomaly Detection ====================

class AnomalyDetector:
    """Detects anomalies using statistical methods and pattern recognition"""
    
    def __init__(self, window_size: int = 100):
        self.window_size = window_size
        self.response_times = deque(maxlen=window_size)
        self.error_counts = deque(maxlen=window_size)
        self.service_stats = defaultdict(lambda: deque(maxlen=window_size))
        
    def detect(self, log_entry: LogEntry) -> Optional[Anomaly]:
        """
        Detect anomalies using multiple techniques:
        1. Z-score for response times
        2. Error rate spike detection
        3. Service-specific anomaly detection
        """
        anomalies = []
        
        # Response time anomaly detection (Z-score method)
        if log_entry.response_time is not None:
            self.response_times.append(log_entry.response_time)
            
            if len(self.response_times) >= 10:
                mean = statistics.mean(self.response_times)
                stdev = statistics.stdev(self.response_times)
                
                if stdev > 0:
                    z_score = abs((log_entry.response_time - mean) / stdev)
                    
                    if z_score > 2.5:  # Threshold for anomaly
                        return Anomaly(
                            log_entry=log_entry,
                            anomaly_type='HIGH_RESPONSE_TIME',
                            severity='HIGH' if z_score > 3 else 'MEDIUM',
                            confidence=min(z_score / 3, 1.0),
                            detected_at=datetime.now().isoformat()
                        )
        
        # Error rate spike detection
        is_error = 1 if log_entry.level == 'ERROR' else 0
        self.error_counts.append(is_error)
        
        if len(self.error_counts) >= 20:
            recent_error_rate = sum(list(self.error_counts)[-20:]) / 20
            overall_error_rate = sum(self.error_counts) / len(self.error_counts)
            
            # Spike detected if recent rate is 2x overall rate
            if recent_error_rate > 2 * overall_error_rate and recent_error_rate > 0.2:
                return Anomaly(
                    log_entry=log_entry,
                    anomaly_type='ERROR_SPIKE',
                    severity='CRITICAL',
                    confidence=min(recent_error_rate / overall_error_rate / 2, 1.0),
                    detected_at=datetime.now().isoformat()
                )
        
        # Service-specific anomaly detection
        service_key = log_entry.service
        self.service_stats[service_key].append({
            'is_error': is_error,
            'response_time': log_entry.response_time or 0
        })
        
        service_data = list(self.service_stats[service_key])
        if len(service_data) >= 10:
            service_error_rate = sum(d['is_error'] for d in service_data) / len(service_data)
            
            if service_error_rate > 0.5:  # 50% error rate for this service
                return Anomaly(
                    log_entry=log_entry,
                    anomaly_type='SERVICE_DEGRADATION',
                    severity='HIGH',
                    confidence=service_error_rate,
                    detected_at=datetime.now().isoformat()
                )
        
        return None

# ==================== Log Ingestion Service ====================

class LogIngestionService:
    """Multi-threaded service for ingesting logs from multiple sources"""
    
    def __init__(self, num_workers: int = 3):
        self.num_workers = num_workers
        self.log_queue = queue.Queue(maxsize=1000)
        self.processed_logs = []
        self.anomalies = []
        self.running = False
        self.workers = []
        self.parser = ParserFactory.get_parser('common')
        self.anomaly_detector = AnomalyDetector()
        self.stats = {
            'total': 0,
            'errors': 0,
            'warnings': 0,
            'info': 0,
            'anomalies': 0
        }
        self.lock = threading.Lock()
    
    def start(self):
        """Start the ingestion service"""
        self.running = True
        for i in range(self.num_workers):
            worker = threading.Thread(
                target=self._worker,
                name=f'Worker-{i}',
                daemon=True
            )
            worker.start()
            self.workers.append(worker)
        print(f"✓ Started {self.num_workers} worker threads")
    
    def stop(self):
        """Stop the ingestion service"""
        self.running = False
        for worker in self.workers:
            worker.join(timeout=2)
        print("✓ Stopped all worker threads")
    
    def ingest(self, log_line: str):
        """Add a log line to the processing queue"""
        try:
            self.log_queue.put(log_line, timeout=1)
        except queue.Full:
            print("⚠ Queue full, dropping log line")
    
    def _worker(self):
        """Worker thread that processes logs from the queue"""
        while self.running:
            try:
                log_line = self.log_queue.get(timeout=1)
                self._process_log(log_line)
                self.log_queue.task_done()
            except queue.Empty:
                continue
    
    def _process_log(self, log_line: str):
        """Parse and analyze a single log entry"""
        # Parse the log
        log_entry = self.parser.parse(log_line)
        if not log_entry:
            return
        
        # Detect anomalies
        anomaly = self.anomaly_detector.detect(log_entry)
        
        # Update storage and statistics
        with self.lock:
            self.processed_logs.append(log_entry)
            if len(self.processed_logs) > 1000:
                self.processed_logs.pop(0)
            
            if anomaly:
                self.anomalies.append(anomaly)
                if len(self.anomalies) > 100:
                    self.anomalies.pop(0)
                self.stats['anomalies'] += 1
            
            # Update stats
            self.stats['total'] += 1
            if log_entry.level == 'ERROR':
                self.stats['errors'] += 1
            elif log_entry.level == 'WARNING':
                self.stats['warnings'] += 1
            elif log_entry.level == 'INFO':
                self.stats['info'] += 1
    
    def get_stats(self) -> Dict:
        """Get current statistics"""
        with self.lock:
            return self.stats.copy()
    
    def get_recent_logs(self, n: int = 10) -> List[LogEntry]:
        """Get n most recent logs"""
        with self.lock:
            return self.processed_logs[-n:]
    
    def get_anomalies(self, n: int = 10) -> List[Anomaly]:
        """Get n most recent anomalies"""
        with self.lock:
            return self.anomalies[-n:]

# ==================== Main Application ====================

class LogAnalyzer:
    """Main application coordinator"""
    
    def __init__(self):
        self.ingestion_service = LogIngestionService(num_workers=3)
    
    def start(self):
        """Start the log analyzer"""
        print("=" * 60)
        print("DISTRIBUTED LOG ANALYZER WITH ANOMALY DETECTION")
        print("=" * 60)
        self.ingestion_service.start()
    
    def stop(self):
        """Stop the log analyzer"""
        self.ingestion_service.stop()
    
    def ingest_log(self, log_line: str):
        """Ingest a single log line"""
        self.ingestion_service.ingest(log_line)
    
    def get_dashboard_data(self) -> Dict:
        """Get data for dashboard display"""
        return {
            'stats': self.ingestion_service.get_stats(),
            'recent_logs': [log.to_dict() for log in self.ingestion_service.get_recent_logs(20)],
            'anomalies': [anomaly.to_dict() for anomaly in self.ingestion_service.get_anomalies(10)]
        }

# ==================== Demo/Testing ====================

def simulate_log_stream(analyzer: LogAnalyzer, duration: int = 30):
    """Simulate a stream of logs for testing"""
    import random
    
    services = ['auth-service', 'payment-service', 'user-service', 'api-gateway']
    levels = ['INFO', 'WARNING', 'ERROR', 'DEBUG']
    messages = [
        'Request processed successfully',
        'Database connection timeout',
        'Invalid authentication token',
        'User login successful',
        'Payment transaction completed',
        'Memory usage high',
        'API rate limit exceeded'
    ]
    
    start_time = time.time()
    count = 0
    
    while time.time() - start_time < duration:
        timestamp = datetime.now().isoformat()
        level = random.choice(levels)
        service = random.choice(services)
        message = random.choice(messages)
        response_time = random.randint(50, 1000)
        
        # Occasionally inject anomalies
        if random.random() < 0.1:
            response_time = random.randint(2000, 5000)  # High response time
        if random.random() < 0.05:
            level = 'ERROR'  # Error spike
        
        log_line = f"[{timestamp}] {level} {service}: {message} (response_time={response_time}ms)"
        analyzer.ingest_log(log_line)
        
        count += 1
        time.sleep(0.1)  # 10 logs per second
    
    print(f"\n✓ Simulated {count} log entries")

if __name__ == '__main__':
    # Create and start the analyzer
    analyzer = LogAnalyzer()
    analyzer.start()
    
    try:
        # Simulate log stream for 30 seconds
        print("\n📊 Simulating log stream...")
        simulate_log_stream(analyzer, duration=30)
        
        # Wait for processing to complete
        time.sleep(2)
        
        # Display results
        print("\n" + "=" * 60)
        print("ANALYSIS RESULTS")
        print("=" * 60)
        
        dashboard_data = analyzer.get_dashboard_data()
        stats = dashboard_data['stats']
        
        print(f"\n📈 Statistics:")
        print(f"   Total Logs: {stats['total']}")
        print(f"   Errors: {stats['errors']}")
        print(f"   Warnings: {stats['warnings']}")
        print(f"   Info: {stats['info']}")
        print(f"   Anomalies Detected: {stats['anomalies']}")
        
        print(f"\n🚨 Recent Anomalies:")
        for anomaly in dashboard_data['anomalies'][-5:]:
            print(f"   - {anomaly['anomaly_type']}: {anomaly['log_entry']['service']}")
            print(f"     Severity: {anomaly['severity']}, Confidence: {anomaly['confidence']:.2f}")
            print(f"     Message: {anomaly['log_entry']['message']}")
        
    except KeyboardInterrupt:
        print("\n\n⚠ Interrupted by user")
    finally:
        analyzer.stop()
        print("\n✓ Log analyzer stopped")