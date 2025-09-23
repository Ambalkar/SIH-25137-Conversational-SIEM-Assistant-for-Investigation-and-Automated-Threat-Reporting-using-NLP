"""
Enhanced Detection Engine for NLP-SIEM
Advanced threat detection with ML-based anomaly detection and real-time analysis
"""

import re
import json
import time
import hashlib
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Optional, Any
from dataclasses import dataclass, asdict
from collections import defaultdict, Counter
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import joblib
import os

@dataclass
class SecurityEvent:
    """Enhanced security event structure"""
    id: str
    timestamp: datetime
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str
    event_type: str
    severity: str
    description: str
    raw_data: Dict[str, Any]
    user_agent: str = ""
    username: str = ""
    hostname: str = ""
    process_name: str = ""
    file_path: str = ""
    registry_key: str = ""
    network_bytes: int = 0
    duration: float = 0.0
    anomaly_score: float = 0.0
    threat_indicators: List[str] = None
    mitre_technique: str = ""
    confidence: float = 0.0

    def __post_init__(self):
        if self.threat_indicators is None:
            self.threat_indicators = []

@dataclass
class DetectionRule:
    """Advanced detection rule with ML capabilities"""
    id: str
    name: str
    description: str
    severity: str
    category: str
    patterns: List[str]
    threshold: float
    time_window: int  # seconds
    logic: str  # 'AND', 'OR', 'SEQUENCE'
    ml_model: Optional[str] = None
    false_positive_rate: float = 0.0
    enabled: bool = True

class ThreatIntelligence:
    """Threat intelligence integration"""

    def __init__(self):
        self.known_malicious_ips = set()
        self.known_c2_domains = set()
        self.suspicious_user_agents = set()
        self.malware_hashes = set()
        self.load_threat_feeds()

    def load_threat_feeds(self):
        """Load threat intelligence feeds"""
        # In production, this would load from external feeds
        self.known_malicious_ips.update([
            '203.0.113.42', '192.168.1.100', '10.0.0.15'
        ])
        self.known_c2_domains.update([
            'malicious-domain.com', 'c2-server.net'
        ])

    def is_malicious_ip(self, ip: str) -> bool:
        return ip in self.known_malicious_ips

    def is_suspicious_domain(self, domain: str) -> bool:
        return domain in self.known_c2_domains

class AnomalyDetector:
    """ML-based anomaly detection"""

    def __init__(self, model_path: str = None):
        self.model_path = model_path or 'models/anomaly_detector.pkl'
        self.model = None
        self.scaler = StandardScaler()
        self.is_trained = False
        self.load_model()

    def load_model(self):
        """Load pre-trained anomaly detection model"""
        if os.path.exists(self.model_path):
            try:
                self.model = joblib.load(self.model_path)
                self.is_trained = True
            except Exception as e:
                print(f"Warning: Could not load model: {e}")
                self.model = IsolationForest(contamination=0.1, random_state=42)

    def train(self, data: np.ndarray):
        """Train the anomaly detection model"""
        if len(data) < 10:
            return False

        scaled_data = self.scaler.fit_transform(data)
        self.model.fit(scaled_data)
        self.is_trained = True

        # Save model
        os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
        joblib.dump(self.model, self.model_path)
        return True

    def detect_anomalies(self, data: np.ndarray) -> np.ndarray:
        """Detect anomalies in the data"""
        if not self.is_trained:
            return np.zeros(len(data))

        scaled_data = self.scaler.transform(data)
        return self.model.predict(scaled_data)

class AdvancedDetectionEngine:
    """Main detection engine with ML capabilities"""

    def __init__(self):
        self.rules: Dict[str, DetectionRule] = {}
        self.event_history: List[SecurityEvent] = []
        self.ip_connections = defaultdict(list)
        self.user_sessions = defaultdict(list)
        self.threat_intel = ThreatIntelligence()
        self.anomaly_detector = AnomalyDetector()
        self.load_rules()

    def load_rules(self):
        """Load detection rules"""
        default_rules = [
            DetectionRule(
                id="brute_force_login",
                name="Brute Force Login Attempts",
                description="Multiple failed login attempts from same IP",
                severity="high",
                category="authentication",
                patterns=["authentication", "failure", "login"],
                threshold=5,
                time_window=300,
                logic="AND"
            ),
            DetectionRule(
                id="malware_detection",
                name="Malware Detection",
                description="Suspicious file execution patterns",
                severity="critical",
                category="malware",
                patterns=["malware", "virus", "trojan"],
                threshold=1,
                time_window=60,
                logic="OR"
            ),
            DetectionRule(
                id="network_anomaly",
                name="Network Traffic Anomaly",
                description="Unusual network traffic patterns",
                severity="medium",
                category="network",
                patterns=["network", "traffic", "connection"],
                threshold=10,
                time_window=60,
                logic="AND",
                ml_model="network_anomaly"
            )
        ]

        for rule in default_rules:
            self.rules[rule.id] = rule

    def process_event(self, raw_event: Dict[str, Any]) -> Optional[SecurityEvent]:
        """Process a raw security event"""
        try:
            # Parse basic event information
            event = SecurityEvent(
                id=hashlib.md5(str(raw_event).encode()).hexdigest()[:16],
                timestamp=datetime.fromisoformat(raw_event.get('timestamp', datetime.now().isoformat())),
                source_ip=raw_event.get('source_ip', ''),
                destination_ip=raw_event.get('destination_ip', ''),
                source_port=raw_event.get('source_port', 0),
                destination_port=raw_event.get('destination_port', 0),
                protocol=raw_event.get('protocol', 'unknown'),
                event_type=raw_event.get('event_type', 'unknown'),
                severity=raw_event.get('severity', 'low'),
                description=raw_event.get('description', ''),
                raw_data=raw_event,
                user_agent=raw_event.get('user_agent', ''),
                username=raw_event.get('username', ''),
                hostname=raw_event.get('hostname', ''),
                process_name=raw_event.get('process_name', ''),
                file_path=raw_event.get('file_path', ''),
                network_bytes=raw_event.get('network_bytes', 0),
                duration=raw_event.get('duration', 0.0)
            )

            # Apply threat intelligence
            self._apply_threat_intelligence(event)

            # Apply detection rules
            self._apply_detection_rules(event)

            # Apply ML-based anomaly detection
            self._apply_anomaly_detection(event)

            # Update tracking data
            self._update_tracking_data(event)

            # Store event
            self.event_history.append(event)

            # Keep only recent events (last 24 hours)
            cutoff_time = datetime.now() - timedelta(hours=24)
            self.event_history = [e for e in self.event_history if e.timestamp > cutoff_time]

            return event

        except Exception as e:
            print(f"Error processing event: {e}")
            return None

    def _apply_threat_intelligence(self, event: SecurityEvent):
        """Apply threat intelligence indicators"""
        if self.threat_intel.is_malicious_ip(event.source_ip):
            event.threat_indicators.append("known_malicious_ip")
            event.severity = "critical"
            event.confidence = 0.95

        if event.user_agent and any(suspicious in event.user_agent.lower()
                                  for suspicious in self.threat_intel.suspicious_user_agents):
            event.threat_indicators.append("suspicious_user_agent")
            event.severity = "high"
            event.confidence = 0.85

    def _apply_detection_rules(self, event: SecurityEvent):
        """Apply detection rules to the event"""
        for rule in self.rules.values():
            if not rule.enabled:
                continue

            if self._matches_rule(event, rule):
                event.threat_indicators.append(rule.id)
                if rule.severity == "critical" or event.severity == "low":
                    event.severity = rule.severity
                event.mitre_technique = self._get_mitre_technique(rule.category)

    def _matches_rule(self, event: SecurityEvent, rule: DetectionRule) -> bool:
        """Check if event matches a detection rule"""
        if rule.logic == "OR":
            return any(pattern.lower() in event.description.lower() or
                      pattern.lower() in event.event_type.lower()
                      for pattern in rule.patterns)
        elif rule.logic == "AND":
            return all(pattern.lower() in event.description.lower() or
                      pattern.lower() in event.event_type.lower()
                      for pattern in rule.patterns)
        return False

    def _get_mitre_technique(self, category: str) -> str:
        """Map category to MITRE ATT&CK technique"""
        mapping = {
            "authentication": "T1110 - Brute Force",
            "malware": "T1204 - User Execution",
            "network": "T1071 - Application Layer Protocol"
        }
        return mapping.get(category, "T0000 - Unknown")

    def _apply_anomaly_detection(self, event: SecurityEvent):
        """Apply ML-based anomaly detection"""
        if not self.anomaly_detector.is_trained:
            return

        # Prepare data for anomaly detection
        features = self._extract_features(event)
        if features is not None:
            anomaly_scores = self.anomaly_detector.detect_anomalies(features.reshape(1, -1))
            event.anomaly_score = float(anomaly_scores[0])

            if event.anomaly_score < -0.5:  # Anomalous
                event.threat_indicators.append("ml_anomaly")
                event.severity = "high"
                event.confidence = 0.8

    def _extract_features(self, event: SecurityEvent) -> Optional[np.ndarray]:
        """Extract numerical features for ML analysis"""
        try:
            features = np.array([
                event.source_port,
                event.destination_port,
                event.network_bytes,
                event.duration,
                len(event.description),
                len(event.threat_indicators)
            ])
            return features
        except:
            return None

    def _update_tracking_data(self, event: SecurityEvent):
        """Update tracking data for correlation"""
        # Track IP connections
        if event.source_ip:
            self.ip_connections[event.source_ip].append(event.timestamp)

        # Track user sessions
        if event.username:
            self.user_sessions[event.username].append(event.timestamp)

        # Clean old tracking data
        cutoff_time = datetime.now() - timedelta(hours=1)
        for ip in self.ip_connections:
            self.ip_connections[ip] = [ts for ts in self.ip_connections[ip] if ts > cutoff_time]
        for user in self.user_sessions:
            self.user_sessions[user] = [ts for ts in self.user_sessions[user] if ts > cutoff_time]

    def get_recent_events(self, hours: int = 1) -> List[SecurityEvent]:
        """Get events from the last N hours"""
        cutoff_time = datetime.now() - timedelta(hours=hours)
        return [e for e in self.event_history if e.timestamp > cutoff_time]

    def get_high_severity_events(self) -> List[SecurityEvent]:
        """Get high and critical severity events"""
        return [e for e in self.event_history
                if e.severity in ['high', 'critical']]

    def get_statistics(self) -> Dict[str, Any]:
        """Get detection statistics"""
        total_events = len(self.event_history)
        high_severity = len([e for e in self.event_history if e.severity in ['high', 'critical']])
        unique_ips = len(set(e.source_ip for e in self.event_history if e.source_ip))
        unique_users = len(set(e.username for e in self.event_history if e.username))

        return {
            'total_events': total_events,
            'high_severity_events': high_severity,
            'unique_ips': unique_ips,
            'unique_users': unique_users,
            'detection_rate': high_severity / total_events if total_events > 0 else 0,
            'rules_count': len(self.rules),
            'threat_indicators': Counter(indicator for e in self.event_history for indicator in e.threat_indicators)
        }

    def export_events(self, format: str = 'json') -> str:
        """Export events in specified format"""
        if format == 'json':
            events_data = [asdict(event) for event in self.event_history]
            return json.dumps(events_data, indent=2, default=str)
        return ""

# Global detection engine instance
detection_engine = AdvancedDetectionEngine()

def process_security_event(event_data: Dict[str, Any]) -> Optional[SecurityEvent]:
    """Process a security event through the detection engine"""
    return detection_engine.process_event(event_data)

def get_detection_stats() -> Dict[str, Any]:
    """Get detection statistics"""
    return detection_engine.get_statistics()

def get_recent_security_events(hours: int = 1) -> List[Dict[str, Any]]:
    """Get recent security events"""
    events = detection_engine.get_recent_events(hours)
    return [asdict(event) for event in events]
