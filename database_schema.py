"""
Enhanced Database Schema for NLP-SIEM
Modern database design with proper normalization, indexing, and relationships
"""

from sqlalchemy import create_engine, Column, Integer, String, DateTime, Text, Float, Boolean, ForeignKey, Index, JSON
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import relationship, sessionmaker
from sqlalchemy.sql import func
from sqlalchemy.dialects.postgresql import JSONB
from datetime import datetime, timedelta
import json
from typing import Dict, List, Any, Optional
import os

Base = declarative_base()

class SecurityEvent(Base):
    """Main security events table"""
    __tablename__ = 'security_events'

    id = Column(Integer, primary_key=True, autoincrement=True)
    event_id = Column(String(32), unique=True, nullable=False, index=True)
    timestamp = Column(DateTime, nullable=False, index=True)
    source_ip = Column(String(45), nullable=False, index=True)
    destination_ip = Column(String(45), nullable=False)
    source_port = Column(Integer, default=0)
    destination_port = Column(Integer, default=0)
    protocol = Column(String(20), nullable=False)
    event_type = Column(String(100), nullable=False, index=True)
    severity = Column(String(20), nullable=False, index=True)
    description = Column(Text, nullable=False)
    raw_data = Column(JSONB)
    user_agent = Column(String(500))
    username = Column(String(100), index=True)
    hostname = Column(String(255), index=True)
    process_name = Column(String(255))
    file_path = Column(String(500))
    registry_key = Column(String(500))
    network_bytes = Column(Integer, default=0)
    duration = Column(Float, default=0.0)
    anomaly_score = Column(Float, default=0.0)
    confidence = Column(Float, default=0.0)
    mitre_technique = Column(String(100))
    created_at = Column(DateTime, default=func.now())
    updated_at = Column(DateTime, default=func.now(), onupdate=func.now())

    # Relationships
    threat_indicators = relationship("ThreatIndicator", back_populates="event")
    correlations = relationship("EventCorrelation", back_populates="event")

    # Indexes for performance
    __table_args__ = (
        Index('idx_security_events_timestamp_type', 'timestamp', 'event_type'),
        Index('idx_security_events_source_ip_timestamp', 'source_ip', 'timestamp'),
        Index('idx_security_events_severity_timestamp', 'severity', 'timestamp'),
        Index('idx_security_events_username_timestamp', 'username', 'timestamp'),
    )

class ThreatIndicator(Base):
    """Threat indicators associated with events"""
    __tablename__ = 'threat_indicators'

    id = Column(Integer, primary_key=True, autoincrement=True)
    event_id = Column(Integer, ForeignKey('security_events.id'), nullable=False, index=True)
    indicator_type = Column(String(50), nullable=False, index=True)
    indicator_value = Column(String(255), nullable=False)
    confidence = Column(Float, default=0.0)
    source = Column(String(100))
    description = Column(Text)
    created_at = Column(DateTime, default=func.now())

    # Relationships
    event = relationship("SecurityEvent", back_populates="threat_indicators")

    __table_args__ = (
        Index('idx_threat_indicators_type_value', 'indicator_type', 'indicator_value'),
    )

class EventCorrelation(Base):
    """Correlated events and incidents"""
    __tablename__ = 'event_correlations'

    id = Column(Integer, primary_key=True, autoincrement=True)
    event_id = Column(Integer, ForeignKey('security_events.id'), nullable=False, index=True)
    correlation_id = Column(String(64), nullable=False, index=True)
    correlation_type = Column(String(50), nullable=False, index=True)
    related_event_ids = Column(JSONB)
    correlation_score = Column(Float, default=0.0)
    incident_id = Column(String(64), index=True)
    status = Column(String(20), default='open', index=True)
    assigned_to = Column(String(100))
    created_at = Column(DateTime, default=func.now())
    updated_at = Column(DateTime, default=func.now(), onupdate=func.now())

    # Relationships
    event = relationship("SecurityEvent", back_populates="correlations")

    __table_args__ = (
        Index('idx_event_correlations_correlation_id', 'correlation_id'),
        Index('idx_event_correlations_incident_id', 'incident_id'),
    )

class UserSession(Base):
    """User session tracking"""
    __tablename__ = 'user_sessions'

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String(64), unique=True, nullable=False, index=True)
    username = Column(String(100), nullable=False, index=True)
    source_ip = Column(String(45), nullable=False, index=True)
    user_agent = Column(String(500))
    start_time = Column(DateTime, nullable=False, index=True)
    end_time = Column(DateTime)
    is_active = Column(Boolean, default=True, index=True)
    login_successful = Column(Boolean, default=False)
    failed_attempts = Column(Integer, default=0)
    last_activity = Column(DateTime, default=func.now())
    created_at = Column(DateTime, default=func.now())

    __table_args__ = (
        Index('idx_user_sessions_username_active', 'username', 'is_active'),
        Index('idx_user_sessions_ip_active', 'source_ip', 'is_active'),
    )

class IPIntelligence(Base):
    """IP address intelligence"""
    __tablename__ = 'ip_intelligence'

    id = Column(Integer, primary_key=True, autoincrement=True)
    ip_address = Column(String(45), unique=True, nullable=False, index=True)
    reputation_score = Column(Float, default=0.0, index=True)
    threat_level = Column(String(20), default='unknown', index=True)
    country_code = Column(String(5))
    city = Column(String(100))
    organization = Column(String(255))
    last_seen = Column(DateTime, default=func.now())
    event_count = Column(Integer, default=0)
    malicious_count = Column(Integer, default=0)
    first_seen = Column(DateTime, default=func.now())
    updated_at = Column(DateTime, default=func.now(), onupdate=func.now())

    __table_args__ = (
        Index('idx_ip_intelligence_reputation', 'reputation_score'),
        Index('idx_ip_intelligence_threat_level', 'threat_level'),
    )

class DetectionRule(Base):
    """Detection rules"""
    __tablename__ = 'detection_rules'

    id = Column(Integer, primary_key=True, autoincrement=True)
    rule_id = Column(String(64), unique=True, nullable=False, index=True)
    name = Column(String(255), nullable=False)
    description = Column(Text)
    severity = Column(String(20), nullable=False, index=True)
    category = Column(String(50), nullable=False, index=True)
    patterns = Column(JSONB)
    threshold = Column(Integer, default=1)
    time_window = Column(Integer, default=300)  # seconds
    logic = Column(String(10), default='AND')  # AND, OR, SEQUENCE
    ml_model = Column(String(255))
    false_positive_rate = Column(Float, default=0.0)
    enabled = Column(Boolean, default=True, index=True)
    created_by = Column(String(100))
    created_at = Column(DateTime, default=func.now())
    updated_at = Column(DateTime, default=func.now(), onupdate=func.now())

    __table_args__ = (
        Index('idx_detection_rules_category_enabled', 'category', 'enabled'),
        Index('idx_detection_rules_severity_enabled', 'severity', 'enabled'),
    )

class MLModel(Base):
    """ML model metadata and performance"""
    __tablename__ = 'ml_models'

    id = Column(Integer, primary_key=True, autoincrement=True)
    model_name = Column(String(255), unique=True, nullable=False, index=True)
    model_type = Column(String(50), nullable=False, index=True)
    version = Column(String(20), nullable=False)
    file_path = Column(String(500), nullable=False)
    accuracy = Column(Float, default=0.0)
    precision = Column(Float, default=0.0)
    recall = Column(Float, default=0.0)
    f1_score = Column(Float, default=0.0)
    training_date = Column(DateTime, nullable=False)
    last_used = Column(DateTime, default=func.now())
    is_active = Column(Boolean, default=True, index=True)
    parameters = Column(JSONB)
    created_at = Column(DateTime, default=func.now())

    __table_args__ = (
        Index('idx_ml_models_type_active', 'model_type', 'is_active'),
    )

class SystemMetrics(Base):
    """System performance metrics"""
    __tablename__ = 'system_metrics'

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, nullable=False, index=True)
    cpu_percent = Column(Float, default=0.0)
    memory_percent = Column(Float, default=0.0)
    disk_usage = Column(Float, default=0.0)
    network_bytes_sent = Column(Integer, default=0)
    network_bytes_recv = Column(Integer, default=0)
    active_connections = Column(Integer, default=0)
    events_per_second = Column(Float, default=0.0)
    average_response_time = Column(Float, default=0.0)
    created_at = Column(DateTime, default=func.now())

    __table_args__ = (
        Index('idx_system_metrics_timestamp', 'timestamp'),
    )

class AuditLog(Base):
    """Audit log for system changes"""
    __tablename__ = 'audit_logs'

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, nullable=False, index=True)
    user_id = Column(String(100), index=True)
    action = Column(String(100), nullable=False, index=True)
    resource_type = Column(String(50), nullable=False)
    resource_id = Column(String(100))
    old_values = Column(JSONB)
    new_values = Column(JSONB)
    ip_address = Column(String(45))
    user_agent = Column(String(500))
    session_id = Column(String(64))
    created_at = Column(DateTime, default=func.now())

    __table_args__ = (
        Index('idx_audit_logs_user_timestamp', 'user_id', 'timestamp'),
        Index('idx_audit_logs_action_timestamp', 'action', 'timestamp'),
    )

class DatabaseManager:
    """Database connection and operations manager"""

    def __init__(self, database_url: str = None):
        if database_url is None:
            database_url = os.getenv('DATABASE_URL', 'sqlite:///nlp_siem.db')

        self.engine = create_engine(database_url, echo=False, pool_size=10, max_overflow=20)
        self.SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=self.engine)

        # Create tables
        Base.metadata.create_all(bind=self.engine)

    def get_session(self):
        """Get database session"""
        return self.SessionLocal()

    def insert_security_event(self, event_data: Dict[str, Any]) -> SecurityEvent:
        """Insert a security event"""
        session = self.get_session()
        try:
            event = SecurityEvent(**event_data)
            session.add(event)
            session.commit()
            session.refresh(event)
            return event
        except Exception as e:
            session.rollback()
            raise e
        finally:
            session.close()

    def get_recent_events(self, hours: int = 1, limit: int = 1000) -> List[SecurityEvent]:
        """Get recent security events"""
        session = self.get_session()
        try:
            cutoff_time = datetime.now() - timedelta(hours=hours)
            events = session.query(SecurityEvent)\
                .filter(SecurityEvent.timestamp >= cutoff_time)\
                .order_by(SecurityEvent.timestamp.desc())\
                .limit(limit)\
                .all()
            return events
        finally:
            session.close()

    def get_events_by_severity(self, severity: str, hours: int = 24) -> List[SecurityEvent]:
        """Get events by severity level"""
        session = self.get_session()
        try:
            cutoff_time = datetime.now() - timedelta(hours=hours)
            events = session.query(SecurityEvent)\
                .filter(SecurityEvent.severity == severity)\
                .filter(SecurityEvent.timestamp >= cutoff_time)\
                .order_by(SecurityEvent.timestamp.desc())\
                .all()
            return events
        finally:
            session.close()

    def get_ip_intelligence(self, ip_address: str) -> Optional[IPIntelligence]:
        """Get IP intelligence data"""
        session = self.get_session()
        try:
            ip_intel = session.query(IPIntelligence)\
                .filter(IPIntelligence.ip_address == ip_address)\
                .first()
            return ip_intel
        finally:
            session.close()

    def update_ip_intelligence(self, ip_address: str, **kwargs):
        """Update IP intelligence data"""
        session = self.get_session()
        try:
            ip_intel = session.query(IPIntelligence)\
                .filter(IPIntelligence.ip_address == ip_address)\
                .first()

            if not ip_intel:
                ip_intel = IPIntelligence(ip_address=ip_address)
                session.add(ip_intel)

            for key, value in kwargs.items():
                if hasattr(ip_intel, key):
                    setattr(ip_intel, key, value)

            ip_intel.updated_at = datetime.now()
            session.commit()
        except Exception as e:
            session.rollback()
            raise e
        finally:
            session.close()

    def get_system_metrics(self, hours: int = 1) -> List[SystemMetrics]:
        """Get system metrics"""
        session = self.get_session()
        try:
            cutoff_time = datetime.now() - timedelta(hours=hours)
            metrics = session.query(SystemMetrics)\
                .filter(SystemMetrics.timestamp >= cutoff_time)\
                .order_by(SystemMetrics.timestamp.desc())\
                .all()
            return metrics
        finally:
            session.close()

    def insert_system_metrics(self, metrics_data: Dict[str, Any]):
        """Insert system metrics"""
        session = self.get_session()
        try:
            metrics = SystemMetrics(**metrics_data)
            session.add(metrics)
            session.commit()
        except Exception as e:
            session.rollback()
            raise e
        finally:
            session.close()

    def get_statistics(self) -> Dict[str, Any]:
        """Get database statistics"""
        session = self.get_session()
        try:
            # Total events
            total_events = session.query(func.count(SecurityEvent.id)).scalar()

            # Events by severity
            severity_counts = session.query(
                SecurityEvent.severity,
                func.count(SecurityEvent.id)
            ).group_by(SecurityEvent.severity).all()

            # Recent events (last 24 hours)
            cutoff_time = datetime.now() - timedelta(hours=24)
            recent_events = session.query(func.count(SecurityEvent.id))\
                .filter(SecurityEvent.timestamp >= cutoff_time).scalar()

            # Top source IPs
            top_ips = session.query(
                SecurityEvent.source_ip,
                func.count(SecurityEvent.id).label('count')
            ).group_by(SecurityEvent.source_ip)\
             .order_by(func.count(SecurityEvent.id).desc())\
             .limit(10).all()

            return {
                'total_events': total_events,
                'recent_events_24h': recent_events,
                'severity_breakdown': dict(severity_counts),
                'top_source_ips': dict(top_ips)
            }
        finally:
            session.close()

    def search_events(self, query: str = None, start_time: datetime = None,
                     end_time: datetime = None, severity: str = None,
                     source_ip: str = None, limit: int = 100) -> List[SecurityEvent]:
        """Search security events"""
        session = self.get_session()
        try:
            search_query = session.query(SecurityEvent)

            if query:
                search_query = search_query.filter(
                    SecurityEvent.description.contains(query) |
                    SecurityEvent.event_type.contains(query)
                )

            if start_time:
                search_query = search_query.filter(SecurityEvent.timestamp >= start_time)

            if end_time:
                search_query = search_query.filter(SecurityEvent.timestamp <= end_time)

            if severity:
                search_query = search_query.filter(SecurityEvent.severity == severity)

            if source_ip:
                search_query = search_query.filter(SecurityEvent.source_ip == source_ip)

            events = search_query.order_by(SecurityEvent.timestamp.desc()).limit(limit).all()
            return events
        finally:
            session.close()

# Global database manager
db_manager = DatabaseManager()

def get_db_manager() -> DatabaseManager:
    """Get the global database manager instance"""
    return db_manager
