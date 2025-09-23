"""
Enhanced NLP-SIEM Application
Main application with advanced detection, logging, and database integration
"""

import asyncio
import uvicorn
from fastapi import FastAPI, HTTPException, Depends, Request, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from typing import Dict, List, Any, Optional
from datetime import datetime, timedelta
import time
import os
from pathlib import Path

# Import our enhanced modules
from detection_engine import (
    process_security_event,
    get_detection_stats,
    get_recent_security_events,
    detection_engine
)
from advanced_logger import (
    get_logger,
    log_request_middleware,
    performance_monitor
)
from database_schema import (
    get_db_manager,
    SecurityEvent,
    SystemMetrics
)
from config_manager import get_config, get_config_manager

# Initialize configuration and logger
config = get_config()
logger = get_logger()
db_manager = get_db_manager()

# Create FastAPI app
app = FastAPI(
    title="NLP-SIEM API",
    description="Advanced Natural Language Processing Security Information and Event Management",
    version="2.0.0",
    docs_url="/docs" if config.api.enable_docs else None,
    redoc_url="/redoc" if config.api.enable_docs else None
)

# Security scheme
security = HTTPBearer(auto_error=False)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=config.security.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Request logging middleware
@app.middleware("http")
async def log_requests(request: Request, call_next):
    """Log all HTTP requests"""
    start_time = time.time()

    # Extract client information
    client_ip = getattr(request.client, 'host', 'unknown') if request.client else 'unknown'
    user_agent = request.headers.get('user-agent', '')

    try:
        response = await call_next(request)
        execution_time = time.time() - start_time

        # Log successful request
        logger.log_request(
            method=request.method,
            path=request.url.path,
            status_code=response.status_code,
            execution_time=execution_time,
            ip_address=client_ip,
            user_agent=user_agent
        )

        return response

    except Exception as e:
        execution_time = time.time() - start_time

        # Log failed request
        logger.error(
            f"Request failed: {request.method} {request.url.path}",
            error_details={
                'error_type': type(e).__name__,
                'error_message': str(e),
                'path': request.url.path,
                'method': request.method
            },
            ip_address=client_ip,
            user_agent=user_agent,
            execution_time=execution_time
        )
        raise

# Pydantic models
class SecurityEventRequest(BaseModel):
    """Security event request model"""
    timestamp: Optional[datetime] = Field(default_factory=datetime.now)
    source_ip: str = Field(..., description="Source IP address")
    destination_ip: str = Field(..., description="Destination IP address")
    source_port: int = Field(default=0, description="Source port")
    destination_port: int = Field(default=0, description="Destination port")
    protocol: str = Field(..., description="Network protocol")
    event_type: str = Field(..., description="Type of security event")
    severity: str = Field(default="low", description="Event severity")
    description: str = Field(..., description="Event description")
    user_agent: Optional[str] = Field(default="", description="User agent string")
    username: Optional[str] = Field(default="", description="Username")
    hostname: Optional[str] = Field(default="", description="Hostname")
    process_name: Optional[str] = Field(default="", description="Process name")
    file_path: Optional[str] = Field(default="", description="File path")
    network_bytes: int = Field(default=0, description="Network bytes transferred")
    duration: float = Field(default=0.0, description="Event duration")

class NLQueryRequest(BaseModel):
    """Natural language query request model"""
    query: str = Field(..., description="Natural language query")
    time_range_hours: int = Field(default=24, description="Time range in hours")
    limit: int = Field(default=100, description="Maximum number of results")

class NLQueryResponse(BaseModel):
    """Natural language query response model"""
    query: str
    splunk_query: str
    results: List[Dict[str, Any]]
    insights: List[str]
    execution_time: float
    total_results: int

class SystemStatsResponse(BaseModel):
    """System statistics response model"""
    total_events: int
    high_severity_events: int
    unique_ips: int
    unique_users: int
    detection_rate: float
    rules_count: int
    threat_indicators: Dict[str, int]
    timestamp: datetime

class HealthResponse(BaseModel):
    """Health check response model"""
    status: str
    timestamp: datetime
    version: str
    database_status: str
    detection_engine_status: str
    system_metrics: Dict[str, Any]

# API Routes

@app.get("/health", response_model=HealthResponse)
async def health_check():
    """Health check endpoint"""
    # Check database connection
    db_status = "healthy"
    try:
        db_manager.get_session().execute("SELECT 1").fetchone()
    except Exception as e:
        db_status = f"unhealthy: {str(e)}"
        logger.error("Database health check failed", error_details={'error': str(e)})

    # Check detection engine
    detection_status = "healthy"
    try:
        stats = get_detection_stats()
    except Exception as e:
        detection_status = f"unhealthy: {str(e)}"
        logger.error("Detection engine health check failed", error_details={'error': str(e)})

    # Get system metrics
    system_metrics = performance_monitor.get_metrics()

    return HealthResponse(
        status="healthy" if db_status == "healthy" and detection_status == "healthy" else "unhealthy",
        timestamp=datetime.now(),
        version="2.0.0",
        database_status=db_status,
        detection_engine_status=detection_status,
        system_metrics=system_metrics
    )

@app.post("/api/v1/events", response_model=Dict[str, Any])
async def create_security_event(event: SecurityEventRequest):
    """Create a new security event"""
    try:
        # Convert to dictionary for processing
        event_data = event.dict()

        # Process through detection engine
        processed_event = process_security_event(event_data)

        if processed_event:
            # Store in database
            db_manager.insert_security_event({
                'event_id': processed_event.id,
                'timestamp': processed_event.timestamp,
                'source_ip': processed_event.source_ip,
                'destination_ip': processed_event.destination_ip,
                'source_port': processed_event.source_port,
                'destination_port': processed_event.destination_port,
                'protocol': processed_event.protocol,
                'event_type': processed_event.event_type,
                'severity': processed_event.severity,
                'description': processed_event.description,
                'raw_data': event_data,
                'user_agent': processed_event.user_agent,
                'username': processed_event.username,
                'hostname': processed_event.hostname,
                'process_name': processed_event.process_name,
                'file_path': processed_event.file_path,
                'network_bytes': processed_event.network_bytes,
                'duration': processed_event.duration,
                'anomaly_score': processed_event.anomaly_score,
                'confidence': processed_event.confidence,
                'mitre_technique': processed_event.mitre_technique
            })

            # Log security event
            logger.log_security_event(
                event_type=processed_event.event_type,
                details={
                    'severity': processed_event.severity,
                    'source_ip': processed_event.source_ip,
                    'threat_indicators': processed_event.threat_indicators,
                    'anomaly_score': processed_event.anomaly_score
                },
                severity=processed_event.severity,
                ip_address=processed_event.source_ip
            )

            return {
                "status": "success",
                "event_id": processed_event.id,
                "severity": processed_event.severity,
                "threat_indicators": processed_event.threat_indicators,
                "anomaly_score": processed_event.anomaly_score
            }
        else:
            raise HTTPException(status_code=400, detail="Failed to process security event")

    except Exception as e:
        logger.error(
            "Failed to create security event",
            error_details={'error': str(e), 'event_data': event_data}
        )
        raise HTTPException(status_code=500, detail=f"Failed to create security event: {str(e)}")

@app.get("/api/v1/events", response_model=List[Dict[str, Any]])
async def get_security_events(
    hours: int = 24,
    severity: Optional[str] = None,
    source_ip: Optional[str] = None,
    limit: int = 100
):
    """Get security events with filtering"""
    try:
        # Get from database
        events = db_manager.search_events(
            start_time=datetime.now() - timedelta(hours=hours),
            severity=severity,
            source_ip=source_ip,
            limit=limit
        )

        # Convert to dictionaries
        result = []
        for event in events:
            event_dict = {
                'id': event.id,
                'event_id': event.event_id,
                'timestamp': event.timestamp,
                'source_ip': event.source_ip,
                'destination_ip': event.destination_ip,
                'protocol': event.protocol,
                'event_type': event.event_type,
                'severity': event.severity,
                'description': event.description,
                'username': event.username,
                'hostname': event.hostname,
                'anomaly_score': event.anomaly_score,
                'confidence': event.confidence
            }
            result.append(event_dict)

        return result

    except Exception as e:
        logger.error("Failed to get security events", error_details={'error': str(e)})
        raise HTTPException(status_code=500, detail=f"Failed to get security events: {str(e)}")

@app.post("/api/v1/query", response_model=NLQueryResponse)
async def natural_language_query(request: NLQueryRequest):
    """Process natural language security query"""
    start_time = time.time()

    try:
        # Process the natural language query
        # This would integrate with NLP model to convert to structured query
        processed_query = await process_nl_query(request.query)

        # Get relevant events from database
        events = db_manager.search_events(
            query=request.query,
            start_time=datetime.now() - timedelta(hours=request.time_range_hours),
            limit=request.limit
        )

        # Generate insights
        insights = await generate_insights(events, request.query)

        execution_time = time.time() - start_time

        return NLQueryResponse(
            query=request.query,
            splunk_query=processed_query.get('splunk_query', ''),
            results=[{
                'timestamp': event.timestamp,
                'source_ip': event.source_ip,
                'event_type': event.event_type,
                'severity': event.severity,
                'description': event.description
            } for event in events],
            insights=insights,
            execution_time=execution_time,
            total_results=len(events)
        )

    except Exception as e:
        execution_time = time.time() - start_time
        logger.error(
            "Failed to process natural language query",
            error_details={'error': str(e), 'query': request.query}
        )
        raise HTTPException(status_code=500, detail=f"Failed to process query: {str(e)}")

@app.get("/api/v1/stats", response_model=SystemStatsResponse)
async def get_system_stats():
    """Get system statistics"""
    try:
        # Get detection engine stats
        detection_stats = get_detection_stats()

        # Get database stats
        db_stats = db_manager.get_statistics()

        return SystemStatsResponse(
            total_events=detection_stats.get('total_events', 0),
            high_severity_events=detection_stats.get('high_severity_events', 0),
            unique_ips=detection_stats.get('unique_ips', 0),
            unique_users=detection_stats.get('unique_users', 0),
            detection_rate=detection_stats.get('detection_rate', 0.0),
            rules_count=detection_stats.get('rules_count', 0),
            threat_indicators=detection_stats.get('threat_indicators', {}),
            timestamp=datetime.now()
        )

    except Exception as e:
        logger.error("Failed to get system stats", error_details={'error': str(e)})
        raise HTTPException(status_code=500, detail=f"Failed to get system stats: {str(e)}")

@app.get("/api/v1/metrics")
async def get_metrics():
    """Get system performance metrics"""
    try:
        # Update performance metrics
        performance_monitor.update_metrics()

        # Get detection engine stats
        detection_stats = get_detection_stats()

        # Get database stats
        db_stats = db_manager.get_statistics()

        metrics = {
            'timestamp': datetime.now(),
            'performance': performance_monitor.get_metrics(),
            'detection': detection_stats,
            'database': db_stats
        }

        return metrics

    except Exception as e:
        logger.error("Failed to get metrics", error_details={'error': str(e)})
        raise HTTPException(status_code=500, detail=f"Failed to get metrics: {str(e)}")

# Background tasks

@app.on_event("startup")
async def startup_event():
    """Application startup tasks"""
    logger.info("Starting NLP-SIEM application")

    # Create necessary directories
    for directory in ['logs', 'models', 'uploads']:
        Path(directory).mkdir(exist_ok=True)

    # Start performance monitoring
    logger.info("Application started successfully")

@app.on_event("shutdown")
async def shutdown_event():
    """Application shutdown tasks"""
    logger.info("Shutting down NLP-SIEM application")

    # Shutdown logger
    await logger.shutdown()

# Helper functions

async def process_nl_query(query: str) -> Dict[str, Any]:
    """Process natural language query (placeholder for NLP integration)"""
    # This would integrate with the NLP model to parse the query
    # For now, return a basic mapping

    query_lower = query.lower()

    if "failed login" in query_lower or "login fail" in query_lower:
        return {
            'splunk_query': 'index=security sourcetype=authentication action=failure | timechart count by user',
            'type': 'authentication',
            'filters': {'event_type': 'authentication', 'result': 'failure'}
        }
    elif "malware" in query_lower or "virus" in query_lower:
        return {
            'splunk_query': 'index=security sourcetype=malware | search earliest=-1h latest=now',
            'type': 'malware',
            'filters': {'event_type': 'malware'}
        }
    elif "network" in query_lower and "anomal" in query_lower:
        return {
            'splunk_query': 'index=security sourcetype=network | search anomaly_score>0.7 | table _time, src_ip, dest_ip, bytes, protocol',
            'type': 'network',
            'filters': {'event_type': 'network', 'anomaly_score': {'$gt': 0.7}}
        }
    else:
        return {
            'splunk_query': 'index=security | stats count by sourcetype | sort -count',
            'type': 'general',
            'filters': {}
        }

async def generate_insights(events: List[SecurityEvent], query: str) -> List[str]:
    """Generate insights from events (placeholder for ML analysis)"""
    insights = []

    if not events:
        return ["No events found matching the query criteria."]

    # Basic insights
    high_severity_count = len([e for e in events if e.severity in ['high', 'critical']])
    unique_ips = len(set(e.source_ip for e in events if e.source_ip))
    unique_users = len(set(e.username for e in events if e.username))

    insights.append(f"Found {len(events)} events matching the query")
    insights.append(f"{high_severity_count} high/critical severity events detected")
    insights.append(f"Events from {unique_ips} unique IP addresses")
    insights.append(f"Events involving {unique_users} unique users")

    if high_severity_count > 0:
        insights.append("⚠️  Immediate attention required for high severity events")

    return insights

# Error handlers

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """Global exception handler"""
    logger.error(
        f"Unhandled exception: {str(exc)}",
        error_details={
            'error_type': type(exc).__name__,
            'error_message': str(exc),
            'path': request.url.path,
            'method': request.method
        }
    )

    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error"}
    )

# Main entry point

if __name__ == "__main__":
    uvicorn.run(
        "app:app",
        host=config.api.host,
        port=config.api.port,
        reload=config.api.reload,
        workers=config.api.workers,
        log_level=config.logging.level.lower()
    )
