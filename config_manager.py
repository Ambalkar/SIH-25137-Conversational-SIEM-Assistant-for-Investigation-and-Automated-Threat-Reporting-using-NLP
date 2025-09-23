"""
Configuration Management System for NLP-SIEM
Centralized configuration with validation, environment support, and hot reloading
"""

import os
import json
import yaml
from typing import Dict, Any, Optional, List
from dataclasses import dataclass, asdict
from pathlib import Path
import threading
from datetime import datetime
import logging
from cryptography.fernet import Fernet
import base64

@dataclass
class DatabaseConfig:
    """Database configuration"""
    url: str = "sqlite:///nlp_siem.db"
    pool_size: int = 10
    max_overflow: int = 20
    pool_timeout: int = 30
    pool_recycle: int = 3600

@dataclass
class SecurityConfig:
    """Security configuration"""
    secret_key: str = ""
    encryption_enabled: bool = True
    jwt_secret: str = ""
    jwt_expiration_hours: int = 24
    api_key_header: str = "X-API-Key"
    cors_origins: List[str] = None
    rate_limit_per_minute: int = 100
    session_timeout_minutes: int = 30

    def __post_init__(self):
        if self.cors_origins is None:
            self.cors_origins = ["http://localhost:3000", "http://localhost:8080"]

@dataclass
class MLConfig:
    """Machine Learning configuration"""
    model_path: str = "models"
    anomaly_detection_enabled: bool = True
    model_update_interval_hours: int = 24
    training_data_retention_days: int = 30
    min_training_samples: int = 1000
    feature_columns: List[str] = None
    contamination_rate: float = 0.1

    def __post_init__(self):
        if self.feature_columns is None:
            self.feature_columns = [
                "source_port", "destination_port", "network_bytes",
                "duration", "description_length", "threat_indicator_count"
            ]

@dataclass
class LoggingConfig:
    """Logging configuration"""
    level: str = "INFO"
    file_path: str = "logs"
    max_file_size_mb: int = 100
    backup_count: int = 5
    enable_console: bool = True
    enable_file: bool = True
    enable_syslog: bool = False
    structured_logging: bool = True
    log_security_events: bool = True

@dataclass
class APIConfig:
    """API configuration"""
    host: str = "0.0.0.0"
    port: int = 8000
    debug: bool = False
    workers: int = 4
    reload: bool = False
    api_version: str = "v1"
    enable_docs: bool = True
    request_timeout_seconds: int = 30
    max_request_size_mb: int = 10

@dataclass
class MonitoringConfig:
    """Monitoring and alerting configuration"""
    enable_prometheus: bool = True
    prometheus_port: int = 9090
    health_check_interval_seconds: int = 30
    alert_thresholds: Dict[str, Any] = None
    notification_webhook: str = ""
    enable_email_alerts: bool = False
    smtp_server: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""

    def __post_init__(self):
        if self.alert_thresholds is None:
            self.alert_thresholds = {
                "high_severity_events_per_hour": 10,
                "cpu_usage_percent": 80,
                "memory_usage_percent": 85,
                "disk_usage_percent": 90
            }

@dataclass
class NLPConfig:
    """Natural Language Processing configuration"""
    model_name: str = "microsoft/DialoGPT-medium"
    max_sequence_length: int = 512
    confidence_threshold: float = 0.7
    supported_languages: List[str] = None
    enable_spell_check: bool = True
    query_cache_size: int = 1000
    cache_ttl_seconds: int = 300

    def __post_init__(self):
        if self.supported_languages is None:
            self.supported_languages = ["en", "es", "fr", "de"]

@dataclass
class IntegrationConfig:
    """Third-party integrations configuration"""
    splunk_host: str = ""
    splunk_port: int = 8089
    splunk_token: str = ""
    elasticsearch_host: str = ""
    elasticsearch_port: int = 9200
    elasticsearch_username: str = ""
    elasticsearch_password: str = ""
    wazuh_host: str = ""
    wazuh_port: int = 55000
    wazuh_api_key: str = ""
    enable_siem_integration: bool = False

@dataclass
class Config:
    """Main configuration class"""
    database: DatabaseConfig
    security: SecurityConfig
    ml: MLConfig
    logging: LoggingConfig
    api: APIConfig
    monitoring: MonitoringConfig
    nlp: NLPConfig
    integration: IntegrationConfig

    def __init__(self):
        self.database = DatabaseConfig()
        self.security = SecurityConfig()
        self.ml = MLConfig()
        self.logging = LoggingConfig()
        self.api = APIConfig()
        self.monitoring = MonitoringConfig()
        self.nlp = NLPConfig()
        self.integration = IntegrationConfig()

class ConfigManager:
    """Configuration manager with validation and encryption"""

    def __init__(self, config_file: str = None):
        self.config_file = config_file or self._get_default_config_file()
        self.config = Config()
        self.lock = threading.Lock()
        self.last_modified = None
        self.encryption_key = None
        self._encrypted_fields = ['security.secret_key', 'security.jwt_secret', 'integration.splunk_token']

        # Set up encryption
        self._setup_encryption()

        # Load configuration
        self.load_config()

        # Start config watcher
        self._start_config_watcher()

    def _get_default_config_file(self) -> str:
        """Get default configuration file path"""
        config_paths = [
            "config.yaml",
            "config.yml",
            "nlp-siem.yaml",
            "nlp-siem.yml",
            "/etc/nlp-siem/config.yaml"
        ]

        for path in config_paths:
            if os.path.exists(path):
                return path

        return "config.yaml"

    def _setup_encryption(self):
        """Set up encryption for sensitive data"""
        try:
            # Try to get encryption key from environment
            key = os.getenv('NLP_SIEM_ENCRYPTION_KEY')
            if key:
                self.encryption_key = base64.urlsafe_b64decode(key)
            else:
                # Generate a new key
                self.encryption_key = Fernet.generate_key()
                print("Warning: Using generated encryption key. Set NLP_SIEM_ENCRYPTION_KEY for production.")

        except Exception as e:
            print(f"Warning: Could not set up encryption: {e}")
            self.encryption_key = None

    def _encrypt_value(self, value: str) -> str:
        """Encrypt a value"""
        if not self.encryption_key or not value:
            return value

        try:
            f = Fernet(self.encryption_key)
            return base64.urlsafe_b64encode(f.encrypt(value.encode())).decode()
        except Exception as e:
            print(f"Warning: Could not encrypt value: {e}")
            return value

    def _decrypt_value(self, value: str) -> str:
        """Decrypt a value"""
        if not self.encryption_key or not value:
            return value

        try:
            f = Fernet(self.encryption_key)
            return f.decrypt(base64.urlsafe_b64decode(value.encode())).decode()
        except Exception as e:
            print(f"Warning: Could not decrypt value: {e}")
            return value

    def load_config(self):
        """Load configuration from file"""
        with self.lock:
            try:
                if os.path.exists(self.config_file):
                    with open(self.config_file, 'r') as f:
                        if self.config_file.endswith('.yaml') or self.config_file.endswith('.yml'):
                            config_data = yaml.safe_load(f)
                        else:
                            config_data = json.load(f)

                    self._update_config_from_dict(config_data)
                    self.last_modified = datetime.now()
                    print(f"Configuration loaded from {self.config_file}")
                else:
                    print(f"Configuration file {self.config_file} not found. Using defaults.")
                    self.save_config()  # Save default config

            except Exception as e:
                print(f"Error loading configuration: {e}")
                print("Using default configuration.")

    def _update_config_from_dict(self, config_dict: Dict[str, Any]):
        """Update configuration from dictionary"""
        # Database config
        if 'database' in config_dict:
            for key, value in config_dict['database'].items():
                if hasattr(self.config.database, key):
                    setattr(self.config.database, key, value)

        # Security config
        if 'security' in config_dict:
            for key, value in config_dict['security'].items():
                if hasattr(self.config.security, key):
                    if key in ['secret_key', 'jwt_secret'] and isinstance(value, str):
                        # Decrypt if encrypted
                        value = self._decrypt_value(value)
                    setattr(self.config.security, key, value)

        # ML config
        if 'ml' in config_dict:
            for key, value in config_dict['ml'].items():
                if hasattr(self.config.ml, key):
                    setattr(self.config.ml, key, value)

        # Logging config
        if 'logging' in config_dict:
            for key, value in config_dict['logging'].items():
                if hasattr(self.config.logging, key):
                    setattr(self.config.logging, key, value)

        # API config
        if 'api' in config_dict:
            for key, value in config_dict['api'].items():
                if hasattr(self.config.api, key):
                    setattr(self.config.api, key, value)

        # Monitoring config
        if 'monitoring' in config_dict:
            for key, value in config_dict['monitoring'].items():
                if hasattr(self.config.monitoring, key):
                    setattr(self.config.monitoring, key, value)

        # NLP config
        if 'nlp' in config_dict:
            for key, value in config_dict['nlp'].items():
                if hasattr(self.config.nlp, key):
                    setattr(self.config.nlp, key, value)

        # Integration config
        if 'integration' in config_dict:
            for key, value in config_dict['integration'].items():
                if hasattr(self.config.integration, key):
                    if key == 'splunk_token' and isinstance(value, str):
                        # Decrypt if encrypted
                        value = self._decrypt_value(value)
                    setattr(self.config.integration, key, value)

    def save_config(self, file_path: str = None):
        """Save configuration to file"""
        with self.lock:
            save_path = file_path or self.config_file

            try:
                # Convert config to dictionary
                config_dict = {
                    'database': asdict(self.config.database),
                    'security': {},
                    'ml': asdict(self.config.ml),
                    'logging': asdict(self.config.logging),
                    'api': asdict(self.config.api),
                    'monitoring': asdict(self.config.monitoring),
                    'nlp': asdict(self.config.nlp),
                    'integration': {}
                }

                # Handle security fields
                for key, value in asdict(self.config.security).items():
                    if key in ['secret_key', 'jwt_secret'] and value:
                        config_dict['security'][key] = self._encrypt_value(value)
                    else:
                        config_dict['security'][key] = value

                # Handle integration fields
                for key, value in asdict(self.config.integration).items():
                    if key == 'splunk_token' and value:
                        config_dict['integration'][key] = self._encrypt_value(value)
                    else:
                        config_dict['integration'][key] = value

                # Create directory if it doesn't exist
                os.makedirs(os.path.dirname(save_path), exist_ok=True)

                # Save as YAML
                with open(save_path, 'w') as f:
                    yaml.dump(config_dict, f, default_flow_style=False)

                print(f"Configuration saved to {save_path}")

            except Exception as e:
                print(f"Error saving configuration: {e}")

    def get_config(self) -> Config:
        """Get current configuration"""
        with self.lock:
            return self.config

    def update_config(self, updates: Dict[str, Any]):
        """Update configuration with new values"""
        with self.lock:
            self._update_config_from_dict(updates)
            self.save_config()

    def _start_config_watcher(self):
        """Start watching for configuration file changes"""
        def watch_config():
            while True:
                try:
                    if os.path.exists(self.config_file):
                        modified = datetime.fromtimestamp(os.path.getmtime(self.config_file))
                        if modified > self.last_modified:
                            print("Configuration file changed, reloading...")
                            self.load_config()
                    threading.Event().wait(5)  # Check every 5 seconds
                except Exception as e:
                    print(f"Error watching config file: {e}")

        watcher_thread = threading.Thread(target=watch_config, daemon=True)
        watcher_thread.start()

    def validate_config(self) -> List[str]:
        """Validate configuration and return list of issues"""
        issues = []

        # Validate database config
        if not self.config.database.url:
            issues.append("Database URL is required")

        # Validate security config
        if not self.config.security.secret_key:
            issues.append("Security secret key is required")

        if not self.config.security.jwt_secret:
            issues.append("JWT secret is required")

        # Validate API config
        if self.config.api.port < 1 or self.config.api.port > 65535:
            issues.append("API port must be between 1 and 65535")

        # Validate ML config
        if self.config.ml.contamination_rate < 0 or self.config.ml.contamination_rate > 1:
            issues.append("ML contamination rate must be between 0 and 1")

        # Validate monitoring config
        if self.config.monitoring.prometheus_port < 1 or self.config.monitoring.prometheus_port > 65535:
            issues.append("Prometheus port must be between 1 and 65535")

        return issues

    def get_config_summary(self) -> Dict[str, Any]:
        """Get configuration summary for display"""
        return {
            'database': {
                'type': self.config.database.url.split('://')[0] if '://' in self.config.database.url else 'sqlite',
                'pool_size': self.config.database.pool_size
            },
            'api': {
                'host': self.config.api.host,
                'port': self.config.api.port,
                'debug': self.config.api.debug
            },
            'ml': {
                'anomaly_detection_enabled': self.config.ml.anomaly_detection_enabled,
                'model_path': self.config.ml.model_path
            },
            'logging': {
                'level': self.config.logging.level,
                'structured_logging': self.config.logging.structured_logging
            },
            'monitoring': {
                'prometheus_enabled': self.config.monitoring.enable_prometheus,
                'health_check_interval': self.config.monitoring.health_check_interval_seconds
            }
        }

# Global configuration manager
config_manager = ConfigManager()

def get_config() -> Config:
    """Get the global configuration instance"""
    return config_manager.get_config()

def get_config_manager() -> ConfigManager:
    """Get the global configuration manager instance"""
    return config_manager
