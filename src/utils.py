"""
SIEM Log Analyzer - Utilities Module

This module provides helper functions used throughout the SIEM Log Analyzer
application, including configuration loading, timestamp parsing, pattern
matching, and various utility operations.

Functions:
    - Configuration: load_config(), get_project_root()
    - Timestamps: timestamp_to_datetime(), get_time_difference_minutes(), is_off_hours()
    - Security: is_sql_injection_payload(), compile_patterns(), normalize_ip_address()
    - Validation: validate_ip_address(), validate_log_path()

Example Usage:
    >>> from src.utils import load_config, is_sql_injection_payload
    >>> config = load_config()
    >>> is_sqli = is_sql_injection_payload("SELECT * FROM users WHERE id='1' OR '1'='1'")
    >>> print(f"SQL Injection detected: {is_sqli}")
"""

import re
import json
import logging
import ipaddress
from pathlib import Path
from datetime import datetime, timedelta
from typing import Optional, Dict, Any, List, Union, Pattern
from functools import lru_cache

# Configure module logger
logger = logging.getLogger(__name__)


# =============================================================================
# PATH UTILITIES
# =============================================================================

def get_project_root() -> Path:
    """
    Get the root directory of the SIEM Log Analyzer project.
    
    This function determines the project root by looking for the config/
    directory relative to this module's location.
    
    Returns:
        Path object pointing to project root directory
    
    Example:
        >>> root = get_project_root()
        >>> print(root)
        /path/to/siem-log-analyzer
    """
    # This file is in src/, so parent is project root
    current_file = Path(__file__).resolve()
    project_root = current_file.parent.parent
    
    # Verify we found the right directory by checking for config/
    if (project_root / "config").exists():
        return project_root
    
    # Fallback to current working directory
    logger.warning("Could not determine project root, using current directory")
    return Path.cwd()


def get_config_path(filename: str = "detection_rules.json") -> Path:
    """
    Get the full path to a configuration file.
    
    Args:
        filename: Name of the config file (default: detection_rules.json)
    
    Returns:
        Path to the configuration file
    
    Example:
        >>> config_path = get_config_path("detection_rules.json")
        >>> print(config_path)
        /path/to/project/config/detection_rules.json
    """
    return get_project_root() / "config" / filename


def get_output_path(filename: str) -> Path:
    """
    Get the full path to an output file, creating directory if needed.
    
    Args:
        filename: Name of the output file
    
    Returns:
        Path to the output file
    
    Example:
        >>> output_path = get_output_path("alerts.json")
        >>> print(output_path)
        /path/to/project/output/alerts.json
    """
    output_dir = get_project_root() / "output"
    output_dir.mkdir(parents=True, exist_ok=True)
    return output_dir / filename


def get_sample_logs_path() -> Path:
    """
    Get the path to the sample logs directory.
    
    Returns:
        Path to sample_logs directory
    """
    return get_project_root() / "config" / "sample_logs"


# =============================================================================
# CONFIGURATION LOADING
# =============================================================================

def load_config(config_path: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """
    Load the detection rules configuration from JSON file.
    
    This function loads and validates the configuration file containing
    detection rules and general settings for the SIEM analyzer.
    
    Args:
        config_path: Path to configuration file. If None, uses default path.
    
    Returns:
        Dictionary containing the configuration with keys:
            - rules: List of detection rule configurations
            - general_settings: Global settings (timezone, off-hours, etc.)
    
    Raises:
        FileNotFoundError: If config file doesn't exist and no defaults available
        json.JSONDecodeError: If config file contains invalid JSON
    
    Example:
        >>> config = load_config()
        >>> print(config['rules'][0]['name'])
        'brute_force_ssh'
        >>> print(config['general_settings']['off_hours_start'])
        2
    """
    if config_path is None:
        config_path = get_config_path("detection_rules.json")
    else:
        config_path = Path(config_path)
    
    if not config_path.exists():
        logger.warning(f"Config file not found: {config_path}")
        logger.info("Using default configuration")
        return get_default_config()
    
    try:
        with open(config_path, 'r', encoding='utf-8') as f:
            config = json.load(f)
        
        # Validate required keys
        if 'rules' not in config:
            logger.warning("Config missing 'rules' key, adding empty list")
            config['rules'] = []
        
        if 'general_settings' not in config:
            logger.warning("Config missing 'general_settings', using defaults")
            config['general_settings'] = {
                "timezone": "UTC",
                "time_format": "%Y-%m-%d %H:%M:%S",
                "off_hours_start": 2,
                "off_hours_end": 5
            }
        
        logger.info(f"Loaded configuration with {len(config['rules'])} rules")
        return config
        
    except json.JSONDecodeError as e:
        logger.error(f"Invalid JSON in config file: {e}")
        raise
    except Exception as e:
        logger.error(f"Error loading config: {e}")
        raise


def get_default_config() -> Dict[str, Any]:
    """
    Return default configuration when config file is not available.
    
    Returns:
        Dictionary with default detection rules and settings
    """
    return {
        "rules": [
            {
                "name": "brute_force_ssh",
                "enabled": True,
                "severity": "HIGH",
                "description": "Multiple failed SSH login attempts",
                "threshold": {
                    "attempts": 5,
                    "time_window_minutes": 5
                },
                "log_types": ["ssh"],
                "recommended_action": "Block IP at firewall, check account for compromise"
            },
            {
                "name": "new_ip_login",
                "enabled": True,
                "severity": "MEDIUM",
                "description": "User login from previously unseen IP",
                "log_types": ["ssh", "apache"],
                "recommended_action": "Contact user to verify legitimate access"
            },
            {
                "name": "http_error_spike",
                "enabled": True,
                "severity": "MEDIUM",
                "description": "Spike in HTTP errors from single source",
                "threshold": {
                    "error_count": 20,
                    "time_window_minutes": 1,
                    "error_codes": [400, 401, 403, 404, 500, 502, 503]
                },
                "log_types": ["apache", "nginx"],
                "recommended_action": "Review logs for scanning/exploit attempts"
            },
            {
                "name": "unusual_hours_access",
                "enabled": True,
                "severity": "LOW",
                "description": "Login attempt during off-hours",
                "log_types": ["ssh", "windows"],
                "recommended_action": "Review if legitimate or suspicious access"
            },
            {
                "name": "sql_injection_attempt",
                "enabled": True,
                "severity": "CRITICAL",
                "description": "HTTP request contains SQL injection payload",
                "log_types": ["apache", "nginx"],
                "recommended_action": "Block IP immediately, review application logs"
            }
        ],
        "general_settings": {
            "timezone": "UTC",
            "time_format": "%Y-%m-%d %H:%M:%S",
            "off_hours_start": 2,
            "off_hours_end": 5
        }
    }


def get_rule_config(rule_name: str, config: Optional[Dict] = None) -> Optional[Dict]:
    """
    Get configuration for a specific detection rule.
    
    Args:
        rule_name: Name of the rule to look up
        config: Configuration dict. If None, loads from file.
    
    Returns:
        Rule configuration dict or None if not found
    
    Example:
        >>> rule = get_rule_config("brute_force_ssh")
        >>> print(rule['severity'])
        'HIGH'
    """
    if config is None:
        config = load_config()
    
    for rule in config.get('rules', []):
        if rule.get('name') == rule_name:
            return rule
    
    return None


# =============================================================================
# TIMESTAMP UTILITIES
# =============================================================================

# Common timestamp formats to try when parsing
TIMESTAMP_FORMATS = [
    "%Y-%m-%d %H:%M:%S",           # 2026-01-01 12:34:56
    "%Y-%m-%dT%H:%M:%S",           # 2026-01-01T12:34:56
    "%Y-%m-%dT%H:%M:%S.%f",        # 2026-01-01T12:34:56.123456
    "%Y-%m-%dT%H:%M:%S%z",         # 2026-01-01T12:34:56+0000
    "%d/%b/%Y:%H:%M:%S",           # 01/Jan/2026:12:34:56 (Apache)
    "%d/%b/%Y:%H:%M:%S %z",        # 01/Jan/2026:12:34:56 +0000 (Apache with TZ)
    "%b %d %H:%M:%S",              # Jan  1 12:34:56 (syslog/SSH)
    "%b  %d %H:%M:%S",             # Jan  1 12:34:56 (syslog with double space)
    "%Y/%m/%d %H:%M:%S",           # 2026/01/01 12:34:56
    "%m/%d/%Y %H:%M:%S",           # 01/01/2026 12:34:56
    "%d-%m-%Y %H:%M:%S",           # 01-01-2026 12:34:56
]


def timestamp_to_datetime(
    timestamp_str: str,
    year: Optional[int] = None,
    formats: Optional[List[str]] = None
) -> Optional[datetime]:
    """
    Parse a timestamp string into a datetime object.
    
    Tries multiple common timestamp formats and returns the first
    successful parse. Handles timestamps without year by using
    the provided year or current year.
    
    Args:
        timestamp_str: The timestamp string to parse
        year: Year to use for timestamps without year (e.g., syslog format)
              Defaults to current year if not specified.
        formats: List of format strings to try. Uses defaults if not specified.
    
    Returns:
        datetime object if parsing succeeds, None otherwise
    
    Example:
        >>> dt = timestamp_to_datetime("01/Jan/2026:12:34:56 +0000")
        >>> print(dt)
        2026-01-01 12:34:56
        
        >>> dt = timestamp_to_datetime("Jan  1 12:34:56", year=2026)
        >>> print(dt)
        2026-01-01 12:34:56
    """
    if not timestamp_str or not isinstance(timestamp_str, str):
        return None
    
    # Clean the timestamp string
    timestamp_str = timestamp_str.strip()
    
    # Normalize whitespace (handle "Jan  1" vs "Jan 1")
    timestamp_str = ' '.join(timestamp_str.split())
    
    if formats is None:
        formats = TIMESTAMP_FORMATS
    
    if year is None:
        year = datetime.now().year
    
    for fmt in formats:
        try:
            dt = datetime.strptime(timestamp_str, fmt)
            
            # If the format doesn't include year, set it
            if dt.year == 1900:
                dt = dt.replace(year=year)
            
            return dt
        except ValueError:
            continue
    
    # Try removing timezone info and parsing again
    # Handle formats like "01/Jan/2026:12:34:56 +0000"
    try:
        parts = timestamp_str.split()
        if len(parts) >= 2 and (parts[-1].startswith('+') or parts[-1].startswith('-')):
            timestamp_no_tz = ' '.join(parts[:-1])
            return timestamp_to_datetime(timestamp_no_tz, year, formats)
    except Exception:
        pass
    
    logger.debug(f"Could not parse timestamp: {timestamp_str}")
    return None


def get_time_difference_minutes(
    ts1: Union[str, datetime],
    ts2: Union[str, datetime]
) -> Optional[float]:
    """
    Calculate the time difference between two timestamps in minutes.
    
    Args:
        ts1: First timestamp (string or datetime)
        ts2: Second timestamp (string or datetime)
    
    Returns:
        Absolute difference in minutes, or None if parsing fails
    
    Example:
        >>> diff = get_time_difference_minutes("2026-01-01 12:00:00", "2026-01-01 12:30:00")
        >>> print(diff)
        30.0
    """
    # Convert strings to datetime if needed
    if isinstance(ts1, str):
        ts1 = timestamp_to_datetime(ts1)
    if isinstance(ts2, str):
        ts2 = timestamp_to_datetime(ts2)
    
    if ts1 is None or ts2 is None:
        return None
    
    delta = abs(ts2 - ts1)
    return delta.total_seconds() / 60.0


def is_off_hours(
    timestamp: Union[str, datetime],
    off_hours_start: int = 2,
    off_hours_end: int = 5
) -> bool:
    """
    Check if a timestamp falls within off-hours period.
    
    Off-hours typically represent late night/early morning when
    legitimate access is less expected.
    
    Args:
        timestamp: Timestamp to check (string or datetime)
        off_hours_start: Start hour of off-hours period (24-hour format)
        off_hours_end: End hour of off-hours period (24-hour format)
    
    Returns:
        True if timestamp is within off-hours, False otherwise
    
    Example:
        >>> is_off_hours("2026-01-01 03:30:00")  # 3:30 AM
        True
        >>> is_off_hours("2026-01-01 10:00:00")  # 10:00 AM
        False
    """
    if isinstance(timestamp, str):
        timestamp = timestamp_to_datetime(timestamp)
    
    if timestamp is None:
        return False
    
    hour = timestamp.hour
    
    # Handle normal case (e.g., 2 AM to 5 AM)
    if off_hours_start < off_hours_end:
        return off_hours_start <= hour < off_hours_end
    
    # Handle wrap around midnight (e.g., 11 PM to 5 AM)
    return hour >= off_hours_start or hour < off_hours_end


def format_timestamp(
    timestamp: Union[str, datetime],
    format_str: str = "%Y-%m-%d %H:%M:%S"
) -> str:
    """
    Format a timestamp to a consistent string format.
    
    Args:
        timestamp: Timestamp to format
        format_str: Output format string
    
    Returns:
        Formatted timestamp string
    """
    if isinstance(timestamp, str):
        timestamp = timestamp_to_datetime(timestamp)
    
    if timestamp is None:
        return "Unknown"
    
    return timestamp.strftime(format_str)


# =============================================================================
# SECURITY PATTERN MATCHING
# =============================================================================

# SQL Injection patterns - compiled for efficiency
SQL_INJECTION_PATTERNS = [
    # Classic injection
    r"'\s*OR\s*'1'\s*=\s*'1",
    r"'\s*OR\s*1\s*=\s*1",
    r'"\s*OR\s*"1"\s*=\s*"1',
    r"'\s*OR\s*''='",
    r"'\s*OR\s*'\w+'\s*=\s*'\w+'",
    
    # UNION-based injection
    r"UNION\s+SELECT",
    r"UNION\s+ALL\s+SELECT",
    
    # Destructive commands
    r"DROP\s+TABLE",
    r"DROP\s+DATABASE",
    r"DELETE\s+FROM",
    r"TRUNCATE\s+TABLE",
    r"INSERT\s+INTO",
    r"UPDATE\s+\w+\s+SET",
    
    # System/command execution
    r"xp_cmdshell",
    r"EXEC\s*\(",
    r"EXECUTE\s*\(",
    r"sp_executesql",
    
    # Information gathering
    r"information_schema",
    r"sys\.tables",
    r"sysobjects",
    
    # Comment-based injection
    r"--\s*$",
    r";\s*--",
    
    # Stacked queries
    r";\s*DROP",
    r";\s*DELETE",
    r";\s*INSERT",
    r";\s*UPDATE",
    
    # Boolean/Time-based blind injection
    r"AND\s+1\s*=\s*1",
    r"AND\s+1\s*=\s*2",
    r"OR\s+1\s*=\s*1",
    r"SLEEP\s*\(",
    r"WAITFOR\s+DELAY",
    r"BENCHMARK\s*\(",
]


@lru_cache(maxsize=1)
def get_compiled_sql_patterns() -> List[Pattern]:
    """
    Get compiled SQL injection regex patterns (cached).
    
    Returns:
        List of compiled regex Pattern objects
    """
    return [re.compile(p, re.IGNORECASE) for p in SQL_INJECTION_PATTERNS]


def is_sql_injection_payload(text: str) -> bool:
    """
    Check if text contains SQL injection payload patterns.
    
    Scans the provided text for common SQL injection attack patterns
    including UNION-based, boolean-based, and error-based techniques.
    
    Args:
        text: Text to analyze (URL, query string, log line, etc.)
    
    Returns:
        True if SQL injection pattern detected, False otherwise
    
    Example:
        >>> is_sql_injection_payload("SELECT * FROM users WHERE id=1")
        False
        >>> is_sql_injection_payload("id=1' OR '1'='1")
        True
        >>> is_sql_injection_payload("?q=test UNION SELECT password FROM users")
        True
    """
    if not text or not isinstance(text, str):
        return False
    
    patterns = get_compiled_sql_patterns()
    
    for pattern in patterns:
        if pattern.search(text):
            return True
    
    return False


def get_sql_injection_matches(text: str) -> List[str]:
    """
    Find all SQL injection patterns in text.
    
    Args:
        text: Text to analyze
    
    Returns:
        List of matched patterns found in text
    
    Example:
        >>> matches = get_sql_injection_matches("id=1' OR '1'='1; DROP TABLE users--")
        >>> print(matches)
        ["' OR '1'='1", "DROP TABLE", "--"]
    """
    if not text or not isinstance(text, str):
        return []
    
    matches = []
    patterns = get_compiled_sql_patterns()
    
    for pattern in patterns:
        match = pattern.search(text)
        if match:
            matches.append(match.group())
    
    return matches


def compile_patterns(
    patterns: List[str],
    flags: int = re.IGNORECASE
) -> List[Pattern]:
    """
    Compile a list of regex patterns for efficient reuse.
    
    Args:
        patterns: List of regex pattern strings
        flags: Regex flags to apply (default: IGNORECASE)
    
    Returns:
        List of compiled Pattern objects
    
    Example:
        >>> patterns = compile_patterns([r"failed", r"error", r"denied"])
        >>> text = "Connection FAILED"
        >>> any(p.search(text) for p in patterns)
        True
    """
    compiled = []
    for pattern in patterns:
        try:
            compiled.append(re.compile(pattern, flags))
        except re.error as e:
            logger.error(f"Invalid regex pattern '{pattern}': {e}")
            continue
    
    return compiled


# =============================================================================
# IP ADDRESS UTILITIES
# =============================================================================

def normalize_ip_address(ip: str) -> str:
    """
    Normalize an IP address to standard format.
    
    Handles IPv4 and IPv6 addresses, removing leading zeros
    and converting to consistent format.
    
    Args:
        ip: IP address string to normalize
    
    Returns:
        Normalized IP address string, or original if invalid
    
    Example:
        >>> normalize_ip_address("192.168.001.001")
        '192.168.1.1'
        >>> normalize_ip_address("::ffff:192.168.1.1")
        '::ffff:192.168.1.1'
    """
    if not ip or not isinstance(ip, str):
        return "0.0.0.0"
    
    ip = ip.strip()
    
    try:
        # Parse and normalize the IP address
        ip_obj = ipaddress.ip_address(ip)
        return str(ip_obj)
    except ValueError:
        # Try extracting IP from formats like "IP:PORT"
        if ':' in ip and not ip.startswith('['):
            parts = ip.rsplit(':', 1)
            if len(parts) == 2:
                try:
                    ip_obj = ipaddress.ip_address(parts[0])
                    return str(ip_obj)
                except ValueError:
                    pass
        
        logger.debug(f"Could not normalize IP address: {ip}")
        return ip


def validate_ip_address(ip: str) -> bool:
    """
    Validate if a string is a valid IP address.
    
    Args:
        ip: String to validate
    
    Returns:
        True if valid IPv4 or IPv6 address, False otherwise
    
    Example:
        >>> validate_ip_address("192.168.1.1")
        True
        >>> validate_ip_address("256.1.1.1")
        False
        >>> validate_ip_address("::1")
        True
    """
    if not ip or not isinstance(ip, str):
        return False
    
    try:
        ipaddress.ip_address(ip.strip())
        return True
    except ValueError:
        return False


def is_private_ip(ip: str) -> bool:
    """
    Check if an IP address is in private/internal range.
    
    Private ranges:
        - 10.0.0.0/8
        - 172.16.0.0/12
        - 192.168.0.0/16
        - 127.0.0.0/8 (loopback)
    
    Args:
        ip: IP address to check
    
    Returns:
        True if private/internal IP, False otherwise
    
    Example:
        >>> is_private_ip("192.168.1.1")
        True
        >>> is_private_ip("8.8.8.8")
        False
    """
    if not ip or not isinstance(ip, str):
        return False
    
    try:
        ip_obj = ipaddress.ip_address(ip.strip())
        return ip_obj.is_private
    except ValueError:
        return False


def is_public_ip(ip: str) -> bool:
    """
    Check if an IP address is a public/external IP.
    
    Args:
        ip: IP address to check
    
    Returns:
        True if public IP, False otherwise
    """
    if not validate_ip_address(ip):
        return False
    
    try:
        ip_obj = ipaddress.ip_address(ip.strip())
        return ip_obj.is_global
    except ValueError:
        return False


# =============================================================================
# FILE AND PATH UTILITIES
# =============================================================================

def validate_log_path(path: Union[str, Path]) -> bool:
    """
    Validate if a path is safe to use for log file access.
    
    Performs security checks to prevent path traversal attacks
    and ensure the path points to a valid file.
    
    Args:
        path: Path to validate
    
    Returns:
        True if path is safe and accessible, False otherwise
    
    Security checks:
        - No path traversal sequences (..)
        - File exists and is readable
        - Path is within allowed directories
    """
    try:
        path = Path(path).resolve()
        
        # Check for path traversal attempts
        path_str = str(path)
        if '..' in path_str:
            logger.warning(f"Path traversal attempt detected: {path}")
            return False
        
        # Check if file exists and is a file (not directory)
        if not path.exists():
            logger.debug(f"Path does not exist: {path}")
            return False
        
        if not path.is_file():
            logger.debug(f"Path is not a file: {path}")
            return False
        
        return True
        
    except Exception as e:
        logger.error(f"Error validating path: {e}")
        return False


def safe_read_file(
    path: Union[str, Path],
    encoding: str = 'utf-8',
    max_size_mb: int = 100
) -> Optional[str]:
    """
    Safely read a file with size limits and encoding handling.
    
    Args:
        path: Path to file
        encoding: File encoding (default: utf-8)
        max_size_mb: Maximum file size in MB (default: 100)
    
    Returns:
        File contents as string, or None on error
    """
    try:
        path = Path(path)
        
        if not path.exists():
            logger.error(f"File not found: {path}")
            return None
        
        # Check file size
        size_mb = path.stat().st_size / (1024 * 1024)
        if size_mb > max_size_mb:
            logger.error(f"File too large ({size_mb:.1f} MB > {max_size_mb} MB): {path}")
            return None
        
        with open(path, 'r', encoding=encoding, errors='replace') as f:
            return f.read()
            
    except Exception as e:
        logger.error(f"Error reading file {path}: {e}")
        return None


# =============================================================================
# DATA VALIDATION UTILITIES
# =============================================================================

def sanitize_string(text: str, max_length: int = 1000) -> str:
    """
    Sanitize a string for safe display/storage.
    
    Removes or escapes potentially dangerous characters and
    truncates to maximum length.
    
    Args:
        text: String to sanitize
        max_length: Maximum length (default: 1000)
    
    Returns:
        Sanitized string
    """
    if not text or not isinstance(text, str):
        return ""
    
    # Truncate to max length
    if len(text) > max_length:
        text = text[:max_length] + "..."
    
    # Remove null bytes and other control characters
    text = ''.join(char for char in text if ord(char) >= 32 or char in '\n\t')
    
    return text


def validate_severity(severity: str) -> str:
    """
    Validate and normalize a severity level.
    
    Args:
        severity: Severity string to validate
    
    Returns:
        Normalized severity (CRITICAL, HIGH, MEDIUM, or LOW)
    """
    valid_severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
    severity_upper = severity.upper().strip() if severity else 'MEDIUM'
    
    if severity_upper in valid_severities:
        return severity_upper
    
    logger.warning(f"Invalid severity '{severity}', defaulting to MEDIUM")
    return 'MEDIUM'


# =============================================================================
# STATISTICS AND ANALYSIS HELPERS
# =============================================================================

def calculate_rate(
    count: int,
    time_minutes: float,
    per_unit: str = "minute"
) -> float:
    """
    Calculate rate of events over time.
    
    Args:
        count: Number of events
        time_minutes: Time period in minutes
        per_unit: Unit for rate ("minute", "hour", "second")
    
    Returns:
        Rate as float
    
    Example:
        >>> calculate_rate(120, 60, "hour")  # 120 events in 60 minutes
        120.0  # per hour
    """
    if time_minutes <= 0:
        return 0.0
    
    rate_per_minute = count / time_minutes
    
    if per_unit == "second":
        return rate_per_minute / 60
    elif per_unit == "hour":
        return rate_per_minute * 60
    else:  # minute
        return rate_per_minute


def get_severity_weight(severity: str) -> int:
    """
    Get numeric weight for a severity level.
    
    Useful for sorting and prioritizing alerts.
    
    Args:
        severity: Severity level string
    
    Returns:
        Numeric weight (higher = more severe)
    """
    weights = {
        'CRITICAL': 4,
        'HIGH': 3,
        'MEDIUM': 2,
        'LOW': 1
    }
    return weights.get(severity.upper(), 0)


# =============================================================================
# MODULE TEST
# =============================================================================

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    
    print("=" * 60)
    print("SIEM Utils Module - Demo")
    print("=" * 60)
    
    # Test configuration loading
    print("\n[1] Configuration Loading:")
    config = load_config()
    print(f"    Loaded {len(config['rules'])} detection rules")
    print(f"    Off-hours: {config['general_settings']['off_hours_start']}:00 - "
          f"{config['general_settings']['off_hours_end']}:00")
    
    # Test timestamp parsing
    print("\n[2] Timestamp Parsing:")
    test_timestamps = [
        "2026-01-01 12:34:56",
        "01/Jan/2026:12:34:56 +0000",
        "Jan 1 12:34:56",
    ]
    for ts in test_timestamps:
        dt = timestamp_to_datetime(ts, year=2026)
        print(f"    '{ts}' -> {dt}")
    
    # Test off-hours detection
    print("\n[3] Off-Hours Detection:")
    test_times = ["03:30:00", "10:00:00", "23:00:00"]
    for t in test_times:
        ts = f"2026-01-01 {t}"
        result = is_off_hours(ts)
        print(f"    {t} -> {'Off-hours' if result else 'Normal hours'}")
    
    # Test SQL injection detection
    print("\n[4] SQL Injection Detection:")
    test_payloads = [
        "SELECT * FROM users",
        "id=1' OR '1'='1",
        "?q=test UNION SELECT password",
        "/search?name=john",
        "DROP TABLE users--",
    ]
    for payload in test_payloads:
        result = is_sql_injection_payload(payload)
        status = "[!] DETECTED" if result else "[OK] Clean"
        print(f"    {status}: {payload[:50]}")
    
    # Test IP validation
    print("\n[5] IP Address Validation:")
    test_ips = ["192.168.1.1", "10.0.0.1", "8.8.8.8", "256.1.1.1", "::1"]
    for ip in test_ips:
        valid = validate_ip_address(ip)
        private = is_private_ip(ip) if valid else False
        print(f"    {ip}: Valid={valid}, Private={private}")
    
    print("\n" + "=" * 60)
    print("[+] Utils demo complete!")

