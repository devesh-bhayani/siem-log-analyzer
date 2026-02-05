"""
SIEM Log Analyzer - Log Parser Module

This module provides functions to parse various log formats commonly used
in security operations, including Apache/Nginx web server logs and SSH
authentication logs.

Supported Formats:
    - Apache/Nginx Common Log Format (CLF)
    - Apache/Nginx Combined Log Format
    - SSH authentication logs (/var/log/auth.log format)

Example Usage:
    >>> from src.log_parser import parse_apache_logs, parse_ssh_logs
    >>> apache_df = parse_apache_logs("logs/apache.log")
    >>> ssh_df = parse_ssh_logs("logs/auth.log")
"""

import re
import logging
from pathlib import Path
from datetime import datetime
from typing import Optional, Union

import pandas as pd

# Configure module logger
logger = logging.getLogger(__name__)


# =============================================================================
# REGEX PATTERNS FOR LOG PARSING
# =============================================================================

# Apache/Nginx Combined Log Format Pattern
# Format: IP - USER [TIMESTAMP] "METHOD PATH PROTOCOL" STATUS SIZE "REFERER" "USER_AGENT"
APACHE_COMBINED_PATTERN = re.compile(
    r'^(?P<source_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+'  # IP address
    r'-\s+'                                                     # Literal dash
    r'(?P<user>\S+)\s+'                                         # User (or -)
    r'\[(?P<timestamp>[^\]]+)\]\s+'                             # Timestamp in brackets
    r'"(?P<method>\w+)\s+(?P<resource>\S+)\s+[^"]+"\s+'         # Request line
    r'(?P<status>\d{3})\s+'                                     # HTTP status code
    r'(?P<size>\d+|-)'                                          # Response size
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'   # Optional referer & UA
)

# Apache/Nginx Common Log Format Pattern (without referer/user-agent)
APACHE_COMMON_PATTERN = re.compile(
    r'^(?P<source_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+'
    r'-\s+'
    r'(?P<user>\S+)\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>\w+)\s+(?P<resource>\S+)\s+[^"]+"\s+'
    r'(?P<status>\d{3})\s+'
    r'(?P<size>\d+|-)'
)

# SSH Authentication Log Patterns
# Successful login: sshd[PID]: Accepted password for USER from IP port PORT ssh2
SSH_ACCEPTED_PATTERN = re.compile(
    r'^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'  # Timestamp
    r'(?P<hostname>\S+)\s+'                                     # Hostname
    r'sshd\[(?P<pid>\d+)\]:\s+'                                 # sshd process
    r'Accepted\s+(?P<auth_method>\S+)\s+'                       # Auth method
    r'for\s+(?P<user>\S+)\s+'                                   # Username
    r'from\s+(?P<source_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+'  # IP
    r'port\s+(?P<port>\d+)'                                     # Port
)

# Failed login: sshd[PID]: Failed password for USER from IP port PORT ssh2
SSH_FAILED_PATTERN = re.compile(
    r'^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'(?P<hostname>\S+)\s+'
    r'sshd\[(?P<pid>\d+)\]:\s+'
    r'Failed\s+(?P<auth_method>\S+)\s+'
    r'for\s+(?:invalid\s+user\s+)?(?P<user>\S+)\s+'             # Handle "invalid user"
    r'from\s+(?P<source_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+'
    r'port\s+(?P<port>\d+)'
)

# Invalid user attempt: sshd[PID]: Invalid user USER from IP port PORT
SSH_INVALID_USER_PATTERN = re.compile(
    r'^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'(?P<hostname>\S+)\s+'
    r'sshd\[(?P<pid>\d+)\]:\s+'
    r'Invalid\s+user\s+(?P<user>\S+)\s+'
    r'from\s+(?P<source_ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
)


# =============================================================================
# HELPER FUNCTIONS
# =============================================================================

def _parse_apache_timestamp(timestamp_str: str) -> Optional[datetime]:
    """
    Parse Apache/Nginx log timestamp to datetime object.
    
    Args:
        timestamp_str: Timestamp string in format "01/Jan/2026:12:34:56 +0000"
    
    Returns:
        datetime object or None if parsing fails
    
    Example:
        >>> _parse_apache_timestamp("01/Jan/2026:12:34:56 +0000")
        datetime(2026, 1, 1, 12, 34, 56)
    """
    try:
        # Remove timezone for simpler parsing
        timestamp_clean = timestamp_str.split()[0] if ' ' in timestamp_str else timestamp_str
        return datetime.strptime(timestamp_clean, "%d/%b/%Y:%H:%M:%S")
    except ValueError as e:
        logger.warning(f"Failed to parse Apache timestamp '{timestamp_str}': {e}")
        return None


def _parse_ssh_timestamp(timestamp_str: str, year: int = None) -> Optional[datetime]:
    """
    Parse SSH log timestamp to datetime object.
    
    SSH logs typically don't include the year, so we assume current year.
    
    Args:
        timestamp_str: Timestamp string in format "Jan  1 12:34:56"
        year: Year to use (defaults to current year)
    
    Returns:
        datetime object or None if parsing fails
    
    Example:
        >>> _parse_ssh_timestamp("Jan  1 12:34:56", 2026)
        datetime(2026, 1, 1, 12, 34, 56)
    """
    if year is None:
        year = datetime.now().year
    
    try:
        # Normalize whitespace (SSH logs may have variable spacing)
        timestamp_normalized = ' '.join(timestamp_str.split())
        dt = datetime.strptime(timestamp_normalized, "%b %d %H:%M:%S")
        return dt.replace(year=year)
    except ValueError as e:
        logger.warning(f"Failed to parse SSH timestamp '{timestamp_str}': {e}")
        return None


# =============================================================================
# MAIN PARSING FUNCTIONS
# =============================================================================

def parse_apache_logs(file_path: Union[str, Path]) -> pd.DataFrame:
    """
    Parse Apache/Nginx access log file into a structured DataFrame.
    
    Supports both Common Log Format (CLF) and Combined Log Format.
    Each log entry is parsed to extract key security-relevant fields.
    
    Args:
        file_path: Path to the Apache/Nginx log file
    
    Returns:
        pd.DataFrame with columns:
            - timestamp: Parsed datetime object
            - log_type: Always "apache" for this parser
            - source_ip: Client IP address
            - user: Authenticated user (or "-")
            - action: HTTP method (GET, POST, etc.)
            - result: HTTP status code
            - resource: Requested URL/path
            - raw_log: Original log line
    
    Raises:
        FileNotFoundError: If the log file doesn't exist
        PermissionError: If the file cannot be read
    
    Example:
        >>> df = parse_apache_logs("logs/access.log")
        >>> print(df.head())
    """
    file_path = Path(file_path)
    
    # Validate file exists
    if not file_path.exists():
        raise FileNotFoundError(f"Log file not found: {file_path}")
    
    logger.info(f"Parsing Apache logs from: {file_path}")
    
    # Storage for parsed records
    records = []
    parse_errors = 0
    
    try:
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            for line_num, line in enumerate(f, start=1):
                line = line.strip()
                
                # Skip empty lines
                if not line:
                    continue
                
                # Try Combined format first (more common), then Common format
                match = APACHE_COMBINED_PATTERN.match(line)
                if not match:
                    match = APACHE_COMMON_PATTERN.match(line)
                
                if match:
                    data = match.groupdict()
                    
                    # Parse timestamp
                    timestamp = _parse_apache_timestamp(data['timestamp'])
                    
                    # Build record
                    record = {
                        'timestamp': timestamp,
                        'timestamp_str': data['timestamp'],
                        'log_type': 'apache',
                        'source_ip': data['source_ip'],
                        'user': data['user'] if data['user'] != '-' else None,
                        'action': data['method'],
                        'result': int(data['status']),
                        'resource': data['resource'],
                        'size': int(data['size']) if data['size'] != '-' else 0,
                        'raw_log': line
                    }
                    
                    # Add optional fields if present
                    if 'referer' in data and data['referer']:
                        record['referer'] = data['referer']
                    if 'user_agent' in data and data['user_agent']:
                        record['user_agent'] = data['user_agent']
                    
                    records.append(record)
                else:
                    parse_errors += 1
                    logger.debug(f"Line {line_num}: Failed to parse: {line[:100]}...")
    
    except PermissionError:
        raise PermissionError(f"Permission denied reading file: {file_path}")
    except Exception as e:
        logger.error(f"Error reading log file: {e}")
        raise
    
    # Create DataFrame
    df = pd.DataFrame(records)
    
    # Log parsing summary
    total_lines = len(records) + parse_errors
    success_rate = (len(records) / total_lines * 100) if total_lines > 0 else 0
    logger.info(f"Parsed {len(records)}/{total_lines} lines ({success_rate:.1f}% success)")
    
    if parse_errors > 0:
        logger.warning(f"Failed to parse {parse_errors} lines")
    
    return df


def parse_ssh_logs(file_path: Union[str, Path], year: int = None) -> pd.DataFrame:
    """
    Parse SSH authentication log file into a structured DataFrame.
    
    Parses sshd log entries to extract authentication events including
    successful logins, failed attempts, and invalid user attempts.
    
    Args:
        file_path: Path to the SSH log file (e.g., /var/log/auth.log)
        year: Year to use for timestamps (SSH logs don't include year)
              Defaults to current year if not specified.
    
    Returns:
        pd.DataFrame with columns:
            - timestamp: Parsed datetime object
            - log_type: Always "ssh" for this parser
            - source_ip: Client IP address
            - user: Username attempted
            - action: Action type (Accepted/Failed password, Invalid user)
            - result: "SUCCESS" or "FAILURE"
            - resource: SSH port used
            - raw_log: Original log line
    
    Raises:
        FileNotFoundError: If the log file doesn't exist
        PermissionError: If the file cannot be read
    
    Example:
        >>> df = parse_ssh_logs("logs/auth.log")
        >>> failed_attempts = df[df['result'] == 'FAILURE']
    """
    file_path = Path(file_path)
    
    # Validate file exists
    if not file_path.exists():
        raise FileNotFoundError(f"Log file not found: {file_path}")
    
    if year is None:
        year = datetime.now().year
    
    logger.info(f"Parsing SSH logs from: {file_path}")
    
    # Storage for parsed records
    records = []
    parse_errors = 0
    ssh_lines = 0
    
    try:
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            for line_num, line in enumerate(f, start=1):
                line = line.strip()
                
                # Skip empty lines or non-sshd lines
                if not line or 'sshd[' not in line:
                    continue
                
                ssh_lines += 1
                record = None
                
                # Try to match accepted password pattern
                match = SSH_ACCEPTED_PATTERN.match(line)
                if match:
                    data = match.groupdict()
                    timestamp = _parse_ssh_timestamp(data['timestamp'], year)
                    record = {
                        'timestamp': timestamp,
                        'timestamp_str': data['timestamp'],
                        'log_type': 'ssh',
                        'source_ip': data['source_ip'],
                        'user': data['user'],
                        'action': f"Accepted {data['auth_method']}",
                        'result': 'SUCCESS',
                        'resource': f"port:{data['port']}",
                        'hostname': data['hostname'],
                        'raw_log': line
                    }
                
                # Try to match failed password pattern
                if not record:
                    match = SSH_FAILED_PATTERN.match(line)
                    if match:
                        data = match.groupdict()
                        timestamp = _parse_ssh_timestamp(data['timestamp'], year)
                        record = {
                            'timestamp': timestamp,
                            'timestamp_str': data['timestamp'],
                            'log_type': 'ssh',
                            'source_ip': data['source_ip'],
                            'user': data['user'],
                            'action': f"Failed {data['auth_method']}",
                            'result': 'FAILURE',
                            'resource': f"port:{data['port']}",
                            'hostname': data['hostname'],
                            'raw_log': line
                        }
                
                # Try to match invalid user pattern
                if not record:
                    match = SSH_INVALID_USER_PATTERN.match(line)
                    if match:
                        data = match.groupdict()
                        timestamp = _parse_ssh_timestamp(data['timestamp'], year)
                        record = {
                            'timestamp': timestamp,
                            'timestamp_str': data['timestamp'],
                            'log_type': 'ssh',
                            'source_ip': data['source_ip'],
                            'user': data['user'],
                            'action': 'Invalid user',
                            'result': 'FAILURE',
                            'resource': 'ssh',
                            'hostname': data['hostname'],
                            'raw_log': line
                        }
                
                if record:
                    records.append(record)
                else:
                    parse_errors += 1
                    logger.debug(f"Line {line_num}: Unrecognized SSH log format: {line[:80]}...")
    
    except PermissionError:
        raise PermissionError(f"Permission denied reading file: {file_path}")
    except Exception as e:
        logger.error(f"Error reading log file: {e}")
        raise
    
    # Create DataFrame
    df = pd.DataFrame(records)
    
    # Log parsing summary
    success_rate = (len(records) / ssh_lines * 100) if ssh_lines > 0 else 0
    logger.info(f"Parsed {len(records)}/{ssh_lines} SSH lines ({success_rate:.1f}% success)")
    
    if parse_errors > 0:
        logger.warning(f"Failed to parse {parse_errors} SSH lines")
    
    return df


def parse_windows_logs(file_path: Union[str, Path]) -> pd.DataFrame:
    """
    Parse Windows Event log CSV export into a structured DataFrame.
    
    Windows Event logs exported to CSV typically contain columns like:
    Date, Time, Source, Event ID, Task Category, Level, User, Computer, Description
    
    Args:
        file_path: Path to the Windows Event log CSV file
    
    Returns:
        pd.DataFrame with normalized columns matching other log parsers
    
    Note:
        This function expects a CSV export from Windows Event Viewer.
        The exact column names may vary based on Windows version and export settings.
    """
    file_path = Path(file_path)
    
    if not file_path.exists():
        raise FileNotFoundError(f"Log file not found: {file_path}")
    
    logger.info(f"Parsing Windows Event logs from: {file_path}")
    
    try:
        # Read CSV with flexible parsing
        df = pd.read_csv(file_path, encoding='utf-8')
        
        # Normalize column names to lowercase
        df.columns = df.columns.str.lower().str.strip()
        
        # Map common Windows Event log columns to our standard format
        records = []
        for _, row in df.iterrows():
            # Try to find timestamp columns
            timestamp = None
            if 'date' in df.columns and 'time' in df.columns:
                try:
                    timestamp = pd.to_datetime(f"{row['date']} {row['time']}")
                except:
                    pass
            elif 'datetime' in df.columns:
                timestamp = pd.to_datetime(row['datetime'], errors='coerce')
            
            record = {
                'timestamp': timestamp,
                'log_type': 'windows',
                'source_ip': row.get('computer', row.get('source', 'unknown')),
                'user': row.get('user', None),
                'action': str(row.get('event id', row.get('eventid', 'unknown'))),
                'result': row.get('level', row.get('type', 'INFO')),
                'resource': row.get('task category', row.get('category', 'unknown')),
                'raw_log': str(row.to_dict())
            }
            records.append(record)
        
        result_df = pd.DataFrame(records)
        logger.info(f"Parsed {len(result_df)} Windows Event log entries")
        return result_df
        
    except Exception as e:
        logger.error(f"Error parsing Windows Event logs: {e}")
        raise


def normalize_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """
    Normalize and clean a parsed log DataFrame for consistent analysis.
    
    This function ensures all log DataFrames have consistent column types,
    handles missing values, and prepares data for anomaly detection.
    
    Operations performed:
        - Ensure required columns exist
        - Convert timestamps to datetime
        - Fill missing values with appropriate defaults
        - Sort by timestamp
        - Add derived columns (hour, day_of_week)
    
    Args:
        df: DataFrame from any of the log parsers
    
    Returns:
        pd.DataFrame with normalized columns and types:
            - timestamp: datetime64[ns]
            - log_type: str
            - source_ip: str
            - user: str (or 'anonymous')
            - action: str
            - result: str
            - resource: str
            - raw_log: str
            - hour: int (0-23)
            - day_of_week: int (0=Monday, 6=Sunday)
    
    Example:
        >>> apache_df = parse_apache_logs("logs/access.log")
        >>> ssh_df = parse_ssh_logs("logs/auth.log")
        >>> combined = pd.concat([apache_df, ssh_df])
        >>> normalized = normalize_dataframe(combined)
    """
    if df.empty:
        logger.warning("Received empty DataFrame for normalization")
        return df
    
    # Create a copy to avoid modifying original
    df = df.copy()
    
    # Define required columns with default values
    required_columns = {
        'timestamp': None,
        'log_type': 'unknown',
        'source_ip': '0.0.0.0',
        'user': 'anonymous',
        'action': 'unknown',
        'result': 'unknown',
        'resource': 'unknown',
        'raw_log': ''
    }
    
    # Ensure all required columns exist
    for col, default in required_columns.items():
        if col not in df.columns:
            df[col] = default
            logger.debug(f"Added missing column '{col}' with default value")
    
    # Convert timestamp to datetime if it isn't already
    if not pd.api.types.is_datetime64_any_dtype(df['timestamp']):
        df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
    
    # Fill missing values
    df['user'] = df['user'].fillna('anonymous')
    df['source_ip'] = df['source_ip'].fillna('0.0.0.0')
    df['action'] = df['action'].fillna('unknown')
    df['resource'] = df['resource'].fillna('unknown')
    
    # Convert result to string (it may be numeric for HTTP status codes)
    df['result'] = df['result'].astype(str)
    
    # Sort by timestamp
    df = df.sort_values('timestamp', na_position='last').reset_index(drop=True)
    
    # Add derived time columns for analysis
    valid_timestamps = df['timestamp'].notna()
    df.loc[valid_timestamps, 'hour'] = df.loc[valid_timestamps, 'timestamp'].dt.hour
    df.loc[valid_timestamps, 'day_of_week'] = df.loc[valid_timestamps, 'timestamp'].dt.dayofweek
    
    # Fill NaN in derived columns
    df['hour'] = df['hour'].fillna(-1).astype(int)
    df['day_of_week'] = df['day_of_week'].fillna(-1).astype(int)
    
    logger.info(f"Normalized DataFrame: {len(df)} records, "
                f"{df['log_type'].nunique()} log types, "
                f"{df['source_ip'].nunique()} unique IPs")
    
    return df


def load_all_logs(log_dir: Union[str, Path]) -> pd.DataFrame:
    """
    Load and parse all supported log files from a directory.
    
    Automatically detects log file types based on file extensions
    and naming conventions, then parses each with the appropriate parser.
    
    Args:
        log_dir: Path to directory containing log files
    
    Returns:
        pd.DataFrame containing all parsed and normalized logs combined
    
    Supported files:
        - *.log files containing "apache" or "nginx" → Apache parser
        - *.log files containing "ssh" or "auth" → SSH parser
        - *.csv files → Windows Event parser
    
    Example:
        >>> all_logs = load_all_logs("config/sample_logs/")
        >>> print(f"Total entries: {len(all_logs)}")
    """
    log_dir = Path(log_dir)
    
    if not log_dir.exists():
        raise FileNotFoundError(f"Log directory not found: {log_dir}")
    
    if not log_dir.is_dir():
        raise ValueError(f"Path is not a directory: {log_dir}")
    
    logger.info(f"Loading logs from directory: {log_dir}")
    
    all_dataframes = []
    
    # Find and parse log files
    for file_path in log_dir.iterdir():
        if not file_path.is_file():
            continue
        
        filename_lower = file_path.name.lower()
        
        try:
            if file_path.suffix == '.log':
                # Determine log type from filename
                if 'apache' in filename_lower or 'nginx' in filename_lower or 'access' in filename_lower:
                    logger.info(f"Parsing as Apache log: {file_path.name}")
                    df = parse_apache_logs(file_path)
                    all_dataframes.append(df)
                elif 'ssh' in filename_lower or 'auth' in filename_lower:
                    logger.info(f"Parsing as SSH log: {file_path.name}")
                    df = parse_ssh_logs(file_path)
                    all_dataframes.append(df)
                else:
                    logger.warning(f"Unknown log type, skipping: {file_path.name}")
            
            elif file_path.suffix == '.csv':
                logger.info(f"Parsing as Windows Event log: {file_path.name}")
                df = parse_windows_logs(file_path)
                all_dataframes.append(df)
        
        except Exception as e:
            logger.error(f"Failed to parse {file_path.name}: {e}")
            continue
    
    # Combine all DataFrames
    if all_dataframes:
        combined = pd.concat(all_dataframes, ignore_index=True)
        normalized = normalize_dataframe(combined)
        logger.info(f"Loaded {len(normalized)} total log entries from {len(all_dataframes)} files")
        return normalized
    else:
        logger.warning("No log files found or parsed")
        return pd.DataFrame()


# =============================================================================
# MODULE TEST / DEMO
# =============================================================================

if __name__ == "__main__":
    # Configure logging for demo
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    
    print("=" * 60)
    print("SIEM Log Parser - Demo")
    print("=" * 60)
    
    # Demo with sample logs
    sample_dir = Path(__file__).parent.parent / "config" / "sample_logs"
    
    if sample_dir.exists():
        try:
            logs = load_all_logs(sample_dir)
            print(f"\n📊 Loaded {len(logs)} log entries")
            print(f"📋 Log types: {logs['log_type'].value_counts().to_dict()}")
            print(f"🌐 Unique IPs: {logs['source_ip'].nunique()}")
            print(f"👤 Unique users: {logs['user'].nunique()}")
            print("\n📄 Sample entries:")
            print(logs[['timestamp', 'log_type', 'source_ip', 'user', 'action', 'result']].head(10))
        except Exception as e:
            print(f"Error loading sample logs: {e}")
    else:
        print(f"Sample log directory not found: {sample_dir}")
        print("Run this after creating sample log files.")

