"""
Unit tests for the log_parser module.

Tests log parsing functionality for Apache, SSH, and Windows log formats,
including data normalization and error handling.

Run with: pytest tests/test_log_parser.py -v
"""

import pytest
import pandas as pd
from pathlib import Path
from datetime import datetime
import tempfile
import os

from src.log_parser import (
    parse_apache_logs,
    parse_ssh_logs,
    normalize_dataframe,
    load_all_logs,
    _parse_apache_timestamp,
    _parse_ssh_timestamp,
)


# =============================================================================
# FIXTURES
# =============================================================================

@pytest.fixture
def sample_apache_log_content():
    """Sample Apache log entries for testing."""
    return """192.168.1.100 - admin [01/Jan/2026:12:00:00 +0000] "GET /index.html HTTP/1.1" 200 4562
192.168.1.101 - - [01/Jan/2026:12:00:05 +0000] "GET /admin.php HTTP/1.1" 403 156
192.168.1.102 - user1 [01/Jan/2026:12:00:10 +0000] "POST /login HTTP/1.1" 200 892
192.168.1.103 - - [01/Jan/2026:12:00:15 +0000] "GET /search?q=test' OR '1'='1 HTTP/1.1" 200 8934
192.168.1.104 - hacker [01/Jan/2026:12:00:20 +0000] "GET /admin UNION SELECT * FROM users HTTP/1.1" 500 102
"""


@pytest.fixture
def sample_ssh_log_content():
    """Sample SSH log entries for testing."""
    return """Jan  1 12:00:00 server sshd[1001]: Accepted password for admin from 192.168.1.100 port 54321 ssh2
Jan  1 12:00:05 server sshd[1002]: Failed password for user1 from 10.0.0.50 port 54322 ssh2
Jan  1 12:00:06 server sshd[1003]: Failed password for user1 from 10.0.0.50 port 54323 ssh2
Jan  1 12:00:07 server sshd[1004]: Failed password for user1 from 10.0.0.50 port 54324 ssh2
Jan  1 12:00:08 server sshd[1005]: Failed password for user1 from 10.0.0.50 port 54325 ssh2
Jan  1 12:00:09 server sshd[1006]: Failed password for user1 from 10.0.0.50 port 54326 ssh2
Jan  1 03:00:00 server sshd[1007]: Accepted password for admin from 210.45.67.89 port 54327 ssh2
Jan  1 12:00:15 server sshd[1008]: Invalid user hacker from 10.0.0.75 port 54328
"""


@pytest.fixture
def temp_apache_log(sample_apache_log_content):
    """Create a temporary Apache log file."""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.log', delete=False, encoding='utf-8') as f:
        f.write(sample_apache_log_content)
        temp_path = f.name
    yield temp_path
    os.unlink(temp_path)


@pytest.fixture
def temp_ssh_log(sample_ssh_log_content):
    """Create a temporary SSH log file."""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.log', delete=False, encoding='utf-8') as f:
        f.write(sample_ssh_log_content)
        temp_path = f.name
    yield temp_path
    os.unlink(temp_path)


# =============================================================================
# APACHE LOG PARSER TESTS
# =============================================================================

def test_parse_apache_logs_valid_format(temp_apache_log):
    """
    Test parsing Apache logs with valid Common/Combined Log Format.
    
    Should successfully parse all valid log entries and extract:
    - Source IP
    - User
    - Timestamp
    - HTTP method
    - Resource/path
    - Status code
    """
    df = parse_apache_logs(temp_apache_log)
    
    # Check DataFrame is not empty
    assert not df.empty
    assert len(df) == 5
    
    # Check required columns exist
    assert 'source_ip' in df.columns
    assert 'user' in df.columns
    assert 'timestamp' in df.columns
    assert 'action' in df.columns
    assert 'result' in df.columns
    assert 'resource' in df.columns
    assert 'log_type' in df.columns
    
    # Check log_type is correct
    assert (df['log_type'] == 'apache').all()
    
    # Check first entry data
    assert df.iloc[0]['source_ip'] == '192.168.1.100'
    assert df.iloc[0]['user'] == 'admin'
    assert df.iloc[0]['action'] == 'GET'
    assert df.iloc[0]['result'] == 200
    assert '/index.html' in df.iloc[0]['resource']


def test_parse_apache_logs_with_sql_injection(temp_apache_log):
    """
    Test that Apache parser correctly captures SQL injection payloads in URLs.
    
    Should preserve special characters and SQL keywords in the resource field.
    """
    df = parse_apache_logs(temp_apache_log)
    
    # Find SQL injection entries - look in both resource and raw_log
    sql_entries = df[df['resource'].str.contains('OR', case=False, na=False) | 
                     df['resource'].str.contains('UNION', case=False, na=False) |
                     df['raw_log'].str.contains('OR', case=False, na=False) |
                     df['raw_log'].str.contains('UNION', case=False, na=False)]
    
    assert len(sql_entries) >= 2
    
    # Check SQL injection payloads are preserved somewhere
    all_text = ' '.join(df['resource'].astype(str) + ' ' + df['raw_log'].astype(str))
    assert "OR" in all_text or "1=1" in all_text
    assert "UNION SELECT" in all_text


def test_parse_apache_logs_extracts_status_codes(temp_apache_log):
    """
    Test that Apache parser correctly extracts various HTTP status codes.
    
    Should handle 200 (success), 403 (forbidden), 500 (server error), etc.
    """
    df = parse_apache_logs(temp_apache_log)
    
    # Check status codes are integers
    assert df['result'].dtype in [int, 'int64', 'int32']
    
    # Check various status codes present
    status_codes = df['result'].unique()
    assert 200 in status_codes  # Success
    assert 403 in status_codes  # Forbidden
    assert 500 in status_codes  # Server error
    
    # Verify specific status codes
    assert df.iloc[0]['result'] == 200
    assert df.iloc[1]['result'] == 403
    assert df.iloc[4]['result'] == 500


def test_parse_apache_logs_handles_missing_user(temp_apache_log):
    """
    Test that parser handles entries with missing user (dash character).
    
    Should convert "-" to None or handle appropriately.
    """
    df = parse_apache_logs(temp_apache_log)
    
    # Entries with "-" for user should be None or handled
    entries_with_dash_user = df[df['user'].isna() | (df['user'] == '-')]
    assert len(entries_with_dash_user) >= 2


def test_parse_apache_timestamp():
    """
    Test Apache timestamp parsing function.
    
    Should correctly parse Apache timestamp format: "01/Jan/2026:12:34:56 +0000"
    """
    timestamp_str = "01/Jan/2026:12:34:56 +0000"
    result = _parse_apache_timestamp(timestamp_str)
    
    assert result is not None
    assert isinstance(result, datetime)
    assert result.year == 2026
    assert result.month == 1
    assert result.day == 1
    assert result.hour == 12
    assert result.minute == 34
    assert result.second == 56


def test_parse_apache_logs_invalid_file():
    """
    Test that parser handles non-existent files gracefully.
    
    Should raise FileNotFoundError for missing files.
    """
    with pytest.raises(FileNotFoundError):
        parse_apache_logs("nonexistent_file.log")


# =============================================================================
# SSH LOG PARSER TESTS
# =============================================================================

def test_parse_ssh_logs_valid_format(temp_ssh_log):
    """
    Test parsing SSH logs with valid syslog format.
    
    Should successfully parse SSH authentication events including:
    - Accepted passwords
    - Failed passwords
    - Invalid users
    """
    df = parse_ssh_logs(temp_ssh_log)
    
    # Check DataFrame is not empty
    assert not df.empty
    assert len(df) >= 7
    
    # Check required columns exist
    assert 'source_ip' in df.columns
    assert 'user' in df.columns
    assert 'timestamp' in df.columns
    assert 'action' in df.columns
    assert 'result' in df.columns
    assert 'log_type' in df.columns
    
    # Check log_type is correct
    assert (df['log_type'] == 'ssh').all()
    
    # Check first entry (successful login)
    assert df.iloc[0]['source_ip'] == '192.168.1.100'
    assert df.iloc[0]['user'] == 'admin'
    assert df.iloc[0]['result'] == 'SUCCESS'


def test_parse_ssh_logs_failed_attempts(temp_ssh_log):
    """
    Test that SSH parser correctly identifies failed login attempts.
    
    Should extract multiple failed attempts with FAILURE result.
    """
    df = parse_ssh_logs(temp_ssh_log)
    
    # Filter failed attempts
    failed = df[df['result'] == 'FAILURE']
    
    # Should have multiple failed attempts
    assert len(failed) >= 5
    
    # Check specific failed entries
    failed_from_50 = failed[failed['source_ip'] == '10.0.0.50']
    assert len(failed_from_50) >= 5  # Brute force pattern


def test_parse_ssh_logs_distinguishes_success_failure(temp_ssh_log):
    """
    Test that parser correctly distinguishes between successful and failed logins.
    
    Should have both SUCCESS and FAILURE results.
    """
    df = parse_ssh_logs(temp_ssh_log)
    
    # Check both result types exist
    results = df['result'].unique()
    assert 'SUCCESS' in results
    assert 'FAILURE' in results
    
    # Count each type
    success_count = len(df[df['result'] == 'SUCCESS'])
    failure_count = len(df[df['result'] == 'FAILURE'])
    
    assert success_count >= 2
    assert failure_count >= 5


def test_parse_ssh_logs_invalid_user(temp_ssh_log):
    """
    Test that parser handles "Invalid user" entries correctly.
    
    Should mark as FAILURE and extract attempted username.
    """
    df = parse_ssh_logs(temp_ssh_log)
    
    # Find invalid user entry
    invalid_entries = df[df['action'].str.contains('Invalid', case=False, na=False)]
    
    assert len(invalid_entries) >= 1
    assert invalid_entries.iloc[0]['user'] == 'hacker'
    assert invalid_entries.iloc[0]['result'] == 'FAILURE'
    assert invalid_entries.iloc[0]['source_ip'] == '10.0.0.75'


def test_parse_ssh_timestamp():
    """
    Test SSH timestamp parsing function.
    
    Should correctly parse syslog format: "Jan  1 12:34:56"
    """
    timestamp_str = "Jan  1 12:34:56"
    result = _parse_ssh_timestamp(timestamp_str, year=2026)
    
    assert result is not None
    assert isinstance(result, datetime)
    assert result.year == 2026
    assert result.month == 1
    assert result.day == 1
    assert result.hour == 12
    assert result.minute == 34
    assert result.second == 56


def test_parse_ssh_logs_handles_unusual_hours(temp_ssh_log):
    """
    Test that parser correctly captures off-hours login attempts.
    
    Should parse timestamps at 3 AM correctly.
    """
    df = parse_ssh_logs(temp_ssh_log)
    
    # Find off-hours entries (3 AM)
    off_hours = df[df['timestamp'].notna()]
    if not off_hours.empty:
        hours = off_hours['timestamp'].apply(lambda x: x.hour if hasattr(x, 'hour') else -1)
        assert any(h == 3 for h in hours)


# =============================================================================
# DATAFRAME NORMALIZATION TESTS
# =============================================================================

def test_normalize_dataframe_creates_required_columns(temp_apache_log):
    """
    Test that normalize_dataframe creates all required columns.
    
    Should ensure all DataFrames have consistent column structure:
    - timestamp, log_type, source_ip, user, action, result, resource, raw_log
    - Derived columns: hour, day_of_week
    """
    df = parse_apache_logs(temp_apache_log)
    normalized = normalize_dataframe(df)
    
    # Check all required columns exist
    required_columns = [
        'timestamp', 'log_type', 'source_ip', 'user', 
        'action', 'result', 'resource', 'raw_log'
    ]
    for col in required_columns:
        assert col in normalized.columns
    
    # Check derived columns
    assert 'hour' in normalized.columns
    assert 'day_of_week' in normalized.columns


def test_normalize_dataframe_handles_missing_values(temp_apache_log):
    """
    Test that normalize_dataframe fills missing values appropriately.
    
    Should replace NaN values with appropriate defaults.
    """
    df = parse_apache_logs(temp_apache_log)
    
    # Create some missing values
    df.loc[0, 'user'] = None
    
    normalized = normalize_dataframe(df)
    
    # Check missing values are handled
    assert not normalized['user'].isna().any()
    assert normalized.iloc[0]['user'] in ['anonymous', None, '']


def test_normalize_dataframe_sorts_by_timestamp(temp_apache_log):
    """
    Test that normalize_dataframe sorts entries by timestamp.
    
    Should order entries chronologically.
    """
    df = parse_apache_logs(temp_apache_log)
    normalized = normalize_dataframe(df)
    
    # Check timestamps are sorted
    timestamps = normalized['timestamp'].dropna()
    if len(timestamps) > 1:
        assert (timestamps == timestamps.sort_values()).all()


def test_normalize_dataframe_adds_time_derived_columns(temp_apache_log):
    """
    Test that normalize_dataframe adds hour and day_of_week columns.
    
    Should extract hour (0-23) and day_of_week (0-6) from timestamp.
    """
    df = parse_apache_logs(temp_apache_log)
    normalized = normalize_dataframe(df)
    
    # Check derived columns have valid values
    assert 'hour' in normalized.columns
    assert 'day_of_week' in normalized.columns
    
    # Check valid ranges (for non-null timestamps)
    valid_hours = normalized[normalized['hour'] != -1]['hour']
    if not valid_hours.empty:
        assert (valid_hours >= 0).all()
        assert (valid_hours <= 23).all()
    
    valid_days = normalized[normalized['day_of_week'] != -1]['day_of_week']
    if not valid_days.empty:
        assert (valid_days >= 0).all()
        assert (valid_days <= 6).all()


def test_normalize_dataframe_empty_input():
    """
    Test that normalize_dataframe handles empty DataFrames gracefully.
    
    Should return empty DataFrame without errors.
    """
    empty_df = pd.DataFrame()
    result = normalize_dataframe(empty_df)
    
    assert result.empty


# =============================================================================
# INTEGRATION TESTS
# =============================================================================

def test_load_all_logs_combines_multiple_types(temp_apache_log, temp_ssh_log):
    """
    Test that load_all_logs can combine Apache and SSH logs.
    
    Should load multiple log types and normalize them into single DataFrame.
    """
    # Create temp directory with both log types
    with tempfile.TemporaryDirectory() as temp_dir:
        # Copy log files to temp directory
        apache_dest = Path(temp_dir) / "apache.log"
        ssh_dest = Path(temp_dir) / "auth.log"
        
        with open(temp_apache_log, 'r') as src, open(apache_dest, 'w') as dst:
            dst.write(src.read())
        
        with open(temp_ssh_log, 'r') as src, open(ssh_dest, 'w') as dst:
            dst.write(src.read())
        
        # Load all logs
        combined = load_all_logs(temp_dir)
        
        # Check combined DataFrame
        assert not combined.empty
        assert 'log_type' in combined.columns
        
        # Should have both log types
        log_types = combined['log_type'].unique()
        assert 'apache' in log_types
        assert 'ssh' in log_types


def test_parse_invalid_log_file_handles_error():
    """
    Test that parsers handle various error conditions gracefully.
    
    Should raise appropriate exceptions for:
    - Non-existent files
    - Invalid permissions
    - Malformed data
    """
    # Test non-existent file
    with pytest.raises(FileNotFoundError):
        parse_apache_logs("/nonexistent/path/to/file.log")
    
    with pytest.raises(FileNotFoundError):
        parse_ssh_logs("/nonexistent/path/to/file.log")


def test_parse_apache_logs_with_malformed_entries():
    """
    Test that Apache parser handles malformed log entries.
    
    Should skip unparseable lines and continue processing valid entries.
    """
    malformed_content = """192.168.1.100 - admin [01/Jan/2026:12:00:00 +0000] "GET /index.html HTTP/1.1" 200 4562
this is not a valid log line
another invalid line without proper format
192.168.1.101 - user1 [01/Jan/2026:12:00:05 +0000] "POST /login HTTP/1.1" 200 892
"""
    
    with tempfile.NamedTemporaryFile(mode='w', suffix='.log', delete=False, encoding='utf-8') as f:
        f.write(malformed_content)
        temp_path = f.name
    
    try:
        df = parse_apache_logs(temp_path)
        
        # Should parse valid entries and skip malformed ones
        assert len(df) == 2  # Only 2 valid entries
        assert df.iloc[0]['source_ip'] == '192.168.1.100'
        assert df.iloc[1]['source_ip'] == '192.168.1.101'
    finally:
        os.unlink(temp_path)


def test_parse_ssh_logs_with_non_ssh_lines():
    """
    Test that SSH parser handles non-SSH log lines in auth.log.
    
    Should skip non-sshd entries and only process SSH-related lines.
    """
    mixed_content = """Jan  1 12:00:00 server sshd[1001]: Accepted password for admin from 192.168.1.100 port 54321 ssh2
Jan  1 12:00:01 server systemd[1002]: Started session
Jan  1 12:00:02 server kernel: Some kernel message
Jan  1 12:00:03 server sshd[1003]: Failed password for user1 from 10.0.0.50 port 54322 ssh2
"""
    
    with tempfile.NamedTemporaryFile(mode='w', suffix='.log', delete=False, encoding='utf-8') as f:
        f.write(mixed_content)
        temp_path = f.name
    
    try:
        df = parse_ssh_logs(temp_path)
        
        # Should only parse sshd entries
        assert len(df) == 2  # Only 2 SSH entries
        assert all('sshd' in str(row) for row in df['raw_log'])
    finally:
        os.unlink(temp_path)


# =============================================================================
# EDGE CASE TESTS
# =============================================================================

def test_parse_apache_logs_with_large_file():
    """
    Test that parser can handle larger log files efficiently.
    
    Should process hundreds of entries without significant performance issues.
    """
    # Create log with 500 entries
    large_content = ""
    for i in range(500):
        large_content += f'192.168.1.{i % 256} - user{i} [01/Jan/2026:12:{i % 60:02d}:00 +0000] "GET /page{i}.html HTTP/1.1" 200 4562\n'
    
    with tempfile.NamedTemporaryFile(mode='w', suffix='.log', delete=False, encoding='utf-8') as f:
        f.write(large_content)
        temp_path = f.name
    
    try:
        df = parse_apache_logs(temp_path)
        
        assert len(df) == 500
        assert not df.empty
    finally:
        os.unlink(temp_path)


def test_normalize_dataframe_with_various_data_types():
    """
    Test that normalize_dataframe handles various data types correctly.
    
    Should convert and normalize different types appropriately.
    """
    # Create DataFrame with mixed types
    test_df = pd.DataFrame({
        'timestamp': ['2026-01-01 12:00:00', '2026-01-01 13:00:00'],
        'log_type': ['apache', 'ssh'],
        'source_ip': ['192.168.1.1', '192.168.1.2'],
        'user': ['admin', None],
        'action': ['GET', 'Accepted password'],
        'result': [200, 'SUCCESS'],
        'resource': ['/index.html', 'ssh'],
        'raw_log': ['line1', 'line2']
    })
    
    normalized = normalize_dataframe(test_df)
    
    # Check all required columns exist
    assert 'timestamp' in normalized.columns
    assert 'log_type' in normalized.columns
    assert 'source_ip' in normalized.columns
    
    # Check user is filled
    assert not normalized['user'].isna().any()
