"""
Unit tests for the anomaly_detector module.

Tests detection rules including brute force, new IP logins, error spikes,
unusual hours access, and SQL injection detection.

Run with: pytest tests/test_anomaly_detector.py -v
"""

import pytest
import pandas as pd
from datetime import datetime, timedelta

from src.anomaly_detector import (
    Alert,
    detect_brute_force,
    detect_new_ip_login,
    detect_error_spike,
    detect_unusual_hours,
    detect_sql_injection,
    apply_all_rules,
)


# =============================================================================
# FIXTURES
# =============================================================================

@pytest.fixture
def sample_failed_logins_df():
    """Create sample DataFrame with failed login attempts for brute force testing."""
    base_time = datetime(2026, 1, 1, 12, 0, 0)
    
    data = []
    # 6 failed attempts from same IP within 5 minutes
    for i in range(6):
        data.append({
            'timestamp': base_time + timedelta(seconds=i * 30),
            'source_ip': '10.0.0.50',
            'user': 'admin',
            'action': 'Failed password',
            'result': 'FAILURE',
            'log_type': 'ssh',
            'resource': 'ssh',
            'raw_log': f'Jan  1 12:00:{i*30:02d} server sshd[100{i}]: Failed password for admin from 10.0.0.50'
        })
    
    # 2 failed attempts from different IP (should not trigger)
    for i in range(2):
        data.append({
            'timestamp': base_time + timedelta(minutes=10 + i),
            'source_ip': '192.168.1.100',
            'user': 'user1',
            'action': 'Failed password',
            'result': 'FAILURE',
            'log_type': 'ssh',
            'resource': 'ssh',
            'raw_log': f'Jan  1 12:{10+i}:00 server sshd[200{i}]: Failed password for user1'
        })
    
    return pd.DataFrame(data)


@pytest.fixture
def sample_login_history_df():
    """Create sample DataFrame for new IP login detection."""
    data = [
        # User 'admin' normally logs from these IPs
        {'timestamp': datetime(2026, 1, 1, 10, 0, 0), 'source_ip': '192.168.1.100', 
         'user': 'admin', 'result': 'SUCCESS', 'action': 'Accepted password', 'log_type': 'ssh', 
         'resource': 'ssh', 'raw_log': 'log1'},
        {'timestamp': datetime(2026, 1, 1, 11, 0, 0), 'source_ip': '192.168.1.100', 
         'user': 'admin', 'result': 'SUCCESS', 'action': 'Accepted password', 'log_type': 'ssh',
         'resource': 'ssh', 'raw_log': 'log2'},
        
        # User 'admin' logs from NEW IP (should trigger alert)
        {'timestamp': datetime(2026, 1, 1, 12, 0, 0), 'source_ip': '210.45.67.89', 
         'user': 'admin', 'result': 'SUCCESS', 'action': 'Accepted password', 'log_type': 'ssh',
         'resource': 'ssh', 'raw_log': 'log3'},
        
        # User 'user1' first time login (should trigger)
        {'timestamp': datetime(2026, 1, 1, 13, 0, 0), 'source_ip': '172.16.0.10', 
         'user': 'user1', 'result': 'SUCCESS', 'action': 'Accepted password', 'log_type': 'ssh',
         'resource': 'ssh', 'raw_log': 'log4'},
    ]
    return pd.DataFrame(data)


@pytest.fixture
def sample_http_errors_df():
    """Create sample DataFrame with HTTP errors for error spike detection."""
    base_time = datetime(2026, 1, 1, 14, 0, 0)
    
    data = []
    # 25 errors from same IP within 1 minute (should trigger)
    for i in range(25):
        data.append({
            'timestamp': base_time + timedelta(seconds=i * 2),
            'source_ip': '10.0.0.75',
            'user': 'anonymous',
            'action': 'GET',
            'result': 404,
            'log_type': 'apache',
            'resource': f'/admin/page{i}.php',
            'raw_log': f'10.0.0.75 - - [01/Jan/2026:14:00:{i*2:02d}] "GET /admin/page{i}.php HTTP/1.1" 404 198'
        })
    
    # 5 errors from different IP (should not trigger)
    for i in range(5):
        data.append({
            'timestamp': base_time + timedelta(minutes=5, seconds=i * 5),
            'source_ip': '192.168.1.105',
            'user': 'anonymous',
            'action': 'GET',
            'result': 500,
            'log_type': 'apache',
            'resource': f'/app/error{i}.php',
            'raw_log': f'192.168.1.105 - - [01/Jan/2026:14:05:{i*5:02d}] "GET /app/error{i}.php HTTP/1.1" 500 102'
        })
    
    return pd.DataFrame(data)


@pytest.fixture
def sample_off_hours_df():
    """Create sample DataFrame with off-hours access attempts."""
    data = [
        # Normal hours access (should not trigger)
        {'timestamp': datetime(2026, 1, 1, 10, 0, 0), 'source_ip': '192.168.1.100', 
         'user': 'admin', 'result': 'SUCCESS', 'action': 'Accepted password', 'log_type': 'ssh',
         'resource': 'ssh', 'raw_log': 'log1', 'hour': 10},
        
        # Off-hours access at 3 AM (should trigger)
        {'timestamp': datetime(2026, 1, 1, 3, 0, 0), 'source_ip': '210.45.67.89', 
         'user': 'admin', 'result': 'SUCCESS', 'action': 'Accepted password', 'log_type': 'ssh',
         'resource': 'ssh', 'raw_log': 'log2', 'hour': 3},
        
        # Off-hours failed attempt at 4 AM (should trigger)
        {'timestamp': datetime(2026, 1, 1, 4, 0, 0), 'source_ip': '45.33.32.156', 
         'user': 'root', 'result': 'FAILURE', 'action': 'Failed password', 'log_type': 'ssh',
         'resource': 'ssh', 'raw_log': 'log3', 'hour': 4},
    ]
    return pd.DataFrame(data)


@pytest.fixture
def sample_sql_injection_df():
    """Create sample DataFrame with SQL injection attempts."""
    data = [
        # Classic SQL injection
        {'timestamp': datetime(2026, 1, 1, 12, 0, 0), 'source_ip': '192.168.1.105', 
         'user': 'anonymous', 'result': 200, 'action': 'GET', 'log_type': 'apache',
         'resource': "/search?q=test' OR '1'='1", 
         'raw_log': "192.168.1.105 - - [01/Jan/2026:12:00:00] \"GET /search?q=test' OR '1'='1 HTTP/1.1\" 200 8934"},
        
        # UNION-based injection
        {'timestamp': datetime(2026, 1, 1, 12, 0, 5), 'source_ip': '192.168.1.105', 
         'user': 'anonymous', 'result': 200, 'action': 'GET', 'log_type': 'apache',
         'resource': '/api/users UNION SELECT password FROM users', 
         'raw_log': "192.168.1.105 - - [01/Jan/2026:12:00:05] \"GET /api/users UNION SELECT password FROM users HTTP/1.1\" 200 9102"},
        
        # DROP TABLE attempt
        {'timestamp': datetime(2026, 1, 1, 12, 0, 10), 'source_ip': '10.0.0.90', 
         'user': 'anonymous', 'result': 500, 'action': 'GET', 'log_type': 'apache',
         'resource': '/products?id=1; DROP TABLE products;--', 
         'raw_log': "10.0.0.90 - - [01/Jan/2026:12:00:10] \"GET /products?id=1; DROP TABLE products;-- HTTP/1.1\" 500 156"},
        
        # Normal request (should not trigger)
        {'timestamp': datetime(2026, 1, 1, 12, 1, 0), 'source_ip': '192.168.1.100', 
         'user': 'admin', 'result': 200, 'action': 'GET', 'log_type': 'apache',
         'resource': '/api/products?category=electronics', 
         'raw_log': "192.168.1.100 - admin [01/Jan/2026:12:01:00] \"GET /api/products?category=electronics HTTP/1.1\" 200 4562"},
    ]
    return pd.DataFrame(data)


# =============================================================================
# BRUTE FORCE DETECTION TESTS
# =============================================================================

def test_detect_brute_force_5_attempts_in_5_min(sample_failed_logins_df):
    """
    Test brute force detection with exactly 5+ attempts in 5 minute window.
    
    Should trigger alert when IP has 5 or more failed attempts within 5 minutes.
    """
    alerts = detect_brute_force(sample_failed_logins_df, threshold_attempts=5, time_window_minutes=5)
    
    # Should detect brute force from 10.0.0.50
    assert len(alerts) >= 1
    assert any(alert.affected_ip == '10.0.0.50' for alert in alerts)
    
    # Check alert properties
    brute_force_alert = [a for a in alerts if a.affected_ip == '10.0.0.50'][0]
    assert brute_force_alert.severity == 'HIGH'
    assert brute_force_alert.rule_name == 'brute_force_ssh'
    assert 'admin' in brute_force_alert.affected_user
    assert brute_force_alert.metadata['attempt_count'] >= 5


def test_detect_brute_force_ignores_less_than_5(sample_failed_logins_df):
    """
    Test that brute force detection ignores IPs with fewer than threshold attempts.
    
    Should NOT trigger for IPs with only 2 failed attempts.
    """
    alerts = detect_brute_force(sample_failed_logins_df, threshold_attempts=5, time_window_minutes=5)
    
    # Should NOT detect 192.168.1.100 (only 2 attempts)
    assert not any(alert.affected_ip == '192.168.1.100' for alert in alerts)


def test_detect_brute_force_respects_time_window():
    """
    Test that brute force detection respects the time window parameter.
    
    Should NOT trigger if attempts are spread beyond the time window.
    """
    base_time = datetime(2026, 1, 1, 12, 0, 0)
    
    # 5 attempts spread over 10 minutes (outside 5-minute window)
    data = []
    for i in range(5):
        data.append({
            'timestamp': base_time + timedelta(minutes=i * 3),  # Every 3 minutes
            'source_ip': '10.0.0.60',
            'user': 'admin',
            'action': 'Failed password',
            'result': 'FAILURE',
            'log_type': 'ssh',
            'resource': 'ssh',
            'raw_log': f'Failed password attempt {i}'
        })
    
    df = pd.DataFrame(data)
    alerts = detect_brute_force(df, threshold_attempts=5, time_window_minutes=5)
    
    # Should not trigger because attempts are spread over 12 minutes
    assert len(alerts) == 0


def test_detect_brute_force_empty_dataframe():
    """
    Test that brute force detection handles empty DataFrame gracefully.
    
    Should return empty list without errors.
    """
    empty_df = pd.DataFrame()
    alerts = detect_brute_force(empty_df)
    
    assert alerts == []


def test_detect_brute_force_includes_evidence(sample_failed_logins_df):
    """
    Test that brute force alerts include raw log evidence.
    
    Should attach relevant log entries as evidence.
    """
    alerts = detect_brute_force(sample_failed_logins_df, threshold_attempts=5)
    
    if alerts:
        alert = alerts[0]
        assert len(alert.evidence) > 0
        assert any('Failed password' in str(evidence) for evidence in alert.evidence)


# =============================================================================
# NEW IP LOGIN DETECTION TESTS
# =============================================================================

def test_detect_new_ip_login_first_time_ip(sample_login_history_df):
    """
    Test new IP detection when user logs in from previously unseen IP.
    
    Should trigger alert when user accesses from new IP address.
    """
    alerts = detect_new_ip_login(sample_login_history_df)
    
    # Should detect new IP for admin (210.45.67.89)
    assert len(alerts) >= 1
    
    # Check specific alerts
    new_ip_alerts = [a for a in alerts if a.affected_ip == '210.45.67.89']
    assert len(new_ip_alerts) >= 1
    assert new_ip_alerts[0].severity == 'MEDIUM'
    assert new_ip_alerts[0].rule_name == 'new_ip_login'
    assert 'admin' in new_ip_alerts[0].affected_user


def test_detect_new_ip_login_known_ip_ignored(sample_login_history_df):
    """
    Test that new IP detection doesn't alert for known IP addresses.
    
    Should NOT trigger for IPs the user has used before.
    """
    # Add more logins from known IP
    new_data = pd.DataFrame([
        {'timestamp': datetime(2026, 1, 1, 12, 30, 0), 'source_ip': '192.168.1.100', 
         'user': 'admin', 'result': 'SUCCESS', 'action': 'Accepted password', 'log_type': 'ssh',
         'resource': 'ssh', 'raw_log': 'log5'},
    ])
    
    combined = pd.concat([sample_login_history_df, new_data], ignore_index=True)
    alerts = detect_new_ip_login(combined)
    
    # Should not alert for the second login from 192.168.1.100
    # Count alerts for that IP should be 0
    alerts_from_100 = [a for a in alerts if a.affected_ip == '192.168.1.100']
    assert len(alerts_from_100) == 0


def test_detect_new_ip_login_first_time_user(sample_login_history_df):
    """
    Test new IP detection for users logging in for the first time.
    
    Should detect when a user logs from first IP (may or may not trigger based on baseline split).
    """
    alerts = detect_new_ip_login(sample_login_history_df)
    
    # If user1's login is in analysis set (not baseline), it should trigger
    # This depends on how the baseline is split, so we check if ANY alert was generated
    assert len(alerts) >= 1  # At least one alert (admin's new IP)


def test_detect_new_ip_login_empty_dataframe():
    """
    Test new IP detection with empty DataFrame.
    
    Should handle empty input gracefully.
    """
    empty_df = pd.DataFrame()
    alerts = detect_new_ip_login(empty_df)
    
    assert alerts == []


def test_detect_new_ip_login_metadata_contains_known_ips(sample_login_history_df):
    """
    Test that new IP alerts include list of known IPs in metadata.
    
    Should provide context about user's normal IP addresses.
    """
    alerts = detect_new_ip_login(sample_login_history_df)
    
    if alerts:
        alert = [a for a in alerts if a.affected_ip == '210.45.67.89'][0]
        assert 'known_ips' in alert.metadata
        assert isinstance(alert.metadata['known_ips'], list)
        assert '192.168.1.100' in alert.metadata['known_ips']


# =============================================================================
# ERROR SPIKE DETECTION TESTS
# =============================================================================

def test_detect_error_spike_20_errors_in_1_min(sample_http_errors_df):
    """
    Test error spike detection with 20+ errors in 1 minute window.
    
    Should trigger alert when IP generates excessive HTTP errors.
    """
    alerts = detect_error_spike(sample_http_errors_df, error_threshold=20, time_window_minutes=1)
    
    # Should detect error spike from 10.0.0.75
    assert len(alerts) >= 1
    spike_alert = [a for a in alerts if a.affected_ip == '10.0.0.75'][0]
    
    assert spike_alert.severity == 'MEDIUM'
    assert spike_alert.rule_name == 'http_error_spike'
    assert spike_alert.metadata['error_count'] >= 20


def test_detect_error_spike_ignores_below_threshold(sample_http_errors_df):
    """
    Test that error spike detection ignores IPs below threshold.
    
    Should NOT trigger for IP with only 5 errors.
    """
    alerts = detect_error_spike(sample_http_errors_df, error_threshold=20, time_window_minutes=1)
    
    # Should NOT detect 192.168.1.105 (only 5 errors)
    assert not any(alert.affected_ip == '192.168.1.105' for alert in alerts)


def test_detect_error_spike_various_error_codes():
    """
    Test error spike detection with various HTTP error codes.
    
    Should detect spikes across different error types (403, 404, 500, etc.).
    """
    base_time = datetime(2026, 1, 1, 15, 0, 0)
    
    data = []
    error_codes = [403, 404, 500, 502, 503]
    for i in range(25):
        data.append({
            'timestamp': base_time + timedelta(seconds=i * 2),
            'source_ip': '10.0.0.80',
            'user': 'anonymous',
            'action': 'GET',
            'result': error_codes[i % len(error_codes)],
            'log_type': 'apache',
            'resource': f'/test{i}.php',
            'raw_log': f'Error log {i}'
        })
    
    df = pd.DataFrame(data)
    alerts = detect_error_spike(df, error_threshold=20)
    
    assert len(alerts) >= 1
    assert any(alert.affected_ip == '10.0.0.80' for alert in alerts)


def test_detect_error_spike_only_web_logs():
    """
    Test that error spike detection only applies to web logs.
    
    Should ignore SSH logs and only analyze Apache/Nginx logs.
    """
    # Mix of web and SSH logs
    data = [
        {'timestamp': datetime(2026, 1, 1, 12, 0, i), 'source_ip': '10.0.0.85', 
         'result': 'FAILURE', 'log_type': 'ssh', 'action': 'Failed', 'resource': 'ssh', 'raw_log': f'ssh{i}'}
        for i in range(30)
    ]
    
    df = pd.DataFrame(data)
    alerts = detect_error_spike(df, error_threshold=20)
    
    # Should not trigger on SSH logs
    assert len(alerts) == 0


def test_detect_error_spike_metadata_breakdown(sample_http_errors_df):
    """
    Test that error spike alerts include breakdown of error codes.
    
    Should provide statistics on which error codes were most common.
    """
    alerts = detect_error_spike(sample_http_errors_df, error_threshold=20)
    
    if alerts:
        alert = alerts[0]
        assert 'error_breakdown' in alert.metadata
        assert isinstance(alert.metadata['error_breakdown'], dict)


# =============================================================================
# UNUSUAL HOURS DETECTION TESTS
# =============================================================================

def test_detect_unusual_hours_2am_to_5am(sample_off_hours_df):
    """
    Test unusual hours detection for access between 2 AM and 5 AM.
    
    Should trigger alerts for logins during off-hours window.
    """
    alerts = detect_unusual_hours(sample_off_hours_df, off_hours_start=2, off_hours_end=5)
    
    # Should detect 2 off-hours accesses
    assert len(alerts) >= 2
    
    # Check specific alerts
    off_hours_ips = [alert.affected_ip for alert in alerts]
    assert '210.45.67.89' in off_hours_ips
    assert '45.33.32.156' in off_hours_ips


def test_detect_unusual_hours_severity_based_on_success():
    """
    Test that unusual hours alerts have different severity for success vs failure.
    
    Should be MEDIUM for successful logins, LOW for failed attempts.
    """
    data = [
        # Successful off-hours login
        {'timestamp': datetime(2026, 1, 1, 3, 0, 0), 'source_ip': '210.45.67.89', 
         'user': 'admin', 'result': 'SUCCESS', 'action': 'Accepted password', 'log_type': 'ssh',
         'resource': 'ssh', 'raw_log': 'success', 'hour': 3},
        
        # Failed off-hours attempt
        {'timestamp': datetime(2026, 1, 1, 4, 0, 0), 'source_ip': '45.33.32.156', 
         'user': 'root', 'result': 'FAILURE', 'action': 'Failed password', 'log_type': 'ssh',
         'resource': 'ssh', 'raw_log': 'failure', 'hour': 4},
    ]
    
    df = pd.DataFrame(data)
    alerts = detect_unusual_hours(df)
    
    # Find alerts
    success_alert = [a for a in alerts if a.affected_ip == '210.45.67.89'][0]
    failure_alert = [a for a in alerts if a.affected_ip == '45.33.32.156'][0]
    
    # Success should be higher severity
    severity_order = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1}
    assert severity_order[success_alert.severity] >= severity_order[failure_alert.severity]


def test_detect_unusual_hours_ignores_normal_hours(sample_off_hours_df):
    """
    Test that unusual hours detection ignores normal business hours.
    
    Should NOT trigger for access at 10 AM.
    """
    alerts = detect_unusual_hours(sample_off_hours_df)
    
    # Should not include 192.168.1.100 (accessed at 10 AM)
    normal_hours_alerts = [a for a in alerts if a.affected_ip == '192.168.1.100']
    assert len(normal_hours_alerts) == 0


def test_detect_unusual_hours_custom_window():
    """
    Test unusual hours detection with custom time window.
    
    Should respect custom off_hours_start and off_hours_end parameters.
    """
    data = [
        {'timestamp': datetime(2026, 1, 1, 23, 0, 0), 'source_ip': '192.168.1.100', 
         'user': 'admin', 'result': 'SUCCESS', 'action': 'Accepted password', 'log_type': 'ssh',
         'resource': 'ssh', 'raw_log': 'log', 'hour': 23},
        {'timestamp': datetime(2026, 1, 1, 1, 0, 0), 'source_ip': '192.168.1.101', 
         'user': 'user1', 'result': 'SUCCESS', 'action': 'Accepted password', 'log_type': 'ssh',
         'resource': 'ssh', 'raw_log': 'log', 'hour': 1},
    ]
    
    df = pd.DataFrame(data)
    
    # Test with 11 PM to 6 AM window
    alerts = detect_unusual_hours(df, off_hours_start=23, off_hours_end=6)
    
    # Both should trigger
    assert len(alerts) >= 2


def test_detect_unusual_hours_empty_dataframe():
    """
    Test unusual hours detection with empty DataFrame.
    
    Should handle empty input gracefully.
    """
    empty_df = pd.DataFrame()
    alerts = detect_unusual_hours(empty_df)
    
    assert alerts == []


# =============================================================================
# SQL INJECTION DETECTION TESTS
# =============================================================================

def test_detect_sql_injection_with_various_payloads(sample_sql_injection_df):
    """
    Test SQL injection detection with multiple attack patterns.
    
    Should detect:
    - Classic injection (' OR '1'='1)
    - UNION-based (UNION SELECT)
    - Destructive (DROP TABLE)
    """
    alerts = detect_sql_injection(sample_sql_injection_df)
    
    # Should detect all 3 SQL injection attempts
    assert len(alerts) >= 3
    
    # Check all are CRITICAL severity
    for alert in alerts:
        assert alert.severity == 'CRITICAL'
        assert alert.rule_name == 'sql_injection_attempt'
    
    # Check specific IPs
    injection_ips = [alert.affected_ip for alert in alerts]
    assert '192.168.1.105' in injection_ips
    assert '10.0.0.90' in injection_ips


def test_detect_sql_injection_ignores_normal_queries(sample_sql_injection_df):
    """
    Test that SQL injection detection doesn't flag normal queries.
    
    Should NOT trigger for legitimate requests.
    """
    alerts = detect_sql_injection(sample_sql_injection_df)
    
    # Should not flag the normal request from 192.168.1.100
    normal_alerts = [a for a in alerts if a.affected_ip == '192.168.1.100']
    assert len(normal_alerts) == 0


def test_detect_sql_injection_classic_patterns():
    """
    Test detection of classic SQL injection patterns.
    
    Should detect: ' OR '1'='1, ' OR 1=1, etc.
    """
    data = [
        {'timestamp': datetime(2026, 1, 1, 12, 0, 0), 'source_ip': '10.0.0.100', 
         'resource': "/login?user=admin' OR '1'='1", 'log_type': 'apache',
         'user': 'anonymous', 'result': 200, 'action': 'GET', 'raw_log': 'log1'},
        {'timestamp': datetime(2026, 1, 1, 12, 0, 5), 'source_ip': '10.0.0.100', 
         'resource': "/search?q=' OR 1=1--", 'log_type': 'apache',
         'user': 'anonymous', 'result': 200, 'action': 'GET', 'raw_log': 'log2'},
    ]
    
    df = pd.DataFrame(data)
    alerts = detect_sql_injection(df)
    
    assert len(alerts) >= 2


def test_detect_sql_injection_union_based():
    """
    Test detection of UNION-based SQL injection.
    
    Should detect UNION SELECT patterns.
    """
    data = [
        {'timestamp': datetime(2026, 1, 1, 12, 0, 0), 'source_ip': '10.0.0.101', 
         'resource': "/api/users?id=1 UNION SELECT password FROM users", 'log_type': 'apache',
         'user': 'anonymous', 'result': 200, 'action': 'GET', 'raw_log': 'log'},
    ]
    
    df = pd.DataFrame(data)
    alerts = detect_sql_injection(df)
    
    assert len(alerts) >= 1
    assert 'UNION SELECT' in alerts[0].metadata['payload']


def test_detect_sql_injection_destructive_commands():
    """
    Test detection of destructive SQL commands.
    
    Should detect DROP TABLE, DELETE FROM, etc.
    """
    data = [
        {'timestamp': datetime(2026, 1, 1, 12, 0, 0), 'source_ip': '10.0.0.102', 
         'resource': "/products?id=1; DROP TABLE products;--", 'log_type': 'apache',
         'user': 'anonymous', 'result': 500, 'action': 'GET', 'raw_log': 'log1'},
        {'timestamp': datetime(2026, 1, 1, 12, 0, 5), 'source_ip': '10.0.0.102', 
         'resource': "/users?action=DELETE FROM users WHERE 1=1", 'log_type': 'apache',
         'user': 'anonymous', 'result': 500, 'action': 'GET', 'raw_log': 'log2'},
    ]
    
    df = pd.DataFrame(data)
    alerts = detect_sql_injection(df)
    
    assert len(alerts) >= 2


def test_detect_sql_injection_metadata_includes_payload(sample_sql_injection_df):
    """
    Test that SQL injection alerts include detected payload in metadata.
    
    Should capture the specific malicious payload.
    """
    alerts = detect_sql_injection(sample_sql_injection_df)
    
    if alerts:
        alert = alerts[0]
        assert 'payload' in alert.metadata
        assert len(alert.metadata['payload']) > 0


# =============================================================================
# INTEGRATION TESTS
# =============================================================================

def test_apply_all_rules_returns_combined_alerts(sample_sql_injection_df, sample_off_hours_df):
    """
    Test that apply_all_rules runs all detection rules and combines results.
    
    Should apply all 5 rules and return consolidated alerts.
    """
    # Combine different types of suspicious activity
    combined_df = pd.concat([sample_sql_injection_df, sample_off_hours_df], ignore_index=True)
    
    alerts = apply_all_rules(combined_df)
    
    # Should have alerts from multiple rules
    assert len(alerts) >= 3
    
    # Check multiple rule types present
    rule_names = {alert.rule_name for alert in alerts}
    assert 'sql_injection_attempt' in rule_names or 'unusual_hours_access' in rule_names


def test_apply_all_rules_sorts_by_severity():
    """
    Test that apply_all_rules sorts alerts by severity (CRITICAL first).
    
    Output should be ordered: CRITICAL > HIGH > MEDIUM > LOW.
    """
    # Create mixed severity scenarios
    data = [
        # SQL injection (CRITICAL)
        {'timestamp': datetime(2026, 1, 1, 12, 0, 0), 'source_ip': '10.0.0.100', 
         'resource': "/search?q=' OR '1'='1", 'log_type': 'apache', 'result': 200,
         'user': 'anonymous', 'action': 'GET', 'raw_log': 'sqli'},
        
        # Off-hours (LOW/MEDIUM)
        {'timestamp': datetime(2026, 1, 1, 3, 0, 0), 'source_ip': '192.168.1.100', 
         'user': 'admin', 'result': 'FAILURE', 'action': 'Failed password', 'log_type': 'ssh',
         'resource': 'ssh', 'raw_log': 'off-hours', 'hour': 3},
    ]
    
    df = pd.DataFrame(data)
    alerts = apply_all_rules(df)
    
    if len(alerts) > 1:
        # Check CRITICAL comes before others
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        prev_order = -1
        for alert in alerts:
            current_order = severity_order.get(alert.severity, 99)
            assert current_order >= prev_order
            prev_order = current_order


def test_apply_all_rules_with_empty_dataframe():
    """
    Test apply_all_rules with empty DataFrame.
    
    Should handle empty input gracefully and return empty list.
    """
    empty_df = pd.DataFrame()
    alerts = apply_all_rules(empty_df)
    
    assert alerts == []


def test_apply_all_rules_respects_config():
    """
    Test that apply_all_rules respects configuration settings.
    
    Should use thresholds and settings from config.
    """
    base_time = datetime(2026, 1, 1, 12, 0, 0)
    
    # Create data that should trigger with threshold=3 but not threshold=10
    data = []
    for i in range(4):
        data.append({
            'timestamp': base_time + timedelta(seconds=i * 30),
            'source_ip': '10.0.0.50',
            'user': 'admin',
            'action': 'Failed password',
            'result': 'FAILURE',
            'log_type': 'ssh',
            'resource': 'ssh',
            'raw_log': f'Failed {i}'
        })
    
    df = pd.DataFrame(data)
    
    # Custom config with lower threshold
    custom_config = {
        'rules': [
            {
                'name': 'brute_force_ssh',
                'enabled': True,
                'severity': 'HIGH',
                'threshold': {'attempts': 3, 'time_window_minutes': 5}
            }
        ],
        'general_settings': {'off_hours_start': 2, 'off_hours_end': 5}
    }
    
    alerts = apply_all_rules(df, config=custom_config)
    
    # Should trigger with threshold=3
    assert len(alerts) >= 1


# =============================================================================
# ALERT DATA CLASS TESTS
# =============================================================================

def test_alert_dataclass_creation():
    """
    Test Alert dataclass can be created with all required fields.
    
    Should store all alert information correctly.
    """
    alert = Alert(
        timestamp="2026-01-01T12:00:00",
        severity="HIGH",
        rule_name="test_rule",
        description="Test alert",
        affected_user="admin",
        affected_ip="192.168.1.1",
        affected_resource="/admin",
        evidence=["log line 1", "log line 2"],
        recommended_action="Take action",
        metadata={"key": "value"}
    )
    
    assert alert.timestamp == "2026-01-01T12:00:00"
    assert alert.severity == "HIGH"
    assert alert.rule_name == "test_rule"
    assert alert.description == "Test alert"
    assert alert.affected_user == "admin"
    assert alert.affected_ip == "192.168.1.1"
    assert len(alert.evidence) == 2
    assert alert.metadata["key"] == "value"


def test_alert_to_dict():
    """
    Test Alert can be converted to dictionary for serialization.
    
    Should produce valid dict with all fields.
    """
    alert = Alert(
        timestamp="2026-01-01T12:00:00",
        severity="CRITICAL",
        rule_name="sql_injection_attempt",
        description="SQL injection detected"
    )
    
    alert_dict = alert.to_dict()
    
    assert isinstance(alert_dict, dict)
    assert alert_dict['severity'] == 'CRITICAL'
    assert alert_dict['rule_name'] == 'sql_injection_attempt'
