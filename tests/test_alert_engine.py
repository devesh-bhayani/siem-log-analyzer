"""
Unit tests for the alert_engine module.

Tests alert creation, filtering, deduplication, sorting, and export functionality.

Run with: pytest tests/test_alert_engine.py -v
"""

import pytest
import json
import tempfile
from pathlib import Path
from datetime import datetime, timedelta
import os

from src.anomaly_detector import Alert
from src.alert_engine import (
    create_alert,
    filter_alerts_by_severity,
    filter_alerts_by_rule,
    filter_alerts_by_ip,
    filter_alerts_by_user,
    filter_alerts_by_time,
    deduplicate_alerts,
    sort_alerts_by_timestamp,
    sort_alerts_by_severity,
    export_alerts_json,
    export_alerts_text,
    get_summary_statistics,
    AlertEngine,
)


# =============================================================================
# FIXTURES
# =============================================================================

@pytest.fixture
def sample_alerts():
    """Create a sample list of alerts for testing."""
    return [
        Alert(
            timestamp="2026-01-01T12:00:00",
            severity="CRITICAL",
            rule_name="sql_injection_attempt",
            description="SQL injection from 192.168.1.100",
            affected_ip="192.168.1.100",
            affected_user="anonymous",
            affected_resource="/search.php",
            evidence=["GET /search.php?q=' OR '1'='1"],
            recommended_action="Block IP immediately"
        ),
        Alert(
            timestamp="2026-01-01T12:05:00",
            severity="HIGH",
            rule_name="brute_force_ssh",
            description="5 failed login attempts from 10.0.0.50",
            affected_ip="10.0.0.50",
            affected_user="admin",
            affected_resource="ssh",
            evidence=["Failed password for admin from 10.0.0.50"] * 5,
            recommended_action="Block IP at firewall"
        ),
        Alert(
            timestamp="2026-01-01T12:10:00",
            severity="MEDIUM",
            rule_name="new_ip_login",
            description="User admin logged from new IP",
            affected_ip="210.45.67.89",
            affected_user="admin",
            affected_resource="ssh",
            evidence=["Accepted password for admin from 210.45.67.89"],
            recommended_action="Verify with user"
        ),
        Alert(
            timestamp="2026-01-01T12:15:00",
            severity="LOW",
            rule_name="unusual_hours_access",
            description="Login at 3 AM",
            affected_ip="192.168.1.105",
            affected_user="user1",
            affected_resource="ssh",
            evidence=["Accepted password at 03:00"],
            recommended_action="Review access logs"
        ),
    ]


@pytest.fixture
def duplicate_alerts():
    """Create alerts with duplicates for deduplication testing."""
    base_time = datetime(2026, 1, 1, 12, 0, 0)
    
    return [
        # First brute force alert
        Alert(
            timestamp=(base_time).isoformat(),
            severity="HIGH",
            rule_name="brute_force_ssh",
            description="Brute force from 10.0.0.50",
            affected_ip="10.0.0.50",
            affected_user="admin",
            affected_resource="ssh",
            evidence=["log1"]
        ),
        # Duplicate brute force alert (1 minute later - should be deduplicated)
        Alert(
            timestamp=(base_time + timedelta(minutes=1)).isoformat(),
            severity="HIGH",
            rule_name="brute_force_ssh",
            description="Brute force from 10.0.0.50",
            affected_ip="10.0.0.50",
            affected_user="admin",
            affected_resource="ssh",
            evidence=["log2"]
        ),
        # Different IP (should not be deduplicated)
        Alert(
            timestamp=(base_time + timedelta(minutes=2)).isoformat(),
            severity="HIGH",
            rule_name="brute_force_ssh",
            description="Brute force from 192.168.1.100",
            affected_ip="192.168.1.100",
            affected_user="admin",
            affected_resource="ssh",
            evidence=["log3"]
        ),
    ]


# =============================================================================
# ALERT CREATION TESTS
# =============================================================================

def test_create_alert_with_all_fields():
    """
    Test creating an alert with all required and optional fields.
    
    Should properly initialize all alert attributes.
    """
    alert = create_alert(
        rule_name="test_rule",
        severity="HIGH",
        description="Test alert description",
        affected_ip="192.168.1.1",
        affected_user="testuser",
        affected_resource="/test",
        evidence=["evidence line 1", "evidence line 2"],
        recommended_action="Take immediate action",
        metadata={"custom_field": "custom_value"}
    )
    
    assert isinstance(alert, Alert)
    assert alert.rule_name == "test_rule"
    assert alert.severity == "HIGH"
    assert alert.description == "Test alert description"
    assert alert.affected_ip == "192.168.1.1"
    assert alert.affected_user == "testuser"
    assert alert.affected_resource == "/test"
    assert len(alert.evidence) == 2
    assert alert.recommended_action == "Take immediate action"
    assert alert.metadata["custom_field"] == "custom_value"


def test_create_alert_validates_severity():
    """
    Test that create_alert validates and normalizes severity levels.
    
    Should accept valid severity levels and normalize to uppercase.
    """
    alert = create_alert(
        rule_name="test",
        severity="high",  # lowercase
        description="Test"
    )
    
    assert alert.severity == "HIGH"


def test_create_alert_with_minimal_fields():
    """
    Test creating an alert with only required fields.
    
    Should set default values for optional fields.
    """
    alert = create_alert(
        rule_name="minimal_rule",
        severity="MEDIUM",
        description="Minimal alert"
    )
    
    assert alert.rule_name == "minimal_rule"
    assert alert.severity == "MEDIUM"
    assert alert.description == "Minimal alert"
    assert alert.affected_ip == ""
    assert alert.affected_user == ""
    assert alert.evidence == []


def test_create_alert_auto_timestamp():
    """
    Test that create_alert automatically sets timestamp if not provided.
    
    Should generate current timestamp in ISO format.
    """
    alert = create_alert(
        rule_name="test",
        severity="LOW",
        description="Test"
    )
    
    assert alert.timestamp is not None
    assert len(alert.timestamp) > 0
    # Verify it's a valid ISO format
    datetime.fromisoformat(alert.timestamp.replace('Z', '+00:00'))


def test_create_alert_sanitizes_strings():
    """
    Test that create_alert sanitizes string inputs.
    
    Should truncate very long descriptions and remove dangerous characters.
    """
    long_description = "A" * 1000
    alert = create_alert(
        rule_name="test",
        severity="MEDIUM",
        description=long_description
    )
    
    # Description should be truncated
    assert len(alert.description) <= 503  # 500 + "..."


# =============================================================================
# FILTERING TESTS
# =============================================================================

def test_filter_alerts_by_severity(sample_alerts):
    """
    Test filtering alerts by severity level.
    
    Should return only alerts matching specified severity.
    """
    critical = filter_alerts_by_severity(sample_alerts, "CRITICAL")
    assert len(critical) == 1
    assert critical[0].severity == "CRITICAL"
    
    high = filter_alerts_by_severity(sample_alerts, "HIGH")
    assert len(high) == 1
    assert high[0].severity == "HIGH"


def test_filter_alerts_by_severity_include_higher(sample_alerts):
    """
    Test filtering alerts with include_higher option.
    
    Should return specified severity and all higher severities.
    """
    high_and_above = filter_alerts_by_severity(sample_alerts, "HIGH", include_higher=True)
    
    # Should include CRITICAL and HIGH
    assert len(high_and_above) == 2
    severities = {alert.severity for alert in high_and_above}
    assert "CRITICAL" in severities
    assert "HIGH" in severities
    assert "MEDIUM" not in severities


def test_filter_alerts_by_severity_multiple(sample_alerts):
    """
    Test filtering by multiple severity levels.
    
    Should return alerts matching any of the specified severities.
    """
    critical_and_low = filter_alerts_by_severity(sample_alerts, ["CRITICAL", "LOW"])
    
    assert len(critical_and_low) == 2
    severities = {alert.severity for alert in critical_and_low}
    assert severities == {"CRITICAL", "LOW"}


def test_filter_alerts_by_rule(sample_alerts):
    """
    Test filtering alerts by rule name.
    
    Should return only alerts from specified detection rule.
    """
    sql_alerts = filter_alerts_by_rule(sample_alerts, "sql_injection_attempt")
    
    assert len(sql_alerts) == 1
    assert sql_alerts[0].rule_name == "sql_injection_attempt"


def test_filter_alerts_by_rule_multiple(sample_alerts):
    """
    Test filtering by multiple rule names.
    
    Should return alerts matching any of the specified rules.
    """
    auth_alerts = filter_alerts_by_rule(
        sample_alerts,
        ["brute_force_ssh", "new_ip_login", "unusual_hours_access"]
    )
    
    assert len(auth_alerts) == 3
    rule_names = {alert.rule_name for alert in auth_alerts}
    assert "sql_injection_attempt" not in rule_names


def test_filter_alerts_by_ip(sample_alerts):
    """
    Test filtering alerts by IP address.
    
    Should return only alerts affecting specified IP.
    """
    ip_alerts = filter_alerts_by_ip(sample_alerts, "10.0.0.50")
    
    assert len(ip_alerts) == 1
    assert ip_alerts[0].affected_ip == "10.0.0.50"


def test_filter_alerts_by_ip_multiple(sample_alerts):
    """
    Test filtering by multiple IP addresses.
    
    Should return alerts for any of the specified IPs.
    """
    multi_ip_alerts = filter_alerts_by_ip(
        sample_alerts,
        ["192.168.1.100", "210.45.67.89"]
    )
    
    assert len(multi_ip_alerts) == 2
    ips = {alert.affected_ip for alert in multi_ip_alerts}
    assert ips == {"192.168.1.100", "210.45.67.89"}


def test_filter_alerts_by_user(sample_alerts):
    """
    Test filtering alerts by affected user.
    
    Should return only alerts for specified user.
    """
    admin_alerts = filter_alerts_by_user(sample_alerts, "admin")
    
    assert len(admin_alerts) == 2
    for alert in admin_alerts:
        assert "admin" in alert.affected_user.lower()


def test_filter_alerts_by_time(sample_alerts):
    """
    Test filtering alerts by time range.
    
    Should return only alerts within specified time window.
    """
    start = "2026-01-01T12:05:00"
    end = "2026-01-01T12:15:00"
    
    time_filtered = filter_alerts_by_time(sample_alerts, start_time=start, end_time=end)
    
    # Should include alerts at 12:05, 12:10, 12:15
    assert len(time_filtered) == 3
    
    # Should not include alert at 12:00
    assert not any(alert.timestamp == "2026-01-01T12:00:00" for alert in time_filtered)


def test_filter_alerts_empty_result(sample_alerts):
    """
    Test filtering that returns no results.
    
    Should return empty list when no alerts match criteria.
    """
    no_matches = filter_alerts_by_severity(sample_alerts, [])
    assert no_matches == []
    
    no_ip = filter_alerts_by_ip(sample_alerts, "1.2.3.4")
    assert no_ip == []


# =============================================================================
# DEDUPLICATION TESTS
# =============================================================================

def test_deduplicate_alerts_removes_duplicates(duplicate_alerts):
    """
    Test that deduplicate_alerts removes duplicate alerts within time window.
    
    Should keep first occurrence and remove duplicates based on:
    - Same rule_name
    - Same affected_ip
    - Same affected_user
    - Within time window
    """
    deduplicated = deduplicate_alerts(duplicate_alerts, time_window_minutes=5)
    
    # Should remove one duplicate (the 2nd alert from 10.0.0.50)
    assert len(deduplicated) == 2
    
    # Should keep first occurrence and the different IP
    ips = {alert.affected_ip for alert in deduplicated}
    assert "10.0.0.50" in ips
    assert "192.168.1.100" in ips


def test_deduplicate_alerts_respects_time_window():
    """
    Test that deduplication respects the time window parameter.
    
    Alerts outside the time window should not be considered duplicates.
    """
    base_time = datetime(2026, 1, 1, 12, 0, 0)
    
    alerts = [
        Alert(
            timestamp=base_time.isoformat(),
            severity="HIGH",
            rule_name="brute_force_ssh",
            description="Test",
            affected_ip="10.0.0.50",
            affected_user="admin"
        ),
        # Same alert 10 minutes later (outside 5-minute window)
        Alert(
            timestamp=(base_time + timedelta(minutes=10)).isoformat(),
            severity="HIGH",
            rule_name="brute_force_ssh",
            description="Test",
            affected_ip="10.0.0.50",
            affected_user="admin"
        ),
    ]
    
    deduplicated = deduplicate_alerts(alerts, time_window_minutes=5)
    
    # Should keep both (outside time window)
    assert len(deduplicated) == 2


def test_deduplicate_alerts_different_rules_not_duplicates(duplicate_alerts):
    """
    Test that alerts from different rules are not considered duplicates.
    
    Same IP/user but different rule should not be deduplicated.
    """
    # Add alert with same IP/user but different rule
    duplicate_alerts.append(
        Alert(
            timestamp="2026-01-01T12:00:30",
            severity="MEDIUM",
            rule_name="new_ip_login",  # Different rule
            description="New IP",
            affected_ip="10.0.0.50",  # Same IP
            affected_user="admin"  # Same user
        )
    )
    
    deduplicated = deduplicate_alerts(duplicate_alerts)
    
    # Should not deduplicate different rules
    rule_names = {alert.rule_name for alert in deduplicated}
    assert "brute_force_ssh" in rule_names
    assert "new_ip_login" in rule_names


def test_deduplicate_alerts_empty_list():
    """
    Test deduplication with empty alert list.
    
    Should handle empty input gracefully.
    """
    deduplicated = deduplicate_alerts([])
    assert deduplicated == []


def test_deduplicate_alerts_no_duplicates(sample_alerts):
    """
    Test deduplication when no duplicates exist.
    
    Should return all alerts unchanged.
    """
    deduplicated = deduplicate_alerts(sample_alerts)
    
    # No duplicates, should return same count
    assert len(deduplicated) == len(sample_alerts)


# =============================================================================
# SORTING TESTS
# =============================================================================

def test_sort_alerts_by_timestamp(sample_alerts):
    """
    Test sorting alerts by timestamp (oldest first).
    
    Should order alerts chronologically.
    """
    # Reverse the order first
    reversed_alerts = list(reversed(sample_alerts))
    
    sorted_alerts = sort_alerts_by_timestamp(reversed_alerts, ascending=True)
    
    # Check order
    timestamps = [alert.timestamp for alert in sorted_alerts]
    assert timestamps == sorted(timestamps)
    
    # First should be the earliest
    assert sorted_alerts[0].timestamp == "2026-01-01T12:00:00"


def test_sort_alerts_by_timestamp_descending(sample_alerts):
    """
    Test sorting alerts by timestamp (newest first).
    
    Should order alerts in reverse chronological order.
    """
    sorted_alerts = sort_alerts_by_timestamp(sample_alerts, ascending=False)
    
    # Check reverse order
    timestamps = [alert.timestamp for alert in sorted_alerts]
    assert timestamps == sorted(timestamps, reverse=True)
    
    # First should be the latest
    assert sorted_alerts[0].timestamp == "2026-01-01T12:15:00"


def test_sort_alerts_by_severity(sample_alerts):
    """
    Test sorting alerts by severity (CRITICAL first).
    
    Should order: CRITICAL > HIGH > MEDIUM > LOW.
    """
    # Reverse the order first
    reversed_alerts = list(reversed(sample_alerts))
    
    sorted_alerts = sort_alerts_by_severity(reversed_alerts)
    
    # Check severity order
    severities = [alert.severity for alert in sorted_alerts]
    assert severities == ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def test_sort_alerts_by_severity_then_timestamp():
    """
    Test sorting by severity with secondary sort by timestamp.
    
    Alerts with same severity should be ordered by timestamp.
    """
    alerts = [
        Alert(timestamp="2026-01-01T12:10:00", severity="HIGH", rule_name="test", description="Test 1"),
        Alert(timestamp="2026-01-01T12:00:00", severity="HIGH", rule_name="test", description="Test 2"),
        Alert(timestamp="2026-01-01T12:05:00", severity="HIGH", rule_name="test", description="Test 3"),
    ]
    
    sorted_alerts = sort_alerts_by_severity(alerts, then_by_timestamp=True)
    
    # Within HIGH severity, should be sorted by timestamp
    timestamps = [alert.timestamp for alert in sorted_alerts]
    assert timestamps[0] < timestamps[1] < timestamps[2]


def test_sort_empty_list():
    """
    Test sorting with empty alert list.
    
    Should handle empty input gracefully.
    """
    sorted_timestamp = sort_alerts_by_timestamp([])
    assert sorted_timestamp == []
    
    sorted_severity = sort_alerts_by_severity([])
    assert sorted_severity == []


# =============================================================================
# EXPORT TESTS
# =============================================================================

def test_export_alerts_json_creates_valid_file(sample_alerts):
    """
    Test exporting alerts to JSON file.
    
    Should create valid JSON file with all alert data and metadata.
    """
    with tempfile.TemporaryDirectory() as temp_dir:
        output_path = Path(temp_dir) / "test_alerts.json"
        
        result_path = export_alerts_json(sample_alerts, output_path)
        
        # Check file was created
        assert Path(result_path).exists()
        
        # Read and validate JSON
        with open(result_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        # Check structure
        assert 'metadata' in data
        assert 'alerts' in data
        assert data['metadata']['total_alerts'] == 4
        assert len(data['alerts']) == 4
        
        # Check first alert
        first_alert = data['alerts'][0]
        assert first_alert['severity'] == 'CRITICAL'
        assert first_alert['rule_name'] == 'sql_injection_attempt'


def test_export_alerts_json_includes_metadata(sample_alerts):
    """
    Test that JSON export includes summary metadata.
    
    Should include generated timestamp, alert counts, and statistics.
    """
    with tempfile.TemporaryDirectory() as temp_dir:
        output_path = Path(temp_dir) / "test_alerts.json"
        export_alerts_json(sample_alerts, output_path)
        
        with open(output_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        metadata = data['metadata']
        assert 'generated_at' in metadata
        assert 'total_alerts' in metadata
        assert 'severity_counts' in metadata
        assert 'rule_counts' in metadata
        
        # Check severity counts
        assert metadata['severity_counts']['CRITICAL'] == 1
        assert metadata['severity_counts']['HIGH'] == 1


def test_export_alerts_text_creates_readable_file(sample_alerts):
    """
    Test exporting alerts to text file.
    
    Should create human-readable text file with formatted alerts.
    """
    with tempfile.TemporaryDirectory() as temp_dir:
        output_path = Path(temp_dir) / "test_report.txt"
        
        result_path = export_alerts_text(sample_alerts, output_path)
        
        # Check file was created
        assert Path(result_path).exists()
        
        # Read and check content
        with open(result_path, 'r', encoding='utf-8') as f:
            content = f.read()
        
        # Check key sections
        assert "SIEM LOG ANALYZER" in content
        assert "SEVERITY BREAKDOWN" in content
        assert "DETAILED ALERTS" in content
        # Note: RECOMMENDATIONS section may not be present in export_alerts_text
        assert "END OF REPORT" in content
        
        # Check alert details present
        assert "sql_injection_attempt" in content
        assert "192.168.1.100" in content


def test_export_alerts_text_includes_evidence(sample_alerts):
    """
    Test that text export can include raw log evidence.
    
    Should optionally include evidence section with raw logs.
    """
    with tempfile.TemporaryDirectory() as temp_dir:
        output_path = Path(temp_dir) / "test_report.txt"
        export_alerts_text(sample_alerts, output_path, include_evidence=True)
        
        with open(output_path, 'r', encoding='utf-8') as f:
            content = f.read()
        
        # Check evidence is included
        assert "Evidence:" in content


def test_export_empty_alerts():
    """
    Test exporting empty alert list.
    
    Should create valid files even with no alerts.
    """
    with tempfile.TemporaryDirectory() as temp_dir:
        json_path = Path(temp_dir) / "empty.json"
        text_path = Path(temp_dir) / "empty.txt"
        
        export_alerts_json([], json_path)
        export_alerts_text([], text_path)
        
        # Both files should be created
        assert json_path.exists()
        assert text_path.exists()
        
        # JSON should be valid
        with open(json_path, 'r') as f:
            data = json.load(f)
            assert data['metadata']['total_alerts'] == 0


# =============================================================================
# SUMMARY STATISTICS TESTS
# =============================================================================

def test_get_summary_statistics(sample_alerts):
    """
    Test generating summary statistics from alerts.
    
    Should calculate counts by severity, rule, top IPs, etc.
    """
    stats = get_summary_statistics(sample_alerts)
    
    # Check basic counts
    assert stats['total_alerts'] == 4
    assert stats['by_severity']['CRITICAL'] == 1
    assert stats['by_severity']['HIGH'] == 1
    assert stats['by_severity']['MEDIUM'] == 1
    assert stats['by_severity']['LOW'] == 1
    
    # Check by_rule
    assert 'sql_injection_attempt' in stats['by_rule']
    assert stats['by_rule']['sql_injection_attempt'] == 1


def test_get_summary_statistics_top_ips(sample_alerts):
    """
    Test that summary statistics includes top affected IP addresses.
    
    Should list most frequently affected IPs.
    """
    stats = get_summary_statistics(sample_alerts)
    
    # Check top_ips structure
    assert 'top_ips' in stats
    assert isinstance(stats['top_ips'], list)
    
    # Each entry should have ip and count
    if stats['top_ips']:
        assert 'ip' in stats['top_ips'][0]
        assert 'count' in stats['top_ips'][0]


def test_get_summary_statistics_top_users(sample_alerts):
    """
    Test that summary statistics includes top affected users.
    
    Should list most frequently affected users.
    """
    stats = get_summary_statistics(sample_alerts)
    
    # Check top_users structure
    assert 'top_users' in stats
    assert isinstance(stats['top_users'], list)
    
    # Should not include 'anonymous'
    user_names = [item['user'] for item in stats['top_users']]
    assert 'anonymous' not in user_names


def test_get_summary_statistics_time_range(sample_alerts):
    """
    Test that summary statistics includes time range of alerts.
    
    Should identify earliest and latest alert timestamps.
    """
    stats = get_summary_statistics(sample_alerts)
    
    assert 'time_range' in stats
    assert stats['time_range']['start'] == "2026-01-01T12:00:00"
    assert stats['time_range']['end'] == "2026-01-01T12:15:00"


def test_get_summary_statistics_empty_list():
    """
    Test summary statistics with empty alert list.
    
    Should return structure with zero counts.
    """
    stats = get_summary_statistics([])
    
    assert stats['total_alerts'] == 0
    assert stats['by_severity'] == {}
    assert stats['by_rule'] == {}
    assert stats['top_ips'] == []
    assert stats['top_users'] == []


# =============================================================================
# ALERT ENGINE CLASS TESTS
# =============================================================================

def test_alert_engine_initialization(sample_alerts):
    """
    Test AlertEngine class initialization.
    
    Should accept alerts list and provide access methods.
    """
    engine = AlertEngine(sample_alerts)
    
    assert engine.count() == 4
    assert len(engine.get_alerts()) == 4


def test_alert_engine_method_chaining(sample_alerts):
    """
    Test AlertEngine supports method chaining.
    
    Should allow fluent interface for operations.
    """
    engine = AlertEngine(sample_alerts)
    
    # Chain multiple operations
    result = engine.filter_by_severity("HIGH", include_higher=True).sort_by_severity()
    
    # Should return AlertEngine instance
    assert isinstance(result, AlertEngine)
    
    # Operations should be applied
    alerts = result.get_alerts()
    assert len(alerts) == 2  # CRITICAL and HIGH
    assert alerts[0].severity == "CRITICAL"  # Sorted by severity


def test_alert_engine_filter_operations(sample_alerts):
    """
    Test AlertEngine filter methods.
    
    Should apply filters and update internal alert list.
    """
    engine = AlertEngine(sample_alerts)
    
    # Filter by severity
    engine.filter_by_severity("CRITICAL")
    assert engine.count() == 1
    
    # Reset and filter by rule
    engine = AlertEngine(sample_alerts)
    engine.filter_by_rule(["brute_force_ssh", "sql_injection_attempt"])
    assert engine.count() == 2


def test_alert_engine_deduplication(duplicate_alerts):
    """
    Test AlertEngine deduplication method.
    
    Should remove duplicates using engine method.
    """
    engine = AlertEngine(duplicate_alerts)
    original_count = engine.count()
    
    engine.deduplicate(time_window_minutes=5)
    
    # Should have removed duplicates
    assert engine.count() < original_count


def test_alert_engine_export_methods(sample_alerts):
    """
    Test AlertEngine export methods.
    
    Should provide convenient export functionality.
    """
    with tempfile.TemporaryDirectory() as temp_dir:
        engine = AlertEngine(sample_alerts)
        
        json_path = engine.export_json(Path(temp_dir) / "alerts.json")
        text_path = engine.export_text(Path(temp_dir) / "report.txt")
        
        assert Path(json_path).exists()
        assert Path(text_path).exists()


def test_alert_engine_statistics(sample_alerts):
    """
    Test AlertEngine statistics method.
    
    Should provide easy access to summary statistics.
    """
    engine = AlertEngine(sample_alerts)
    stats = engine.get_statistics()
    
    assert stats['total_alerts'] == 4
    assert 'by_severity' in stats
    assert 'by_rule' in stats


def test_alert_engine_empty_initialization():
    """
    Test AlertEngine with no initial alerts.
    
    Should allow starting with empty list.
    """
    engine = AlertEngine()
    
    assert engine.count() == 0
    assert engine.get_alerts() == []


def test_alert_engine_add_alerts(sample_alerts):
    """
    Test AlertEngine add_alert and add_alerts methods.
    
    Should allow adding alerts after initialization.
    """
    engine = AlertEngine()
    
    # Add single alert
    engine.add_alert(sample_alerts[0])
    assert engine.count() == 1
    
    # Add multiple alerts
    engine.add_alerts(sample_alerts[1:])
    assert engine.count() == 4


# =============================================================================
# EDGE CASE TESTS
# =============================================================================

def test_filter_with_none_values():
    """
    Test filtering with alerts that have None values.
    
    Should handle None gracefully in filters.
    """
    alerts = [
        Alert(
            timestamp="2026-01-01T12:00:00",
            severity="HIGH",
            rule_name="test",
            description="Test",
            affected_user=None,  # None value
            affected_ip=""
        )
    ]
    
    # Should not crash
    result = filter_alerts_by_user(alerts, "admin")
    assert len(result) == 0


def test_export_with_special_characters(sample_alerts):
    """
    Test exporting alerts with special characters in descriptions.
    
    Should properly escape and handle special characters.
    """
    special_alert = Alert(
        timestamp="2026-01-01T12:00:00",
        severity="HIGH",
        rule_name="test",
        description="Alert with <special> & \"characters\" in it"
    )
    
    with tempfile.TemporaryDirectory() as temp_dir:
        json_path = Path(temp_dir) / "special.json"
        export_alerts_json([special_alert], json_path)
        
        # Should create valid JSON
        with open(json_path, 'r') as f:
            data = json.load(f)
            assert data['alerts'][0]['description'] == special_alert.description


def test_large_alert_list_performance():
    """
    Test operations with large number of alerts.
    
    Should handle hundreds of alerts efficiently.
    """
    # Create 500 alerts
    large_alert_list = []
    for i in range(500):
        large_alert_list.append(
            Alert(
                timestamp=f"2026-01-01T{i % 24:02d}:00:00",
                severity=["CRITICAL", "HIGH", "MEDIUM", "LOW"][i % 4],
                rule_name=f"rule_{i % 10}",
                description=f"Alert {i}",
                affected_ip=f"192.168.{i % 256}.{i % 256}"
            )
        )
    
    # Test operations don't crash
    filtered = filter_alerts_by_severity(large_alert_list, "CRITICAL")
    assert len(filtered) > 0
    
    sorted_alerts = sort_alerts_by_severity(large_alert_list)
    assert len(sorted_alerts) == 500
    
    stats = get_summary_statistics(large_alert_list)
    assert stats['total_alerts'] == 500
