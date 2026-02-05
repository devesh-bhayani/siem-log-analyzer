"""
SIEM Log Analyzer - Source Package

This package contains the core modules for parsing security logs,
detecting anomalies, generating alerts, and creating reports.

Modules:
    - log_parser: Parse various log formats (Apache, SSH, Windows)
    - anomaly_detector: Detect suspicious patterns and threats
    - alert_engine: Create and manage security alerts
    - report_generator: Generate HTML and text reports
    - utils: Helper functions and utilities
"""

from .log_parser import (
    parse_apache_logs,
    parse_ssh_logs,
    normalize_dataframe,
    load_all_logs,
)

from .anomaly_detector import (
    Alert,
    detect_brute_force,
    detect_new_ip_login,
    detect_error_spike,
    detect_unusual_hours,
    detect_sql_injection,
    apply_all_rules,
)

from .alert_engine import (
    AlertEngine,
    create_alert,
    filter_alerts_by_severity,
    filter_alerts_by_rule,
    filter_alerts_by_ip,
    deduplicate_alerts,
    sort_alerts_by_timestamp,
    sort_alerts_by_severity,
    export_alerts_json,
    export_alerts_text,
    get_summary_statistics,
)

from .utils import (
    load_config,
    get_project_root,
    get_output_path,
    timestamp_to_datetime,
    get_time_difference_minutes,
    is_off_hours,
    is_sql_injection_payload,
    normalize_ip_address,
    validate_ip_address,
    is_private_ip,
)

from .report_generator import (
    generate_html_report,
    generate_text_report,
    print_console_report,
    create_summary_statistics,
)

from .geoip_lookup import (
    GeoIPLookup,
    GeoLocation,
    lookup_ip,
    enrich_with_geo,
    is_high_risk_country,
    get_geoip_lookup,
)

__version__ = "1.1.0"
__author__ = "SIEM Log Analyzer Team"

