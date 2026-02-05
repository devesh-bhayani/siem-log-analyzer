"""
SIEM Log Analyzer - Report Generator Module

This module generates professional security analysis reports in multiple formats:
- HTML: Interactive, color-coded dashboard with charts and evidence
- Text: Plain text summary for command-line and logging

Features:
    - Executive summary with key metrics
    - Severity-coded alert tables
    - Statistical visualizations
    - Forensic evidence sections
    - Timeline analysis
    - Recommendations

Example Usage:
    >>> from src.report_generator import generate_html_report, generate_text_report
    >>> from src.anomaly_detector import apply_all_rules
    >>> 
    >>> alerts = apply_all_rules(logs)
    >>> generate_html_report(alerts, logs, "output/report.html")
    >>> generate_text_report(alerts, "output/report.txt")
"""

import json
import logging
from pathlib import Path
from datetime import datetime
from typing import List, Optional, Dict, Any, Union
from collections import Counter

import pandas as pd

# Import from other modules
try:
    from .anomaly_detector import Alert
    from .alert_engine import get_summary_statistics, sort_alerts_by_severity
    from .utils import get_output_path, get_project_root, format_timestamp
except ImportError:
    from anomaly_detector import Alert
    from alert_engine import get_summary_statistics, sort_alerts_by_severity
    from utils import get_output_path, get_project_root, format_timestamp

# Try to import Jinja2 for HTML templating
try:
    from jinja2 import Environment, FileSystemLoader, select_autoescape
    JINJA2_AVAILABLE = True
except ImportError:
    JINJA2_AVAILABLE = False
    logging.warning("Jinja2 not installed. HTML reports will use built-in templates.")

# Configure module logger
logger = logging.getLogger(__name__)


# =============================================================================
# CONSTANTS
# =============================================================================

SEVERITY_COLORS = {
    'CRITICAL': '#dc2626',  # Red
    'HIGH': '#ea580c',      # Orange
    'MEDIUM': '#eab308',    # Yellow
    'LOW': '#3b82f6'        # Blue
}

SEVERITY_BG_COLORS = {
    'CRITICAL': 'rgba(220, 38, 38, 0.15)',
    'HIGH': 'rgba(234, 88, 12, 0.15)',
    'MEDIUM': 'rgba(234, 179, 8, 0.15)',
    'LOW': 'rgba(59, 130, 246, 0.15)'
}

SEVERITY_ICONS = {
    'CRITICAL': '🔴',
    'HIGH': '🟠',
    'MEDIUM': '🟡',
    'LOW': '🔵'
}


# =============================================================================
# STATISTICS HELPERS
# =============================================================================

def create_summary_statistics(
    alerts: List[Alert],
    logs_df: Optional[pd.DataFrame] = None
) -> Dict[str, Any]:
    """
    Create comprehensive summary statistics for the report.
    
    Args:
        alerts: List of Alert objects
        logs_df: Optional DataFrame with parsed logs for additional stats
    
    Returns:
        Dictionary containing all summary statistics
    """
    stats = get_summary_statistics(alerts)
    
    # Add log statistics if available
    if logs_df is not None and not logs_df.empty:
        stats['log_stats'] = {
            'total_entries': len(logs_df),
            'log_types': logs_df['log_type'].value_counts().to_dict() if 'log_type' in logs_df.columns else {},
            'unique_ips': logs_df['source_ip'].nunique() if 'source_ip' in logs_df.columns else 0,
            'unique_users': logs_df['user'].nunique() if 'user' in logs_df.columns else 0,
            'time_range': {
                'start': logs_df['timestamp'].min().isoformat() if 'timestamp' in logs_df.columns and not logs_df['timestamp'].isna().all() else None,
                'end': logs_df['timestamp'].max().isoformat() if 'timestamp' in logs_df.columns and not logs_df['timestamp'].isna().all() else None
            }
        }
    
    # Calculate percentages for charts
    total = stats['total_alerts']
    if total > 0:
        stats['severity_percentages'] = {
            sev: round(count / total * 100, 1)
            for sev, count in stats['by_severity'].items()
        }
    else:
        stats['severity_percentages'] = {sev: 0 for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']}
    
    # Risk score calculation
    weights = {'CRITICAL': 10, 'HIGH': 5, 'MEDIUM': 2, 'LOW': 1}
    risk_score = sum(
        stats['by_severity'].get(sev, 0) * weight
        for sev, weight in weights.items()
    )
    max_possible = total * 10 if total > 0 else 1
    stats['risk_score'] = min(100, round(risk_score / max_possible * 100))
    stats['risk_level'] = (
        'CRITICAL' if stats['risk_score'] >= 75 else
        'HIGH' if stats['risk_score'] >= 50 else
        'MEDIUM' if stats['risk_score'] >= 25 else
        'LOW'
    )
    
    return stats


def get_timeline_data(alerts: List[Alert]) -> List[Dict[str, Any]]:
    """
    Generate timeline data for visualization.
    
    Args:
        alerts: List of Alert objects
    
    Returns:
        List of timeline entries grouped by hour
    """
    timeline = {}
    
    for alert in alerts:
        try:
            dt = datetime.fromisoformat(alert.timestamp.replace('Z', '+00:00'))
            hour_key = dt.strftime('%Y-%m-%d %H:00')
            
            if hour_key not in timeline:
                timeline[hour_key] = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'total': 0}
            
            timeline[hour_key][alert.severity] += 1
            timeline[hour_key]['total'] += 1
        except (ValueError, AttributeError):
            continue
    
    # Convert to sorted list
    return [
        {'time': k, **v}
        for k, v in sorted(timeline.items())
    ]


# =============================================================================
# HTML REPORT GENERATION
# =============================================================================

def get_html_template() -> str:
    """
    Return the built-in HTML template for reports.
    
    This template is used when Jinja2 external templates are not available.
    """
    return '''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SIEM Log Analyzer - Security Report</title>
    <style>
        /* CSS Variables */
        :root {
            --bg-primary: #0f172a;
            --bg-secondary: #1e293b;
            --bg-tertiary: #334155;
            --text-primary: #f1f5f9;
            --text-secondary: #94a3b8;
            --text-muted: #64748b;
            --accent: #06b6d4;
            --accent-glow: rgba(6, 182, 212, 0.3);
            --border: #475569;
            --critical: #dc2626;
            --critical-bg: rgba(220, 38, 38, 0.15);
            --high: #ea580c;
            --high-bg: rgba(234, 88, 12, 0.15);
            --medium: #eab308;
            --medium-bg: rgba(234, 179, 8, 0.15);
            --low: #3b82f6;
            --low-bg: rgba(59, 130, 246, 0.15);
            --success: #22c55e;
        }
        
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        
        body {
            font-family: 'Segoe UI', 'SF Pro Display', -apple-system, BlinkMacSystemFont, sans-serif;
            background: var(--bg-primary);
            color: var(--text-primary);
            line-height: 1.6;
            min-height: 100vh;
        }
        
        /* Header */
        .header {
            background: linear-gradient(135deg, var(--bg-secondary) 0%, var(--bg-primary) 100%);
            border-bottom: 1px solid var(--border);
            padding: 2rem;
            position: relative;
            overflow: hidden;
        }
        
        .header::before {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            height: 3px;
            background: linear-gradient(90deg, var(--critical), var(--high), var(--medium), var(--accent));
        }
        
        .header-content {
            max-width: 1400px;
            margin: 0 auto;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 1rem;
        }
        
        .logo {
            display: flex;
            align-items: center;
            gap: 1rem;
        }
        
        .logo-icon {
            width: 48px;
            height: 48px;
            background: linear-gradient(135deg, var(--accent), var(--critical));
            border-radius: 12px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 24px;
            box-shadow: 0 4px 20px var(--accent-glow);
        }
        
        .logo h1 {
            font-size: 1.75rem;
            font-weight: 700;
            background: linear-gradient(135deg, var(--text-primary), var(--accent));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
        }
        
        .logo p {
            color: var(--text-secondary);
            font-size: 0.875rem;
        }
        
        .report-meta {
            text-align: right;
            color: var(--text-secondary);
            font-size: 0.875rem;
        }
        
        .report-meta strong {
            color: var(--text-primary);
        }
        
        /* Main Content */
        .container {
            max-width: 1400px;
            margin: 0 auto;
            padding: 2rem;
        }
        
        /* Risk Score Banner */
        .risk-banner {
            background: var(--bg-secondary);
            border: 1px solid var(--border);
            border-radius: 16px;
            padding: 2rem;
            margin-bottom: 2rem;
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 2rem;
        }
        
        .risk-score {
            text-align: center;
        }
        
        .risk-circle {
            width: 120px;
            height: 120px;
            border-radius: 50%;
            background: conic-gradient(
                var(--accent) calc(var(--score) * 1%),
                var(--bg-tertiary) calc(var(--score) * 1%)
            );
            display: flex;
            align-items: center;
            justify-content: center;
            margin: 0 auto 1rem;
            position: relative;
        }
        
        .risk-circle::before {
            content: '';
            width: 90px;
            height: 90px;
            background: var(--bg-secondary);
            border-radius: 50%;
            position: absolute;
        }
        
        .risk-value {
            position: relative;
            z-index: 1;
            font-size: 2rem;
            font-weight: 700;
        }
        
        .risk-label {
            color: var(--text-secondary);
            font-size: 0.875rem;
            text-transform: uppercase;
            letter-spacing: 0.1em;
        }
        
        .stat-card {
            background: var(--bg-tertiary);
            border-radius: 12px;
            padding: 1.5rem;
            text-align: center;
        }
        
        .stat-value {
            font-size: 2.5rem;
            font-weight: 700;
            color: var(--accent);
        }
        
        .stat-label {
            color: var(--text-secondary);
            font-size: 0.875rem;
            margin-top: 0.5rem;
        }
        
        /* Severity Cards */
        .severity-grid {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 1rem;
            margin-bottom: 2rem;
        }
        
        @media (max-width: 768px) {
            .severity-grid {
                grid-template-columns: repeat(2, 1fr);
            }
        }
        
        .severity-card {
            background: var(--bg-secondary);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 1.5rem;
            text-align: center;
            position: relative;
            overflow: hidden;
            transition: transform 0.2s, box-shadow 0.2s;
        }
        
        .severity-card:hover {
            transform: translateY(-2px);
            box-shadow: 0 8px 25px rgba(0,0,0,0.3);
        }
        
        .severity-card::before {
            content: '';
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            height: 4px;
        }
        
        .severity-card.critical::before { background: var(--critical); }
        .severity-card.high::before { background: var(--high); }
        .severity-card.medium::before { background: var(--medium); }
        .severity-card.low::before { background: var(--low); }
        
        .severity-card.critical { background: var(--critical-bg); }
        .severity-card.high { background: var(--high-bg); }
        .severity-card.medium { background: var(--medium-bg); }
        .severity-card.low { background: var(--low-bg); }
        
        .severity-count {
            font-size: 3rem;
            font-weight: 700;
        }
        
        .severity-card.critical .severity-count { color: var(--critical); }
        .severity-card.high .severity-count { color: var(--high); }
        .severity-card.medium .severity-count { color: var(--medium); }
        .severity-card.low .severity-count { color: var(--low); }
        
        .severity-name {
            font-size: 0.875rem;
            text-transform: uppercase;
            letter-spacing: 0.1em;
            color: var(--text-secondary);
            margin-top: 0.5rem;
        }
        
        /* Section Styling */
        .section {
            background: var(--bg-secondary);
            border: 1px solid var(--border);
            border-radius: 16px;
            margin-bottom: 2rem;
            overflow: hidden;
        }
        
        .section-header {
            padding: 1.5rem 2rem;
            border-bottom: 1px solid var(--border);
            display: flex;
            justify-content: space-between;
            align-items: center;
        }
        
        .section-title {
            font-size: 1.25rem;
            font-weight: 600;
            display: flex;
            align-items: center;
            gap: 0.75rem;
        }
        
        .section-title-icon {
            width: 32px;
            height: 32px;
            background: var(--accent);
            border-radius: 8px;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        
        .section-content {
            padding: 2rem;
        }
        
        /* Alerts Table */
        .alerts-table {
            width: 100%;
            border-collapse: collapse;
        }
        
        .alerts-table th,
        .alerts-table td {
            padding: 1rem;
            text-align: left;
            border-bottom: 1px solid var(--border);
        }
        
        .alerts-table th {
            background: var(--bg-tertiary);
            color: var(--text-secondary);
            font-weight: 600;
            text-transform: uppercase;
            font-size: 0.75rem;
            letter-spacing: 0.05em;
        }
        
        .alerts-table tr:hover {
            background: rgba(255,255,255,0.02);
        }
        
        .severity-badge {
            display: inline-flex;
            align-items: center;
            gap: 0.5rem;
            padding: 0.375rem 0.75rem;
            border-radius: 9999px;
            font-size: 0.75rem;
            font-weight: 600;
            text-transform: uppercase;
        }
        
        .severity-badge.critical {
            background: var(--critical-bg);
            color: var(--critical);
            border: 1px solid var(--critical);
        }
        
        .severity-badge.high {
            background: var(--high-bg);
            color: var(--high);
            border: 1px solid var(--high);
        }
        
        .severity-badge.medium {
            background: var(--medium-bg);
            color: var(--medium);
            border: 1px solid var(--medium);
        }
        
        .severity-badge.low {
            background: var(--low-bg);
            color: var(--low);
            border: 1px solid var(--low);
        }
        
        .rule-name {
            font-family: 'Consolas', 'Monaco', monospace;
            background: var(--bg-tertiary);
            padding: 0.25rem 0.5rem;
            border-radius: 4px;
            font-size: 0.875rem;
        }
        
        .ip-address {
            font-family: 'Consolas', 'Monaco', monospace;
            color: var(--accent);
        }
        
        /* Evidence Block */
        .evidence-block {
            background: var(--bg-primary);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 1rem;
            margin-top: 1rem;
            font-family: 'Consolas', 'Monaco', monospace;
            font-size: 0.8rem;
            color: var(--text-secondary);
            overflow-x: auto;
            white-space: pre-wrap;
            word-break: break-all;
        }
        
        /* Charts */
        .chart-container {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
            gap: 2rem;
        }
        
        .chart-card {
            background: var(--bg-tertiary);
            border-radius: 12px;
            padding: 1.5rem;
        }
        
        .chart-title {
            font-size: 1rem;
            font-weight: 600;
            margin-bottom: 1rem;
            color: var(--text-secondary);
        }
        
        .bar-chart {
            display: flex;
            flex-direction: column;
            gap: 0.75rem;
        }
        
        .bar-item {
            display: flex;
            align-items: center;
            gap: 1rem;
        }
        
        .bar-label {
            width: 100px;
            font-size: 0.875rem;
            color: var(--text-secondary);
            flex-shrink: 0;
        }
        
        .bar-track {
            flex: 1;
            height: 24px;
            background: var(--bg-primary);
            border-radius: 4px;
            overflow: hidden;
        }
        
        .bar-fill {
            height: 100%;
            border-radius: 4px;
            transition: width 0.5s ease;
            display: flex;
            align-items: center;
            padding-left: 0.5rem;
            font-size: 0.75rem;
            font-weight: 600;
        }
        
        /* Top Items List */
        .top-list {
            list-style: none;
        }
        
        .top-list li {
            display: flex;
            justify-content: space-between;
            align-items: center;
            padding: 0.75rem 0;
            border-bottom: 1px solid var(--border);
        }
        
        .top-list li:last-child {
            border-bottom: none;
        }
        
        .top-list .rank {
            width: 24px;
            height: 24px;
            background: var(--accent);
            color: var(--bg-primary);
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 0.75rem;
            font-weight: 700;
            margin-right: 1rem;
        }
        
        .top-list .value {
            font-family: 'Consolas', 'Monaco', monospace;
            color: var(--accent);
        }
        
        .top-list .count {
            background: var(--bg-primary);
            padding: 0.25rem 0.75rem;
            border-radius: 9999px;
            font-size: 0.875rem;
            font-weight: 600;
        }
        
        /* Timeline */
        .timeline {
            position: relative;
            padding-left: 2rem;
        }
        
        .timeline::before {
            content: '';
            position: absolute;
            left: 0;
            top: 0;
            bottom: 0;
            width: 2px;
            background: var(--border);
        }
        
        .timeline-item {
            position: relative;
            padding-bottom: 1.5rem;
        }
        
        .timeline-item::before {
            content: '';
            position: absolute;
            left: -2rem;
            top: 0.5rem;
            width: 12px;
            height: 12px;
            background: var(--accent);
            border-radius: 50%;
            border: 2px solid var(--bg-secondary);
            transform: translateX(-5px);
        }
        
        .timeline-time {
            font-size: 0.875rem;
            color: var(--text-muted);
            margin-bottom: 0.5rem;
        }
        
        .timeline-content {
            background: var(--bg-tertiary);
            padding: 1rem;
            border-radius: 8px;
        }
        
        /* Recommendations */
        .recommendation {
            display: flex;
            gap: 1rem;
            padding: 1rem;
            background: var(--bg-tertiary);
            border-radius: 8px;
            margin-bottom: 1rem;
        }
        
        .recommendation-icon {
            width: 40px;
            height: 40px;
            background: var(--accent);
            border-radius: 8px;
            display: flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
        }
        
        .recommendation-content h4 {
            font-weight: 600;
            margin-bottom: 0.5rem;
        }
        
        .recommendation-content p {
            color: var(--text-secondary);
            font-size: 0.875rem;
        }
        
        /* Footer */
        .footer {
            text-align: center;
            padding: 2rem;
            color: var(--text-muted);
            font-size: 0.875rem;
            border-top: 1px solid var(--border);
            margin-top: 2rem;
        }
        
        /* Alert Detail Expansion */
        .alert-detail {
            display: none;
            background: var(--bg-primary);
            padding: 1.5rem;
            border-top: 1px solid var(--border);
        }
        
        .alert-row.expanded + .alert-detail {
            display: block;
        }
        
        .alert-row {
            cursor: pointer;
        }
        
        .expand-icon {
            transition: transform 0.2s;
        }
        
        .alert-row.expanded .expand-icon {
            transform: rotate(90deg);
        }
        
        /* Responsive */
        @media (max-width: 640px) {
            .header-content {
                flex-direction: column;
                text-align: center;
            }
            
            .report-meta {
                text-align: center;
            }
            
            .container {
                padding: 1rem;
            }
            
            .section-content {
                padding: 1rem;
            }
            
            .alerts-table {
                display: block;
                overflow-x: auto;
            }
        }
    </style>
</head>
<body>
    <!-- Header -->
    <header class="header">
        <div class="header-content">
            <div class="logo">
                <div class="logo-icon">🛡️</div>
                <div>
                    <h1>SIEM Log Analyzer</h1>
                    <p>Security Analysis Report</p>
                </div>
            </div>
            <div class="report-meta">
                <div><strong>Generated:</strong> {{generated_at}}</div>
                <div><strong>Analysis Period:</strong> {{time_range}}</div>
            </div>
        </div>
    </header>
    
    <!-- Main Content -->
    <main class="container">
        <!-- Risk Score Banner -->
        <div class="risk-banner">
            <div class="risk-score">
                <div class="risk-circle" style="--score: {{risk_score}}">
                    <span class="risk-value">{{risk_score}}</span>
                </div>
                <div class="risk-label">Risk Score</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{total_alerts}}</div>
                <div class="stat-label">Total Alerts</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{unique_ips}}</div>
                <div class="stat-label">Unique IPs</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{{logs_processed}}</div>
                <div class="stat-label">Logs Processed</div>
            </div>
        </div>
        
        <!-- Severity Cards -->
        <div class="severity-grid">
            <div class="severity-card critical">
                <div class="severity-count">{{critical_count}}</div>
                <div class="severity-name">Critical</div>
            </div>
            <div class="severity-card high">
                <div class="severity-count">{{high_count}}</div>
                <div class="severity-name">High</div>
            </div>
            <div class="severity-card medium">
                <div class="severity-count">{{medium_count}}</div>
                <div class="severity-name">Medium</div>
            </div>
            <div class="severity-card low">
                <div class="severity-count">{{low_count}}</div>
                <div class="severity-name">Low</div>
            </div>
        </div>
        
        <!-- Alerts by Rule Chart -->
        <div class="section">
            <div class="section-header">
                <div class="section-title">
                    <div class="section-title-icon">📊</div>
                    <span>Detection Statistics</span>
                </div>
            </div>
            <div class="section-content">
                <div class="chart-container">
                    <div class="chart-card">
                        <div class="chart-title">Alerts by Detection Rule</div>
                        <div class="bar-chart">
                            {{rule_bars}}
                        </div>
                    </div>
                    <div class="chart-card">
                        <div class="chart-title">Top Affected IP Addresses</div>
                        <ul class="top-list">
                            {{top_ips}}
                        </ul>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Alert Details Table -->
        <div class="section">
            <div class="section-header">
                <div class="section-title">
                    <div class="section-title-icon">🚨</div>
                    <span>Alert Details</span>
                </div>
            </div>
            <div class="section-content" style="padding: 0;">
                <table class="alerts-table">
                    <thead>
                        <tr>
                            <th>Severity</th>
                            <th>Timestamp</th>
                            <th>Rule</th>
                            <th>Description</th>
                            <th>IP Address</th>
                            <th>Country</th>
                            <th>User</th>
                        </tr>
                    </thead>
                    <tbody>
                        {{alert_rows}}
                    </tbody>
                </table>
            </div>
        </div>
        
        <!-- Forensics & Evidence -->
        <div class="section">
            <div class="section-header">
                <div class="section-title">
                    <div class="section-title-icon">🔍</div>
                    <span>Forensic Evidence</span>
                </div>
            </div>
            <div class="section-content">
                {{evidence_section}}
            </div>
        </div>
        
        <!-- Recommendations -->
        <div class="section">
            <div class="section-header">
                <div class="section-title">
                    <div class="section-title-icon">✅</div>
                    <span>Recommendations</span>
                </div>
            </div>
            <div class="section-content">
                {{recommendations}}
            </div>
        </div>
    </main>
    
    <!-- Footer -->
    <footer class="footer">
        <p>Generated by SIEM Log Analyzer v1.0.0 | {{generated_at}}</p>
        <p>This report is confidential and intended for security operations use only.</p>
    </footer>
    
    <script>
        // Toggle alert details
        document.querySelectorAll('.alert-row').forEach(row => {
            row.addEventListener('click', () => {
                row.classList.toggle('expanded');
            });
        });
    </script>
</body>
</html>'''


def generate_html_report(
    alerts: List[Alert],
    logs_df: Optional[pd.DataFrame] = None,
    output_file: Optional[Union[str, Path]] = None,
    title: str = "Security Analysis Report"
) -> str:
    """
    Generate a professional HTML security report.
    
    Creates a visually appealing, color-coded HTML report with:
    - Executive summary with risk score
    - Severity breakdown with visual cards
    - Interactive alerts table
    - Statistical charts
    - Forensic evidence section
    - Actionable recommendations
    
    Args:
        alerts: List of Alert objects to include
        logs_df: Optional DataFrame with parsed logs for additional statistics
        output_file: Output file path. If None, uses default output path.
        title: Report title
    
    Returns:
        Path to the generated HTML file
    
    Example:
        >>> html_path = generate_html_report(alerts, logs_df, "output/report.html")
        >>> print(f"Report saved to: {html_path}")
    """
    if output_file is None:
        output_file = get_output_path("analysis_report.html")
    else:
        output_file = Path(output_file)
    
    # Ensure output directory exists
    output_file.parent.mkdir(parents=True, exist_ok=True)
    
    # Get statistics
    stats = create_summary_statistics(alerts, logs_df)
    
    # Sort alerts by severity
    sorted_alerts = sort_alerts_by_severity(alerts)
    
    # Prepare template data
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Time range
    if stats.get('time_range', {}).get('start'):
        time_range = f"{stats['time_range']['start'][:16]} to {stats['time_range']['end'][:16]}"
    else:
        time_range = "N/A"
    
    # Log stats
    log_stats = stats.get('log_stats', {})
    unique_ips = log_stats.get('unique_ips', stats.get('top_ips', [{}]).__len__())
    logs_processed = log_stats.get('total_entries', 'N/A')
    
    # Generate rule bars
    rule_bars = ""
    max_count = max(stats['by_rule'].values()) if stats['by_rule'] else 1
    colors = ['var(--critical)', 'var(--high)', 'var(--medium)', 'var(--accent)', 'var(--low)']
    for i, (rule, count) in enumerate(stats['by_rule'].items()):
        pct = (count / max_count) * 100
        color = colors[i % len(colors)]
        rule_bars += f'''
            <div class="bar-item">
                <span class="bar-label">{rule.replace('_', ' ').title()[:15]}</span>
                <div class="bar-track">
                    <div class="bar-fill" style="width: {pct}%; background: {color};">{count}</div>
                </div>
            </div>'''
    
    if not rule_bars:
        rule_bars = '<p style="color: var(--text-muted);">No alerts detected</p>'
    
    # Generate top IPs list
    top_ips = ""
    for i, ip_data in enumerate(stats.get('top_ips', [])[:5], 1):
        top_ips += f'''
            <li>
                <div style="display: flex; align-items: center;">
                    <span class="rank">{i}</span>
                    <span class="value">{ip_data['ip']}</span>
                </div>
                <span class="count">{ip_data['count']} alerts</span>
            </li>'''
    
    if not top_ips:
        top_ips = '<li style="color: var(--text-muted);">No IP data available</li>'
    
    # Generate alert rows
    alert_rows = ""
    for alert in sorted_alerts[:50]:  # Limit to 50 for performance
        severity_class = alert.severity.lower()
        timestamp = alert.timestamp[:19] if len(alert.timestamp) > 19 else alert.timestamp
        description = alert.description[:100] + "..." if len(alert.description) > 100 else alert.description
        
        # Get GeoIP country if available
        country = getattr(alert, 'geo_country', None) or 'Unknown'
        country_code = getattr(alert, 'geo_country_code', None) or '??'
        country_display = f"{country}" if country != 'Unknown' else '<span style="color: var(--text-muted);">Unknown</span>'
        
        alert_rows += f'''
            <tr class="alert-row">
                <td><span class="severity-badge {severity_class}">{alert.severity}</span></td>
                <td>{timestamp}</td>
                <td><span class="rule-name">{alert.rule_name}</span></td>
                <td>{description}</td>
                <td><span class="ip-address">{alert.affected_ip}</span></td>
                <td>{country_display}</td>
                <td>{alert.affected_user or 'N/A'}</td>
            </tr>'''
    
    if not alert_rows:
        alert_rows = '<tr><td colspan="7" style="text-align: center; color: var(--text-muted);">No alerts to display</td></tr>'
    
    # Generate evidence section
    evidence_section = ""
    critical_alerts = [a for a in sorted_alerts if a.severity == 'CRITICAL'][:5]
    
    if critical_alerts:
        for alert in critical_alerts:
            evidence_section += f'''
                <div style="margin-bottom: 1.5rem;">
                    <h4 style="color: var(--critical); margin-bottom: 0.5rem;">
                        🔴 {alert.rule_name} - {alert.affected_ip}
                    </h4>
                    <p style="color: var(--text-secondary); margin-bottom: 0.5rem;">
                        {alert.description}
                    </p>'''
            
            if alert.evidence:
                evidence_section += '<div class="evidence-block">'
                for line in alert.evidence[:5]:
                    safe_line = line.replace('<', '&lt;').replace('>', '&gt;')[:200]
                    evidence_section += f'{safe_line}\n'
                evidence_section += '</div>'
            
            evidence_section += '</div>'
    else:
        evidence_section = '<p style="color: var(--text-muted);">No critical alerts requiring immediate forensic review.</p>'
    
    # Generate recommendations
    recommendations = ""
    
    if stats['by_severity'].get('CRITICAL', 0) > 0:
        recommendations += '''
            <div class="recommendation">
                <div class="recommendation-icon">🚨</div>
                <div class="recommendation-content">
                    <h4>Immediate Action Required</h4>
                    <p>Critical alerts detected. Block malicious IPs at the firewall immediately and investigate affected systems for signs of compromise.</p>
                </div>
            </div>'''
    
    if stats['by_severity'].get('HIGH', 0) > 0:
        recommendations += '''
            <div class="recommendation">
                <div class="recommendation-icon">⚠️</div>
                <div class="recommendation-content">
                    <h4>Review Brute Force Attempts</h4>
                    <p>Multiple failed login attempts detected. Consider implementing account lockout policies and multi-factor authentication.</p>
                </div>
            </div>'''
    
    if any('sql' in r.lower() for r in stats['by_rule'].keys()):
        recommendations += '''
            <div class="recommendation">
                <div class="recommendation-icon">💉</div>
                <div class="recommendation-content">
                    <h4>SQL Injection Defense</h4>
                    <p>SQL injection attempts detected. Review application code for parameterized queries and implement a Web Application Firewall (WAF).</p>
                </div>
            </div>'''
    
    recommendations += '''
        <div class="recommendation">
            <div class="recommendation-icon">📋</div>
            <div class="recommendation-content">
                <h4>Continuous Monitoring</h4>
                <p>Schedule regular log analysis and set up real-time alerting for critical security events. Consider implementing SIEM integration.</p>
            </div>
        </div>'''
    
    # Fill template
    html_content = get_html_template()
    
    replacements = {
        '{{generated_at}}': generated_at,
        '{{time_range}}': time_range,
        '{{risk_score}}': str(stats['risk_score']),
        '{{total_alerts}}': str(stats['total_alerts']),
        '{{unique_ips}}': str(unique_ips),
        '{{logs_processed}}': str(logs_processed),
        '{{critical_count}}': str(stats['by_severity'].get('CRITICAL', 0)),
        '{{high_count}}': str(stats['by_severity'].get('HIGH', 0)),
        '{{medium_count}}': str(stats['by_severity'].get('MEDIUM', 0)),
        '{{low_count}}': str(stats['by_severity'].get('LOW', 0)),
        '{{rule_bars}}': rule_bars,
        '{{top_ips}}': top_ips,
        '{{alert_rows}}': alert_rows,
        '{{evidence_section}}': evidence_section,
        '{{recommendations}}': recommendations,
    }
    
    for key, value in replacements.items():
        html_content = html_content.replace(key, value)
    
    # Write HTML file
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write(html_content)
    
    logger.info(f"Generated HTML report: {output_file}")
    return str(output_file)


# =============================================================================
# TEXT REPORT GENERATION
# =============================================================================

def generate_text_report(
    alerts: List[Alert],
    output_file: Optional[Union[str, Path]] = None,
    include_evidence: bool = True
) -> str:
    """
    Generate a plain text security report.
    
    Creates a formatted text report suitable for command-line viewing,
    logging, or email notifications.
    
    Args:
        alerts: List of Alert objects to include
        output_file: Output file path. If None, uses default output path.
        include_evidence: Whether to include raw log evidence
    
    Returns:
        Path to the generated text file
    
    Example:
        >>> text_path = generate_text_report(alerts, "output/report.txt")
    """
    if output_file is None:
        output_file = get_output_path("analysis_report.txt")
    else:
        output_file = Path(output_file)
    
    # Ensure output directory exists
    output_file.parent.mkdir(parents=True, exist_ok=True)
    
    # Get statistics
    stats = create_summary_statistics(alerts)
    sorted_alerts = sort_alerts_by_severity(alerts)
    
    # Build report content
    lines = []
    width = 70
    
    # Header
    lines.append("=" * width)
    lines.append("SIEM LOG ANALYZER - SECURITY ANALYSIS REPORT".center(width))
    lines.append("=" * width)
    lines.append("")
    lines.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"Total Alerts: {stats['total_alerts']}")
    lines.append(f"Risk Score: {stats['risk_score']}/100 ({stats['risk_level']})")
    lines.append("")
    
    # Severity Summary
    lines.append("-" * width)
    lines.append("SEVERITY BREAKDOWN")
    lines.append("-" * width)
    
    severity_icons = {'CRITICAL': '[!!]', 'HIGH': '[!]', 'MEDIUM': '[*]', 'LOW': '[.]'}
    for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
        count = stats['by_severity'].get(severity, 0)
        icon = severity_icons.get(severity, '[?]')
        pct = stats['severity_percentages'].get(severity, 0)
        bar = '#' * int(pct / 5)  # Visual bar
        lines.append(f"  {icon} {severity:10} {count:4} ({pct:5.1f}%) {bar}")
    lines.append("")
    
    # Alerts by Rule
    lines.append("-" * width)
    lines.append("ALERTS BY DETECTION RULE")
    lines.append("-" * width)
    for rule, count in stats['by_rule'].items():
        lines.append(f"  - {rule}: {count}")
    lines.append("")
    
    # Top IPs
    if stats['top_ips']:
        lines.append("-" * width)
        lines.append("TOP AFFECTED IP ADDRESSES")
        lines.append("-" * width)
        for i, ip_data in enumerate(stats['top_ips'][:10], 1):
            lines.append(f"  {i:2}. {ip_data['ip']:20} ({ip_data['count']} alerts)")
        lines.append("")
    
    # Top Users
    if stats['top_users']:
        lines.append("-" * width)
        lines.append("TOP AFFECTED USERS")
        lines.append("-" * width)
        for i, user_data in enumerate(stats['top_users'][:10], 1):
            lines.append(f"  {i:2}. {user_data['user']:20} ({user_data['count']} alerts)")
        lines.append("")
    
    # Detailed Alerts
    lines.append("=" * width)
    lines.append("DETAILED ALERT LISTING")
    lines.append("=" * width)
    lines.append("")
    
    for i, alert in enumerate(sorted_alerts, 1):
        icon = severity_icons.get(alert.severity, '[?]')
        lines.append(f"{icon} Alert #{i}: {alert.rule_name}")
        lines.append(f"    Severity:    {alert.severity}")
        lines.append(f"    Timestamp:   {alert.timestamp}")
        lines.append(f"    Description: {alert.description}")
        
        if alert.affected_ip:
            # Include GeoIP country if available
            country = getattr(alert, 'geo_country', None)
            if country:
                lines.append(f"    IP Address:  {alert.affected_ip} [{country}]")
            else:
                lines.append(f"    IP Address:  {alert.affected_ip}")
        if alert.affected_user:
            lines.append(f"    User:        {alert.affected_user}")
        if alert.affected_resource:
            lines.append(f"    Resource:    {alert.affected_resource}")
        
        if alert.recommended_action:
            lines.append(f"    Action:")
            for action_line in alert.recommended_action.split('\n')[:3]:
                lines.append(f"        {action_line}")
        
        if include_evidence and alert.evidence:
            lines.append(f"    Evidence:")
            for evidence_line in alert.evidence[:3]:
                truncated = evidence_line[:60] + "..." if len(evidence_line) > 60 else evidence_line
                lines.append(f"        {truncated}")
        
        lines.append("")
    
    # Recommendations
    lines.append("=" * width)
    lines.append("RECOMMENDATIONS")
    lines.append("=" * width)
    lines.append("")
    
    if stats['by_severity'].get('CRITICAL', 0) > 0:
        lines.append("[URGENT] Critical alerts detected:")
        lines.append("  1. Block malicious IPs at firewall immediately")
        lines.append("  2. Investigate affected systems for compromise")
        lines.append("  3. Preserve evidence for forensic analysis")
        lines.append("")
    
    if stats['by_severity'].get('HIGH', 0) > 0:
        lines.append("[HIGH PRIORITY] High severity alerts detected:")
        lines.append("  1. Review brute force attempts and block persistent attackers")
        lines.append("  2. Implement account lockout policies")
        lines.append("  3. Enable multi-factor authentication")
        lines.append("")
    
    lines.append("[GENERAL] Ongoing security improvements:")
    lines.append("  1. Schedule regular log analysis")
    lines.append("  2. Set up real-time alerting for critical events")
    lines.append("  3. Review and update detection rules periodically")
    lines.append("  4. Conduct security awareness training")
    lines.append("")
    
    # Footer
    lines.append("=" * width)
    lines.append("END OF REPORT")
    lines.append("=" * width)
    lines.append("")
    lines.append("This report is confidential and intended for authorized")
    lines.append("security operations personnel only.")
    
    # Write text file
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines))
    
    logger.info(f"Generated text report: {output_file}")
    return str(output_file)


# =============================================================================
# CONSOLE REPORT
# =============================================================================

def print_console_report(alerts: List[Alert], logs_df: Optional[pd.DataFrame] = None):
    """
    Print a formatted report to the console.
    
    Args:
        alerts: List of Alert objects
        logs_df: Optional DataFrame with parsed logs
    """
    stats = create_summary_statistics(alerts, logs_df)
    
    print()
    print("=" * 60)
    print("     SIEM LOG ANALYZER - Analysis Report")
    print("=" * 60)
    print()
    
    # Summary
    log_stats = stats.get('log_stats', {})
    print("[*] Analysis Summary")
    print(f"    Logs Processed: {log_stats.get('total_entries', 'N/A')}")
    print(f"    Unique IPs: {log_stats.get('unique_ips', 'N/A')}")
    print(f"    Risk Score: {stats['risk_score']}/100 ({stats['risk_level']})")
    print()
    
    # Severity breakdown
    print("[!] Alert Summary")
    severity_icons = {'CRITICAL': '[!!]', 'HIGH': '[!]', 'MEDIUM': '[*]', 'LOW': '[.]'}
    for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
        count = stats['by_severity'].get(severity, 0)
        if count > 0:
            icon = severity_icons.get(severity, '[?]')
            print(f"    {icon} {severity}: {count}")
    print(f"    TOTAL: {stats['total_alerts']}")
    print()
    
    # Top threats
    if alerts:
        print("[+] Top Threats")
        sorted_alerts = sort_alerts_by_severity(alerts)[:3]
        for i, alert in enumerate(sorted_alerts, 1):
            print(f"    {i}. {alert.rule_name} ({alert.severity})")
            print(f"       IP: {alert.affected_ip}")
        print()
    
    print("=" * 60)
    print()


# =============================================================================
# MODULE TEST
# =============================================================================

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    
    print("=" * 60)
    print("SIEM Report Generator - Demo")
    print("=" * 60)
    
    # Import modules for testing
    try:
        from log_parser import load_all_logs
        from anomaly_detector import apply_all_rules
    except ImportError:
        from src.log_parser import load_all_logs
        from src.anomaly_detector import apply_all_rules
    
    # Load sample data
    sample_dir = Path(__file__).parent.parent / "config" / "sample_logs"
    
    if sample_dir.exists():
        print("\n[*] Loading sample logs...")
        logs = load_all_logs(sample_dir)
        print(f"    Loaded {len(logs)} log entries")
        
        print("\n[*] Running anomaly detection...")
        alerts = apply_all_rules(logs)
        print(f"    Generated {len(alerts)} alerts")
        
        print("\n[*] Generating reports...")
        
        # Generate HTML report
        html_path = generate_html_report(alerts, logs)
        print(f"    HTML Report: {html_path}")
        
        # Generate text report
        text_path = generate_text_report(alerts)
        print(f"    Text Report: {text_path}")
        
        # Print console summary
        print_console_report(alerts, logs)
        
        print("[+] Report generation complete!")
    else:
        print(f"[X] Sample log directory not found: {sample_dir}")

