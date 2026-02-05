#!/usr/bin/env python3
"""
SIEM Log Analyzer - Main Entry Point

A comprehensive security log analysis tool that parses logs, detects
anomalies, generates alerts, and produces professional reports.

Usage:
    python main.py                          # Run with default settings
    python main.py --log-dir /path/to/logs  # Use custom log directory
    python main.py --report-type html       # Generate only HTML report
    python main.py --verbose                # Enable detailed logging

Author: SIEM Log Analyzer Team
Version: 1.0.0
"""

import sys
import argparse
import logging
from pathlib import Path
from datetime import datetime
from typing import Optional

# Add src to path for imports
sys.path.insert(0, str(Path(__file__).parent))

from src.log_parser import load_all_logs
from src.anomaly_detector import apply_all_rules
from src.alert_engine import (
    AlertEngine,
    deduplicate_alerts,
    export_alerts_json,
)
from src.report_generator import (
    generate_html_report,
    generate_text_report,
    create_summary_statistics,
)
from src.utils import load_config, get_project_root
from src.geoip_lookup import enrich_with_geo, get_geoip_lookup


# =============================================================================
# CONSTANTS
# =============================================================================

VERSION = "1.1.0"
PROGRAM_NAME = "SIEM Log Analyzer"

# Console styling (ASCII-safe for Windows compatibility)
BANNER = r"""
  ____  ___ _____ __  __   _                   _                _                    
 / ___|_ _| ____|  \/  | | |    ___   __ _   / \   _ __   __ _| |_   _ _______ _ __ 
 \___ \| ||  _| | |\/| | | |   / _ \ / _` | / _ \ | '_ \ / _` | | | | |_  / _ \ '__|
  ___) | || |___| |  | | | |__| (_) | (_| |/ ___ \| | | | (_| | | |_| |/ /  __/ |   
 |____/___|_____|_|  |_| |_____\___/ \__, /_/   \_\_| |_|\__,_|_|\__, /___\___|_|   
                                     |___/                       |___/              
"""

DIVIDER = "=" * 65
DIVIDER_THIN = "-" * 65


# =============================================================================
# LOGGING SETUP
# =============================================================================

def setup_logging(verbose: bool = False, log_file: Optional[Path] = None) -> logging.Logger:
    """
    Configure logging for the application.
    
    Args:
        verbose: If True, set log level to DEBUG
        log_file: Optional path to log file
    
    Returns:
        Configured logger instance
    """
    log_level = logging.DEBUG if verbose else logging.INFO
    
    # Create formatter
    formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    
    # Configure root logger
    root_logger = logging.getLogger()
    root_logger.setLevel(log_level)
    
    # Remove existing handlers
    for handler in root_logger.handlers[:]:
        root_logger.removeHandler(handler)
    
    # Console handler (only show warnings and above unless verbose)
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.DEBUG if verbose else logging.WARNING)
    console_handler.setFormatter(formatter)
    root_logger.addHandler(console_handler)
    
    # File handler (if specified)
    if log_file:
        file_handler = logging.FileHandler(log_file, encoding='utf-8')
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(formatter)
        root_logger.addHandler(file_handler)
    
    return logging.getLogger(__name__)


# =============================================================================
# CLI ARGUMENT PARSING
# =============================================================================

def parse_arguments() -> argparse.Namespace:
    """
    Parse command-line arguments.
    
    Returns:
        Parsed arguments namespace
    """
    parser = argparse.ArgumentParser(
        prog='siem-analyzer',
        description=f'{PROGRAM_NAME} - Intelligent Security Log Analysis Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py                              Run with sample logs
  python main.py --log-dir /var/log           Analyze custom logs
  python main.py --report-type html           Generate HTML only
  python main.py --output-dir ./reports       Custom output directory
  python main.py --verbose                    Show detailed logging

For more information, visit: https://github.com/your-repo/siem-log-analyzer
        """
    )
    
    # Input options
    parser.add_argument(
        '--log-dir', '-l',
        type=str,
        default=None,
        help='Directory containing log files to analyze (default: config/sample_logs/)'
    )
    
    parser.add_argument(
        '--config', '-c',
        type=str,
        default=None,
        help='Path to detection rules configuration file (default: config/detection_rules.json)'
    )
    
    # Output options
    parser.add_argument(
        '--output-dir', '-o',
        type=str,
        default=None,
        help='Directory for output files (default: output/)'
    )
    
    parser.add_argument(
        '--report-type', '-r',
        type=str,
        choices=['html', 'json', 'text', 'all'],
        default='all',
        help='Type of report to generate (default: all)'
    )
    
    # Processing options
    parser.add_argument(
        '--no-dedup',
        action='store_true',
        help='Disable alert deduplication'
    )
    
    parser.add_argument(
        '--dedup-window',
        type=int,
        default=5,
        help='Deduplication time window in minutes (default: 5)'
    )
    
    # Logging options
    parser.add_argument(
        '--verbose', '-v',
        action='store_true',
        help='Enable verbose/debug logging'
    )
    
    parser.add_argument(
        '--quiet', '-q',
        action='store_true',
        help='Suppress console output (only show errors)'
    )
    
    parser.add_argument(
        '--log-file',
        type=str,
        default=None,
        help='Path to save application logs'
    )
    
    # Info options
    parser.add_argument(
        '--version', '-V',
        action='version',
        version=f'{PROGRAM_NAME} v{VERSION}'
    )
    
    return parser.parse_args()


# =============================================================================
# CONSOLE OUTPUT HELPERS
# =============================================================================

def print_banner(quiet: bool = False):
    """Print the application banner."""
    if quiet:
        return
    print(BANNER)
    print(f"  Version {VERSION} | Security Log Analysis Tool")
    print(DIVIDER)
    print()


def print_section(title: str, icon: str = "*", quiet: bool = False):
    """Print a section header."""
    if quiet:
        return
    print(f"\n[{icon}] {title}")
    print(DIVIDER_THIN)


def print_status(message: str, indent: int = 4, quiet: bool = False):
    """Print a status message."""
    if quiet:
        return
    prefix = " " * indent
    print(f"{prefix}{message}")


def print_success(message: str, quiet: bool = False):
    """Print a success message."""
    if quiet:
        return
    print(f"\n[+] {message}")


def print_error(message: str):
    """Print an error message (always shown)."""
    print(f"\n[X] ERROR: {message}", file=sys.stderr)


def print_warning(message: str, quiet: bool = False):
    """Print a warning message."""
    if quiet:
        return
    print(f"\n[!] WARNING: {message}")


# =============================================================================
# MAIN WORKFLOW
# =============================================================================

def run_analysis(args: argparse.Namespace, logger: logging.Logger) -> int:
    """
    Run the complete SIEM analysis workflow.
    
    Args:
        args: Parsed command-line arguments
        logger: Logger instance
    
    Returns:
        Exit code (0 for success, non-zero for errors)
    """
    quiet = args.quiet
    start_time = datetime.now()
    
    try:
        # =====================================================================
        # STEP 1: Load Configuration
        # =====================================================================
        print_section("Loading Configuration", "1", quiet)
        
        config_path = args.config
        if config_path:
            config_path = Path(config_path)
            if not config_path.exists():
                print_error(f"Configuration file not found: {config_path}")
                return 1
        
        config = load_config(config_path)
        enabled_rules = [r['name'] for r in config.get('rules', []) if r.get('enabled', True)]
        
        print_status(f"Loaded {len(config.get('rules', []))} detection rules", quiet=quiet)
        print_status(f"Enabled rules: {', '.join(enabled_rules)}", quiet=quiet)
        
        logger.info(f"Configuration loaded with {len(enabled_rules)} enabled rules")
        
        # =====================================================================
        # STEP 2: Discover and Parse Logs
        # =====================================================================
        print_section("Loading Log Files", "2", quiet)
        
        # Determine log directory
        if args.log_dir:
            log_dir = Path(args.log_dir)
        else:
            log_dir = get_project_root() / "config" / "sample_logs"
        
        if not log_dir.exists():
            print_error(f"Log directory not found: {log_dir}")
            return 1
        
        print_status(f"Log directory: {log_dir}", quiet=quiet)
        
        # Load and parse logs
        logs_df = load_all_logs(log_dir)
        
        if logs_df.empty:
            print_warning("No log entries found. Check log directory and file formats.", quiet)
            return 0
        
        # Log statistics
        log_types = logs_df['log_type'].value_counts().to_dict() if 'log_type' in logs_df.columns else {}
        unique_ips = logs_df['source_ip'].nunique() if 'source_ip' in logs_df.columns else 0
        
        print_status(f"Total entries: {len(logs_df)}", quiet=quiet)
        print_status(f"Log types: {log_types}", quiet=quiet)
        print_status(f"Unique IPs: {unique_ips}", quiet=quiet)
        
        # Time range
        if 'timestamp' in logs_df.columns and not logs_df['timestamp'].isna().all():
            time_start = logs_df['timestamp'].min()
            time_end = logs_df['timestamp'].max()
            print_status(f"Time range: {time_start} to {time_end}", quiet=quiet)
        
        logger.info(f"Loaded {len(logs_df)} log entries from {len(log_types)} log types")
        
        # =====================================================================
        # STEP 3: Run Anomaly Detection
        # =====================================================================
        print_section("Running Anomaly Detection", "3", quiet)
        
        alerts = apply_all_rules(logs_df, config)
        
        print_status(f"Detection complete: {len(alerts)} alerts generated", quiet=quiet)
        
        # Show breakdown by severity
        severity_counts = {}
        for alert in alerts:
            severity_counts[alert.severity] = severity_counts.get(alert.severity, 0) + 1
        
        severity_icons = {'CRITICAL': '[!!]', 'HIGH': '[!]', 'MEDIUM': '[*]', 'LOW': '[.]'}
        for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            count = severity_counts.get(severity, 0)
            if count > 0:
                icon = severity_icons.get(severity, '[?]')
                print_status(f"{icon} {severity}: {count}", quiet=quiet)
        
        logger.info(f"Anomaly detection complete: {len(alerts)} alerts")
        
        # =====================================================================
        # STEP 4: Process Alerts
        # =====================================================================
        print_section("Processing Alerts", "4", quiet)
        
        # Deduplication
        if not args.no_dedup and alerts:
            original_count = len(alerts)
            alerts = deduplicate_alerts(alerts, time_window_minutes=args.dedup_window)
            dedup_count = original_count - len(alerts)
            print_status(f"Deduplicated: {dedup_count} duplicate alerts removed", quiet=quiet)
            print_status(f"Final alert count: {len(alerts)}", quiet=quiet)
            logger.info(f"Deduplication removed {dedup_count} alerts")
        else:
            print_status("Deduplication: disabled", quiet=quiet)
        
        # Sort by severity
        engine = AlertEngine(alerts)
        engine.sort_by_severity()
        alerts = engine.get_alerts()
        
        print_status("Alerts sorted by severity", quiet=quiet)
        
        # Enrich with GeoIP data
        geo = get_geoip_lookup()
        if alerts:
            enrich_with_geo(alerts)
            print_status(f"GeoIP enrichment: {'Full database' if geo.is_available() else 'Fallback mode'}", quiet=quiet)
            
            # Count countries
            countries = {}
            for alert in alerts:
                country = getattr(alert, 'geo_country', None) or 'Unknown'
                countries[country] = countries.get(country, 0) + 1
            
            if countries:
                top_countries = sorted(countries.items(), key=lambda x: x[1], reverse=True)[:3]
                country_str = ', '.join([f"{c}({n})" for c, n in top_countries])
                print_status(f"Top source countries: {country_str}", quiet=quiet)
            
            logger.info(f"GeoIP enrichment complete for {len(alerts)} alerts")
        
        # =====================================================================
        # STEP 5: Generate Reports
        # =====================================================================
        print_section("Generating Reports", "5", quiet)
        
        # Determine output directory
        if args.output_dir:
            output_dir = Path(args.output_dir)
        else:
            output_dir = get_project_root() / "output"
        
        output_dir.mkdir(parents=True, exist_ok=True)
        print_status(f"Output directory: {output_dir}", quiet=quiet)
        
        generated_files = []
        report_type = args.report_type
        
        # Generate JSON report
        if report_type in ['json', 'all']:
            json_path = output_dir / "alerts.json"
            export_alerts_json(alerts, json_path)
            generated_files.append(('JSON Alerts', json_path))
            print_status(f"JSON report: {json_path}", quiet=quiet)
            logger.info(f"Generated JSON report: {json_path}")
        
        # Generate HTML report
        if report_type in ['html', 'all']:
            html_path = output_dir / "analysis_report.html"
            generate_html_report(alerts, logs_df, html_path)
            generated_files.append(('HTML Report', html_path))
            print_status(f"HTML report: {html_path}", quiet=quiet)
            logger.info(f"Generated HTML report: {html_path}")
        
        # Generate Text report
        if report_type in ['text', 'all']:
            text_path = output_dir / "analysis_report.txt"
            generate_text_report(alerts, text_path)
            generated_files.append(('Text Report', text_path))
            print_status(f"Text report: {text_path}", quiet=quiet)
            logger.info(f"Generated Text report: {text_path}")
        
        # =====================================================================
        # STEP 6: Print Summary
        # =====================================================================
        if not quiet:
            print_summary(alerts, logs_df, generated_files, start_time)
        
        logger.info("Analysis completed successfully")
        return 0
        
    except KeyboardInterrupt:
        print_warning("\nAnalysis interrupted by user", quiet)
        logger.warning("Analysis interrupted by user")
        return 130
        
    except FileNotFoundError as e:
        print_error(f"File not found: {e}")
        logger.error(f"File not found: {e}")
        return 1
        
    except PermissionError as e:
        print_error(f"Permission denied: {e}")
        logger.error(f"Permission denied: {e}")
        return 1
        
    except Exception as e:
        print_error(f"Unexpected error: {e}")
        logger.exception("Unexpected error during analysis")
        if args.verbose:
            import traceback
            traceback.print_exc()
        return 1


def print_summary(
    alerts: list,
    logs_df,
    generated_files: list,
    start_time: datetime
):
    """Print the final analysis summary."""
    
    end_time = datetime.now()
    duration = (end_time - start_time).total_seconds()
    
    # Calculate statistics
    stats = create_summary_statistics(alerts, logs_df)
    
    print()
    print(DIVIDER)
    print("                    ANALYSIS SUMMARY")
    print(DIVIDER)
    print()
    
    # Analysis stats
    log_stats = stats.get('log_stats', {})
    print("  [*] Analysis Statistics")
    print(f"      Logs Processed:    {log_stats.get('total_entries', 'N/A')}")
    print(f"      Unique IPs:        {log_stats.get('unique_ips', 'N/A')}")
    print(f"      Duration:          {duration:.2f} seconds")
    print()
    
    # Alert summary
    print("  [!] Alert Summary")
    severity_icons = {'CRITICAL': '[!!]', 'HIGH': '[!]', 'MEDIUM': '[*]', 'LOW': '[.]'}
    for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
        count = stats['by_severity'].get(severity, 0)
        if count > 0:
            icon = severity_icons.get(severity, '[?]')
            print(f"      {icon} {severity:10} {count}")
    print(f"      {'-' * 20}")
    print(f"      TOTAL:         {stats['total_alerts']}")
    print()
    
    # Risk assessment
    risk_score = stats.get('risk_score', 0)
    risk_level = stats.get('risk_level', 'LOW')
    print("  [?] Risk Assessment")
    print(f"      Risk Score:        {risk_score}/100")
    print(f"      Risk Level:        {risk_level}")
    print()
    
    # Top threats
    if alerts:
        print("  [+] Top Threats Detected")
        shown = set()
        count = 0
        for alert in alerts:
            if alert.rule_name not in shown and count < 3:
                print(f"      {count + 1}. {alert.rule_name} ({alert.severity})")
                country = getattr(alert, 'geo_country', None)
                location_str = f" [{country}]" if country else ""
                print(f"         Source: {alert.affected_ip}{location_str}")
                shown.add(alert.rule_name)
                count += 1
        print()
        
        # Geographic distribution
        countries = {}
        for alert in alerts:
            country = getattr(alert, 'geo_country', None) or 'Unknown'
            countries[country] = countries.get(country, 0) + 1
        
        if countries and len(countries) > 1:
            print("  [G] Geographic Distribution")
            sorted_countries = sorted(countries.items(), key=lambda x: x[1], reverse=True)
            for country, cnt in sorted_countries[:5]:
                bar_len = min(int(cnt / max(countries.values()) * 15), 15)
                bar = "#" * bar_len
                print(f"      {country:20} {bar} ({cnt})")
            print()
    
    # Generated files
    print("  [>] Reports Generated")
    for name, path in generated_files:
        print(f"      {name}: {path}")
    print()
    
    # Final status
    print(DIVIDER)
    if stats['by_severity'].get('CRITICAL', 0) > 0:
        print("  [!!] CRITICAL ALERTS DETECTED - Immediate action required!")
    elif stats['by_severity'].get('HIGH', 0) > 0:
        print("  [!] HIGH severity alerts detected - Review recommended")
    elif stats['total_alerts'] > 0:
        print("  [*] Analysis complete - Review alerts for details")
    else:
        print("  [+] Analysis complete - No security alerts detected")
    print(DIVIDER)
    print()


# =============================================================================
# ENTRY POINT
# =============================================================================

def main() -> int:
    """
    Main entry point for the SIEM Log Analyzer.
    
    Returns:
        Exit code (0 for success, non-zero for errors)
    """
    # Parse arguments
    args = parse_arguments()
    
    # Setup logging
    log_file = Path(args.log_file) if args.log_file else None
    logger = setup_logging(verbose=args.verbose, log_file=log_file)
    
    # Print banner
    print_banner(quiet=args.quiet)
    
    # Log startup
    logger.info(f"Starting {PROGRAM_NAME} v{VERSION}")
    logger.debug(f"Arguments: {args}")
    
    # Run analysis
    exit_code = run_analysis(args, logger)
    
    # Log completion
    if exit_code == 0:
        logger.info("Application completed successfully")
    else:
        logger.error(f"Application exited with code {exit_code}")
    
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
