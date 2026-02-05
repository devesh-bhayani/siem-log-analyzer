"""
GeoIP Lookup Module for SIEM Log Analyzer.

Provides geographic location data for IP addresses using MaxMind GeoLite2 database.
This helps identify the origin country of suspicious traffic.

Setup Instructions:
    1. Create a free account at https://www.maxmind.com/en/geolite2/signup
    2. Download GeoLite2-Country.mmdb from your MaxMind account
    3. Place it in: config/GeoLite2-Country.mmdb

Author: ADMIN
Date: 2026
"""

import logging
from pathlib import Path
from typing import Optional, Dict, Any
from dataclasses import dataclass
from functools import lru_cache

# Configure logging
logger = logging.getLogger(__name__)

# Try to import geoip2
try:
    import geoip2.database
    import geoip2.errors
    GEOIP2_AVAILABLE = True
except ImportError:
    GEOIP2_AVAILABLE = False
    logger.warning("geoip2 not installed. Run: pip install geoip2")


@dataclass
class GeoLocation:
    """
    Represents geographic location data for an IP address.
    
    Attributes:
        ip_address: The queried IP address
        country_code: ISO 3166-1 alpha-2 country code (e.g., 'US', 'CN')
        country_name: Full country name (e.g., 'United States', 'China')
        is_found: Whether the IP was found in the database
        error: Error message if lookup failed
    """
    ip_address: str
    country_code: Optional[str] = None
    country_name: Optional[str] = None
    is_found: bool = False
    error: Optional[str] = None
    
    def __str__(self) -> str:
        """Human-readable representation."""
        if self.is_found:
            return f"{self.country_name} ({self.country_code})"
        return "Unknown"
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization."""
        return {
            "ip_address": self.ip_address,
            "country_code": self.country_code,
            "country_name": self.country_name,
            "is_found": self.is_found,
            "error": self.error
        }


class GeoIPLookup:
    """
    GeoIP lookup service using MaxMind GeoLite2 database.
    
    Example:
        >>> geo = GeoIPLookup()
        >>> location = geo.lookup("8.8.8.8")
        >>> print(location)
        United States (US)
    """
    
    # Default database paths to search
    DEFAULT_DB_PATHS = [
        "config/GeoLite2-Country.mmdb",
        "GeoLite2-Country.mmdb",
        "../config/GeoLite2-Country.mmdb",
    ]
    
    # Known IP ranges for fallback (when database unavailable)
    # These are approximate and for demo purposes
    KNOWN_RANGES: Dict[str, tuple] = {
        # Format: prefix -> (country_code, country_name)
        "192.168.": ("PRIVATE", "Private Network"),
        "10.": ("PRIVATE", "Private Network"),
        "172.16.": ("PRIVATE", "Private Network"),
        "172.17.": ("PRIVATE", "Private Network"),
        "172.18.": ("PRIVATE", "Private Network"),
        "127.": ("LOCAL", "Localhost"),
        "8.8.8.": ("US", "United States"),  # Google DNS
        "8.8.4.": ("US", "United States"),  # Google DNS
        "1.1.1.": ("US", "United States"),  # Cloudflare
        "203.": ("APAC", "Asia-Pacific Region"),
        "185.": ("EU", "European Union"),
        "45.": ("US", "United States"),
        "103.": ("APAC", "Asia-Pacific Region"),
        "91.": ("EU", "European Union"),
        "77.": ("EU", "European Union"),
        "116.": ("CN", "China"),
        "123.": ("CN", "China"),
        "218.": ("KR", "South Korea"),
        "211.": ("JP", "Japan"),
    }
    
    def __init__(self, db_path: Optional[str] = None):
        """
        Initialize GeoIP lookup service.
        
        Args:
            db_path: Optional path to GeoLite2-Country.mmdb database file.
                    If not provided, searches default locations.
        """
        self.db_path: Optional[Path] = None
        self.reader = None
        self._initialized = False
        self._use_fallback = False
        
        if not GEOIP2_AVAILABLE:
            logger.warning("geoip2 library not available - using fallback lookup")
            self._use_fallback = True
            return
        
        # Find database file
        if db_path:
            self.db_path = Path(db_path)
        else:
            self.db_path = self._find_database()
        
        # Initialize reader
        if self.db_path and self.db_path.exists():
            try:
                self.reader = geoip2.database.Reader(str(self.db_path))
                self._initialized = True
                logger.info(f"GeoIP database loaded: {self.db_path}")
            except Exception as e:
                logger.error(f"Failed to load GeoIP database: {e}")
                self._use_fallback = True
        else:
            logger.warning(
                "GeoIP database not found. Using fallback lookup.\n"
                "To enable full GeoIP:\n"
                "  1. Sign up at https://www.maxmind.com/en/geolite2/signup\n"
                "  2. Download GeoLite2-Country.mmdb\n"
                "  3. Place in config/GeoLite2-Country.mmdb"
            )
            self._use_fallback = True
    
    def _find_database(self) -> Optional[Path]:
        """Search for GeoIP database in default locations."""
        for path_str in self.DEFAULT_DB_PATHS:
            path = Path(path_str)
            if path.exists():
                return path
        return None
    
    @lru_cache(maxsize=1000)
    def lookup(self, ip_address: str) -> GeoLocation:
        """
        Look up geographic location for an IP address.
        
        Args:
            ip_address: IPv4 or IPv6 address string
            
        Returns:
            GeoLocation object with country information
            
        Example:
            >>> geo = GeoIPLookup()
            >>> result = geo.lookup("8.8.8.8")
            >>> print(result.country_name)
            United States
        """
        # Validate IP format
        ip_address = ip_address.strip()
        if not ip_address:
            return GeoLocation(
                ip_address=ip_address,
                error="Empty IP address"
            )
        
        # Use fallback if database not available
        if self._use_fallback:
            return self._fallback_lookup(ip_address)
        
        # Database lookup
        try:
            response = self.reader.country(ip_address)
            return GeoLocation(
                ip_address=ip_address,
                country_code=response.country.iso_code,
                country_name=response.country.name,
                is_found=True
            )
        except geoip2.errors.AddressNotFoundError:
            # Try fallback for common ranges
            fallback = self._fallback_lookup(ip_address)
            if fallback.is_found:
                return fallback
            return GeoLocation(
                ip_address=ip_address,
                error="IP not found in database"
            )
        except Exception as e:
            logger.error(f"GeoIP lookup error for {ip_address}: {e}")
            return GeoLocation(
                ip_address=ip_address,
                error=str(e)
            )
    
    def _fallback_lookup(self, ip_address: str) -> GeoLocation:
        """
        Fallback lookup using known IP ranges.
        Used when database is unavailable or IP not found.
        """
        for prefix, (code, name) in self.KNOWN_RANGES.items():
            if ip_address.startswith(prefix):
                return GeoLocation(
                    ip_address=ip_address,
                    country_code=code,
                    country_name=name,
                    is_found=True
                )
        
        # Return unknown
        return GeoLocation(
            ip_address=ip_address,
            country_code="??",
            country_name="Unknown",
            is_found=False,
            error="Not in fallback database"
        )
    
    def lookup_bulk(self, ip_addresses: list) -> Dict[str, GeoLocation]:
        """
        Look up multiple IP addresses.
        
        Args:
            ip_addresses: List of IP address strings
            
        Returns:
            Dictionary mapping IP addresses to GeoLocation objects
        """
        results = {}
        for ip in ip_addresses:
            results[ip] = self.lookup(ip)
        return results
    
    def get_stats(self, ip_addresses: list) -> Dict[str, int]:
        """
        Get country statistics for a list of IPs.
        
        Args:
            ip_addresses: List of IP address strings
            
        Returns:
            Dictionary mapping country names to counts
        """
        stats: Dict[str, int] = {}
        for ip in ip_addresses:
            location = self.lookup(ip)
            country = location.country_name or "Unknown"
            stats[country] = stats.get(country, 0) + 1
        return dict(sorted(stats.items(), key=lambda x: x[1], reverse=True))
    
    def is_available(self) -> bool:
        """Check if GeoIP lookup is fully functional."""
        return self._initialized and not self._use_fallback
    
    def close(self):
        """Close the database reader."""
        if self.reader:
            self.reader.close()
            self.reader = None
            self._initialized = False
    
    def __enter__(self):
        """Context manager entry."""
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit."""
        self.close()


# Global instance for convenience
_default_lookup: Optional[GeoIPLookup] = None


def get_geoip_lookup() -> GeoIPLookup:
    """
    Get the default GeoIP lookup instance (singleton).
    
    Returns:
        GeoIPLookup instance
    """
    global _default_lookup
    if _default_lookup is None:
        _default_lookup = GeoIPLookup()
    return _default_lookup


def lookup_ip(ip_address: str) -> GeoLocation:
    """
    Convenience function to look up a single IP.
    
    Args:
        ip_address: IP address to look up
        
    Returns:
        GeoLocation object
        
    Example:
        >>> from src.geoip_lookup import lookup_ip
        >>> location = lookup_ip("8.8.8.8")
        >>> print(location)
        United States (US)
    """
    return get_geoip_lookup().lookup(ip_address)


def enrich_with_geo(alerts: list) -> list:
    """
    Enrich a list of alerts with geographic information.
    
    Args:
        alerts: List of Alert objects (must have source_ip attribute)
        
    Returns:
        Same list with geo_location attribute added
        
    Note:
        Modifies alerts in place and returns them.
    """
    geo = get_geoip_lookup()
    
    for alert in alerts:
        if hasattr(alert, 'source_ip') and alert.source_ip:
            location = geo.lookup(alert.source_ip)
            # Add geo info to alert (as new attributes)
            alert.geo_country = location.country_name
            alert.geo_country_code = location.country_code
        else:
            alert.geo_country = None
            alert.geo_country_code = None
    
    return alerts


# Threat intelligence - known malicious country patterns
HIGH_RISK_COUNTRIES = {
    "RU": "Russia",
    "CN": "China", 
    "KP": "North Korea",
    "IR": "Iran",
}


def is_high_risk_country(ip_address: str) -> bool:
    """
    Check if an IP originates from a high-risk country.
    
    Args:
        ip_address: IP address to check
        
    Returns:
        True if IP is from a high-risk country
        
    Note:
        This is for demonstration purposes. Real threat intelligence
        would use more sophisticated indicators.
    """
    location = lookup_ip(ip_address)
    if location.country_code:
        return location.country_code in HIGH_RISK_COUNTRIES
    return False


if __name__ == "__main__":
    # Demo usage
    print("=" * 60)
    print("GeoIP Lookup Demo")
    print("=" * 60)
    
    # Test IPs
    test_ips = [
        "8.8.8.8",        # Google DNS (US)
        "1.1.1.1",        # Cloudflare (US)
        "192.168.1.1",    # Private
        "10.0.0.1",       # Private
        "203.0.113.50",   # APAC
        "185.199.108.1",  # EU
        "116.31.116.31",  # China
    ]
    
    geo = GeoIPLookup()
    print(f"\nDatabase available: {geo.is_available()}")
    print(f"Using fallback: {geo._use_fallback}\n")
    
    print("IP Lookups:")
    print("-" * 50)
    for ip in test_ips:
        location = geo.lookup(ip)
        risk = "[HIGH RISK]" if is_high_risk_country(ip) else ""
        print(f"  {ip:20} -> {location} {risk}")
    
    print("\nCountry Statistics:")
    print("-" * 50)
    stats = geo.get_stats(test_ips)
    for country, count in stats.items():
        print(f"  {country}: {count}")
