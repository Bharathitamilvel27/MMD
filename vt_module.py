# vt_module.py

import requests
import base64
import json
from pathlib import Path
from datetime import datetime, timedelta
from config import (VT_API_KEY, VT_REQUESTS_PER_MINUTE, VT_REQUESTS_PER_DAY,
                    VT_QUOTA_FILE, REQUEST_TIMEOUT, ENABLE_CACHE, CACHE_DURATION_HOURS,
                    CHECK_IP_ADDRESSES, IP_WHITELIST)
from rate_limiter import RateLimiter
import re
import ipaddress


# Initialize rate limiter
vt_rate_limiter = RateLimiter(
    requests_per_minute=VT_REQUESTS_PER_MINUTE,
    requests_per_day=VT_REQUESTS_PER_DAY,
    quota_file=VT_QUOTA_FILE
)

# Cache for VT results
CACHE_FILE = "vt_cache.json"


def _load_cache() -> dict:
    """Load cached VT results."""
    if not ENABLE_CACHE or not Path(CACHE_FILE).exists():
        return {}
    try:
        with open(CACHE_FILE, 'r') as f:
            return json.load(f)
    except:
        return {}


def _save_cache(cache: dict):
    """Save VT results to cache."""
    if ENABLE_CACHE:
        try:
            with open(CACHE_FILE, 'w') as f:
                json.dump(cache, f, indent=2)
        except Exception as e:
            print(f"Warning: Could not save cache: {e}")


def _is_cache_valid(cached_item: dict) -> bool:
    """Check if cached item is still valid."""
    try:
        cached_time = datetime.fromisoformat(cached_item.get('cached_at', ''))
        return (datetime.now() - cached_time) < timedelta(hours=CACHE_DURATION_HOURS)
    except:
        return False


def is_ip_address(text: str) -> bool:
    """Check if text is a valid IP address (IPv4 or IPv6)."""
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def extract_ips_from_urls(urls: list) -> list:
    """Extract IP addresses from URLs and plain text."""
    ips = []
    for url in urls:
        # Remove protocol if present
        url_without_proto = url.replace('https://', '').replace('http://', '').split('/')[0]
        
        # Check if it's an IP address
        if is_ip_address(url_without_proto):
            ips.append(url_without_proto)
    
    return list(set(ips))  # Remove duplicates


def scan_ip_virustotal(ip: str) -> dict:
    """
    Scan IP address using VirusTotal.
    Returns reputation score (0-100).
    Score calculation:
    - (malicious_count / total_count) * 100
    """
    
    # Check whitelist
    if ip in IP_WHITELIST:
        return {
            "ip": ip,
            "score": 0,
            "status": "whitelisted",
            "malicious_count": 0,
            "total_scans": 0
        }
    
    # Check cache first
    cache = _load_cache()
    cache_key = f"ip_{ip}"
    
    if cache_key in cache:
        cached_item = cache[cache_key]
        if _is_cache_valid(cached_item):
            return {
                "ip": ip,
                "score": cached_item['score'],
                "status": cached_item.get('status', 'cached'),
                "malicious_count": cached_item.get('malicious_count', 0),
                "total_scans": cached_item.get('total_scans', 0),
                "cached": True,
                "last_analysis_date": cached_item.get('last_analysis_date')
            }
    
    # Check rate limit
    limit_status = vt_rate_limiter.wait_if_needed()
    if not limit_status['allowed']:
        return {
            "ip": ip,
            "score": 0,
            "status": "rate_limit_exceeded",
            "error": limit_status['reason'],
            "quota_remaining_daily": limit_status['daily_remaining'],
            "quota_remaining_minute": limit_status['minute_remaining']
        }

    headers = {"x-apikey": VT_API_KEY}
    
    try:
        # Query VT IP endpoint
        response = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers=headers,
            timeout=REQUEST_TIMEOUT
        )

        if response.status_code == 200:
            data = response.json().get("data", {})
            attributes = data.get("attributes", {})
            
            # Get last analysis results
            last_analysis = attributes.get("last_analysis_stats", {})
            
            malicious = last_analysis.get("malicious", 0)
            total = sum(last_analysis.values())
            
            if total > 0:
                detection_ratio = (malicious / total) * 100
                score = min(100, int(detection_ratio))
            else:
                score = 0
            
            result = {
                "ip": ip,
                "score": score,
                "malicious_count": malicious,
                "total_scans": total,
                "last_analysis_date": attributes.get("last_analysis_date"),
                "quota_remaining_daily": limit_status['daily_remaining'],
                "quota_remaining_minute": limit_status['minute_remaining']
            }
            
            # Cache the result
            cache[cache_key] = {
                'score': score,
                'malicious_count': malicious,
                'total_scans': total,
                'last_analysis_date': attributes.get("last_analysis_date"),
                'cached_at': datetime.now().isoformat()
            }
            _save_cache(cache)
            
            return result
        
        elif response.status_code == 404:
            # IP not yet scanned in VT
            result = {
                "ip": ip,
                "score": 0,
                "status": "not_scanned",
                "quota_remaining_daily": limit_status['daily_remaining'],
                "quota_remaining_minute": limit_status['minute_remaining']
            }
            
            # Cache this too
            cache[cache_key] = {
                'score': 0,
                'malicious_count': 0,
                'total_scans': 0,
                'status': 'not_scanned',
                'cached_at': datetime.now().isoformat()
            }
            _save_cache(cache)
            
            return result
        
        else:
            return {
                "ip": ip,
                "score": 0,
                "error": f"VT API error: {response.status_code}",
                "status": "api_error",
                "quota_remaining_daily": limit_status['daily_remaining'],
                "quota_remaining_minute": limit_status['minute_remaining']
            }

    except requests.Timeout:
        return {
            "ip": ip,
            "score": 0,
            "error": "Request timeout",
            "status": "timeout",
            "quota_remaining_daily": limit_status['daily_remaining'],
            "quota_remaining_minute": limit_status['minute_remaining']
        }
    except Exception as e:
        return {
            "ip": ip,
            "score": 0,
            "error": str(e),
            "status": "error"
        }


def scan_url_virustotal(url: str) -> dict:
    """
    Scan URL using VirusTotal.
    Returns detection score (0-100).
    
    Score calculation:
    - (malicious_count / total_count) * 100
    - If no results or error: returns 0 (safe)
    """
    
    # Check cache first
    cache = _load_cache()
    cache_key = f"url_{url}"
    
    if cache_key in cache:
        cached_item = cache[cache_key]
        if _is_cache_valid(cached_item):
            return {
                "url": url,
                "score": cached_item['score'],
                "malicious_count": cached_item.get('malicious_count', 0),
                "total_scans": cached_item.get('total_scans', 0),
                "last_analysis_date": cached_item.get('last_analysis_date'),
                "cached": True
            }
    
    # Check rate limit
    limit_status = vt_rate_limiter.wait_if_needed()
    if not limit_status['allowed']:
        return {
            "url": url,
            "score": 0,
            "status": "rate_limit_exceeded",
            "error": limit_status['reason'],
            "quota_remaining_daily": limit_status['daily_remaining'],
            "quota_remaining_minute": limit_status['minute_remaining']
        }

    headers = {"x-apikey": VT_API_KEY}

    # VirusTotal requires base64url encoding of the URL (without padding)
    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip('=')
    
    try:
        # GET existing scan results for this URL
        response = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers,
            timeout=REQUEST_TIMEOUT
        )

        if response.status_code == 200:
            data = response.json().get("data", {})
            attributes = data.get("attributes", {})
            
            # Get last analysis results
            last_analysis = attributes.get("last_analysis_stats", {})
            
            malicious = last_analysis.get("malicious", 0)
            total = sum(last_analysis.values())
            
            if total > 0:
                detection_ratio = (malicious / total) * 100
                score = min(100, int(detection_ratio))
            else:
                score = 0
            
            result = {
                "url": url,
                "score": score,
                "malicious_count": malicious,
                "total_scans": total,
                "last_analysis_date": attributes.get("last_analysis_date"),
                "quota_remaining_daily": limit_status['daily_remaining'],
                "quota_remaining_minute": limit_status['minute_remaining']
            }
            
            # Cache the result
            cache[cache_key] = {
                'score': score,
                'malicious_count': malicious,
                'total_scans': total,
                'last_analysis_date': attributes.get("last_analysis_date"),
                'cached_at': datetime.now().isoformat()
            }
            _save_cache(cache)
            
            return result
        
        elif response.status_code == 404:
            # URL not yet scanned in VT
            result = {
                "url": url,
                "score": 0,
                "status": "not_scanned",
                "quota_remaining_daily": limit_status['daily_remaining'],
                "quota_remaining_minute": limit_status['minute_remaining']
            }
            
            # Cache this too
            cache[cache_key] = {
                'score': 0,
                'malicious_count': 0,
                'total_scans': 0,
                'status': 'not_scanned',
                'cached_at': datetime.now().isoformat()
            }
            _save_cache(cache)
            
            return result
        
        else:
            return {
                "url": url,
                "score": 0,
                "error": f"VT API error: {response.status_code}",
                "status": "api_error",
                "quota_remaining_daily": limit_status['daily_remaining'],
                "quota_remaining_minute": limit_status['minute_remaining']
            }

    except requests.Timeout:
        return {
            "url": url,
            "score": 0,
            "error": "Request timeout",
            "status": "timeout",
            "quota_remaining_daily": limit_status['daily_remaining'],
            "quota_remaining_minute": limit_status['minute_remaining']
        }
    except Exception as e:
        return {
            "url": url,
            "score": 0,
            "error": str(e),
            "status": "error"
        }


def get_vt_quota_status() -> dict:
    """Get current VirusTotal API quota status."""
    return vt_rate_limiter.get_status()