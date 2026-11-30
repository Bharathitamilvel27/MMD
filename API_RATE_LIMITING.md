# API Rate Limiting & IP Checking Documentation

## Overview

This system implements comprehensive rate limiting and graceful error handling for:
1. **VirusTotal API** - Free tier with limited quotas
2. **Gemini LLM API** - Google's generative AI with usage limits
3. **IP Address Checking** - Reputation checking via VirusTotal

---

## VirusTotal API Limits

### Official Limits
- **Access Level**: Limited, standard free public API
- **Usage Policy**: Must not be used in business workflows, commercial products or services
- **Request Rate**: 4 lookups / minute
- **Daily Quota**: 500 lookups / day
- **Monthly Quota**: 15.5K lookups / month

### Implementation
The `vt_module.py` handles these limits through:

#### 1. Rate Limiting
```python
vt_rate_limiter = RateLimiter(
    requests_per_minute=4,
    requests_per_day=500,
    quota_file="vt_quota.json"
)
```

#### 2. Request Queuing
- Automatically waits if approaching rate limits
- Returns quota status with every response
- Sample response:
```python
{
    "url": "https://example.com",
    "score": 45,
    "malicious_count": 2,
    "total_scans": 20,
    "last_analysis_date": "2024-01-15T10:30:00Z",
    "quota_remaining_daily": 475,
    "quota_remaining_minute": 3
}
```

#### 3. Caching
- Caches VT results for 24 hours by default
- Marked with `"cached": True` in response
- Reduces API quota consumption for repeated queries

#### 4. IP Address Checking
```python
from vt_module import scan_ip_virustotal, extract_ips_from_urls

# Extract IPs from URLs
ips = extract_ips_from_urls(["https://192.168.1.1/path"])
# Returns: ["192.168.1.1"]

# Scan IP reputation
result = scan_ip_virustotal("192.168.1.1")
```

IP scanning features:
- Detects and validates IP addresses (IPv4 & IPv6)
- Checks whitelist (127.0.0.1, localhost)
- Returns reputation score (0-100)
- Same rate limiting and caching as URL scanning

---

## Gemini API Limits

### Official Limits (Free Tier)
- **Standard Models**: 15 requests/min, 1.5M tokens/day
- **Flash Models**: 15 requests/min, 4M tokens/day
- **Model Used**: `gemini-2.5-flash` (better token efficiency)

### Implementation
The `gemini_module.py` handles these limits through:

#### 1. Rate Limiting
```python
gemini_rate_limiter = RateLimiter(
    requests_per_minute=15,
    requests_per_day=300,  # Conservative daily limit
    quota_file="gemini_quota.json"
)
```

#### 2. Graceful Degradation
- If rate limit exceeded: returns safe default score (30)
- Includes quota status in response:
```python
{
    "score": 30,
    "status": "rate_limit_exceeded",
    "error": "Rate limit exceeded. Wait 45.2s",
    "quota_remaining_daily": 0,
    "quota_remaining_minute": 0,
    "message": "Gemini quota exceeded. Using safe default score (30)."
}
```

#### 3. Error Handling
- Quota exceeded → Safe default (score 30)
- API errors → Safe default (score 30)
- Parse errors → Safe default (score 30)
- Ensures system continues despite API issues

---

## Rate Limiter Class

Located in `rate_limiter.py`:

### Constructor
```python
RateLimiter(
    requests_per_minute: int,
    requests_per_day: int,
    quota_file: str = "quota.json"
)
```

### Key Methods

#### `check_rate_limit() -> dict`
Check without waiting:
```python
result = limiter.check_rate_limit()
# {
#   'allowed': True/False,
#   'wait_time': 0.0,
#   'daily_remaining': 450,
#   'minute_remaining': 3,
#   'reason': None or error message
# }
```

#### `wait_if_needed() -> dict`
Check and automatically wait if needed:
```python
result = limiter.wait_if_needed()
# 🏳️ Rate limit: Rate limit exceeded. Wait 45.1s
#    Waiting 45.1 seconds...
```

#### `get_status() -> dict`
Get current quota without attempting request:
```python
status = limiter.get_status()
# {
#   'daily_used': 50,
#   'daily_limit': 500,
#   'daily_remaining': 450,
#   'minute_used': 2,
#   'minute_limit': 4,
#   'minute_remaining': 2,
#   'daily_reset': '2024-01-16T10:30:00Z'
# }
```

### Persistent Quota Tracking
- Stores quota data in JSON file (Windows-safe)
- Persists across script runs
- Automatically resets daily counts
- Thread-safe with locking

---

## Configuration

Edit `config.py` to customize:

```python
# ===== API RATE LIMITS =====

# VirusTotal Free API limits
VT_REQUESTS_PER_MINUTE = 4
VT_REQUESTS_PER_DAY = 500
VT_QUOTA_FILE = "vt_quota.json"

# Gemini API limits (Free tier)
GEMINI_REQUESTS_PER_MINUTE = 15
GEMINI_REQUESTS_PER_DAY = 300
GEMINI_QUOTA_FILE = "gemini_quota.json"

# Request timeout (seconds)
REQUEST_TIMEOUT = 20

# Caching
ENABLE_CACHE = True
CACHE_DURATION_HOURS = 24

# IP address checking
CHECK_IP_ADDRESSES = True
IP_WHITELIST = ["127.0.0.1", "localhost"]
```

---

## Usage Examples

### 1. Analyze Message with Full Report
```python
from main_orchestrator import analyze_message, print_analysis_report

result = analyze_message("Click here: http://192.168.1.1/malware.exe")
print_analysis_report(result)
```

Output includes:
- URLs found
- IP addresses extracted
- URL scan results with quota remaining
- IP reputation checks
- API quota status for both VirusTotal and Gemini

### 2. Check API Quotas
```python
from vt_module import get_vt_quota_status
from gemini_module import get_gemini_quota_status

vt_status = get_vt_quota_status()
gemini_status = get_gemini_quota_status()

print(f"VT Daily: {vt_status['daily_remaining']}/{vt_status['daily_limit']}")
print(f"Gemini Daily: {gemini_status['daily_remaining']}/{gemini_status['daily_limit']}")
```

### 3. Scan URL with Rate Limiting
```python
from vt_module import scan_url_virustotal

result = scan_url_virustotal("https://example.com")
if result['status'] == 'rate_limit_exceeded':
    print(f"⏳ {result['error']}")
else:
    print(f"Score: {result['score']}/100")
    print(f"Quota remaining: {result['quota_remaining_daily']}")
```

### 4. Scan IP Address
```python
from vt_module import scan_ip_virustotal

result = scan_ip_virustotal("1.1.1.1")
if result['status'] == 'whitelisted':
    print("✅ IP is whitelisted")
elif result['cached']:
    print("📦 Result from cache")
else:
    print(f"Score: {result['score']}/100")
```

---

## Error Handling Strategy

### Graceful Degradation
1. **API Rate Limit**: Continue with cached/default values
2. **API Timeout**: Return score 0 (safe)
3. **Invalid Response**: Use sensible defaults
4. **Network Error**: Gracefully report and continue

### Safe Defaults
- **Gemini Score**: 30 (Low risk when error)
- **VT Score**: 0 (Safe when error)
- **System**: Never crashes on API errors

---

## Quota Persistence Files

Generated automatically in the workspace:

```
vt_quota.json       # VirusTotal quota tracking
gemini_quota.json   # Gemini quota tracking
vt_cache.json       # VirusTotal results cache
quota_tracker.json  # Legacy tracking file
```

Example structure:
```json
{
  "daily_count": 45,
  "daily_reset_time": "2024-01-15T00:00:00",
  "timestamp": "2024-01-15T10:30:00"
}
```

---

## Monitoring & Alerts

### Quota Warnings
System automatically prints when approaching limits:
```
⏳ Rate limit: Rate limit exceeded. Wait 45.1s
   Waiting 45.1 seconds...
```

### Daily Quotas
Check remaining quota in API quota section of report:
```
📈 API Quotas:
   VirusTotal:
      Daily:  450/500 (50 remaining)
      Minute: 2/4 (2 remaining)
```

---

## Best Practices

1. **Cache Results**: Re-check URLs later (cache valid 24 hours)
2. **Batch Requests**: Group multiple URLs to analyze together
3. **Monitor Quotas**: Check remaining quota regularly
4. **Handle Errors**: Always check for `rate_limit_exceeded` status
5. **Whitelist IPs**: Add internal IPs to avoid unnecessary checks
6. **Use Smart Defaults**: Score 30 (safe) is good fallback

---

## Troubleshooting

### "Daily quota exceeded"
```python
status = get_vt_quota_status()
print(f"Reset at: {status['daily_reset']}")
# Wait until reset time or request higher tier API
```

### "Rate limit exceeded"
```python
# Automatic waiting handles this:
result = scan_url_virustotal(url)  # Will wait if needed
# Or check first:
status = vt_rate_limiter.check_rate_limit()
if not status['allowed']:
    print(f"Wait {status['wait_time']:.1f} seconds")
```

### Cache Is Stale
```python
import os
os.remove("vt_cache.json")  # Clear cache files
# Next scan will fetch fresh data
```

---

## Summary

✅ **VirusTotal**: 4 req/min, 500/day - with queue & cache  
✅ **Gemini**: 15 req/min, 300/day - with graceful defaults  
✅ **IP Checking**: Full reputation checking integrated  
✅ **Persistence**: Quota tracking across restarts  
✅ **Error Handling**: Never fails, always returns safe scores  
✅ **Transparency**: Full quota reporting in every response  
