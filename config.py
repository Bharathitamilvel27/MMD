# config.py
import os
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

GEMINI_API_KEY = os.getenv('GEMINI_API_KEY')
VT_API_KEY = os.getenv('VT_API_KEY')

# ===== SCORING & DECISION THRESHOLDS =====
# Score ranges: 0-100
THRESHOLD_MALICIOUS = 60    # score >= 60 → MALICIOUS
THRESHOLD_SUSPICIOUS = 30   # 30 <= score < 60 → SUSPICIOUS
# score < 30 → SAFE

# Weights for combining LLM + VT scores
GEMINI_WEIGHT = 0.6         # LLM verdict (60% influence)
VT_WEIGHT = 0.4             # VirusTotal detection ratio (40% influence)

# ===== API RATE LIMITS =====
# VirusTotal Free API limits
VT_REQUESTS_PER_MINUTE = 4      # VirusTotal: 4 lookups/min
VT_REQUESTS_PER_DAY = 500       # VirusTotal: 500 lookups/day
VT_QUOTA_FILE = "vt_quota.json"

# Gemini API limits (Free tier)
# Standard models: 15 requests/min, 1.5M tokens/day
# Flash models: 15 requests/min, 4M tokens/day
GEMINI_REQUESTS_PER_MINUTE = 15     # Conservative limit
GEMINI_REQUESTS_PER_DAY = 300       # Conservative daily limit  
GEMINI_QUOTA_FILE = "gemini_quota.json"

# Request timeout (seconds)
REQUEST_TIMEOUT = 20

# Enable caching for repeated requests
ENABLE_CACHE = True
CACHE_DURATION_HOURS = 24  # Cache VT results for 24 hours

# IP address checking settings
CHECK_IP_ADDRESSES = True  # Enable IP reputation checking via VirusTotal
IP_WHITELIST = [
    "127.0.0.1",
    "localhost"
]