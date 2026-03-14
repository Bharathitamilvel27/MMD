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