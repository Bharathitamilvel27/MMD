# gemini_module.py

from google import genai
from config import (GEMINI_API_KEY, GEMINI_REQUESTS_PER_MINUTE, 
                    GEMINI_REQUESTS_PER_DAY, GEMINI_QUOTA_FILE)
from rate_limiter import RateLimiter

# Initialize rate limiter for Gemini
gemini_rate_limiter = RateLimiter(
    requests_per_minute=GEMINI_REQUESTS_PER_MINUTE,
    requests_per_day=GEMINI_REQUESTS_PER_DAY,
    quota_file=GEMINI_QUOTA_FILE
)

client = genai.Client(api_key=GEMINI_API_KEY)


def analyze_message_with_gemini(message: str) -> dict:
    """
    Analyze message using Gemini LLM.
    Returns a suspicion score (0-100).
    0 = Safe, 50 = Neutral, 100 = Highly Malicious
    
    Gracefully handles rate limiting and quota exceeded scenarios.
    """
    
    # Check rate limit before making request
    limit_status = gemini_rate_limiter.wait_if_needed()
    if not limit_status['allowed']:
        return {
            "score": 30,  # Default to safe if quota exceeded
            "status": "rate_limit_exceeded",
            "error": limit_status['reason'],
            "quota_remaining_daily": limit_status['daily_remaining'],
            "quota_remaining_minute": limit_status['minute_remaining'],
            "message": "Gemini quota exceeded. Using safe default score (30)."
        }

    prompt = f"""You are a cybersecurity expert specializing in phishing and malware detection.
Analyze the following message for MALICIOUS INTENT, PHISHING TACTICS, and SOCIAL ENGINEERING.

FOCUS ON:
- Phishing URLs (credential harvesting, form-based phishing)
- Shortened URLs (bit.ly, tinyurl, etc.)
- Suspicious urgency ("verify account", "update password", "confirm identity")
- Google Forms/Sheets links used for data harvesting
- Money/reward offers
- Typosquatting domains (app1e.com vs apple.com)

Message: {message}

Rate the threat level on a scale of 0-100:
- 0-20: Completely safe, no red flags
- 21-35: Low risk, minimal concern
- 36-50: Moderate risk, some suspicious elements
- 51-70: HIGH RISK, likely phishing/scam attempt
- 71-100: CRITICAL, definitely malicious

Respond with ONLY a single number (0-100), no explanation."""

    try:
        response = client.models.generate_content(
            model="gemini-2.5-flash",
            contents=prompt
        )

        text = response.text.strip()

        # Extract score from response
        try:
            score = int(text)
            # Clamp to 0-100 range
            score = max(0, min(100, score))
        except ValueError:
            # If can't parse a number, default to 30 (low risk)
            score = 30

        return {
            "score": score,
            "raw_response": text,
            "quota_remaining_daily": limit_status['daily_remaining'],
            "quota_remaining_minute": limit_status['minute_remaining']
        }

    except Exception as e:
        error_msg = str(e)
        
        # Check for specific quota/rate limit related errors
        if "quota" in error_msg.lower() or "rate" in error_msg.lower():
            return {
                "score": 30,  # safe default if error
                "status": "api_error_quota",
                "error": error_msg,
                "message": "Gemini quota or rate limit error. Using safe default score (30)."
            }
        
        return {
            "score": 30,  # safe default if error
            "status": "api_error",
            "error": error_msg,
            "message": "Gemini API error. Using safe default score (30)."
        }


def get_gemini_quota_status() -> dict:
    """Get current Gemini API quota status."""
    return gemini_rate_limiter.get_status()