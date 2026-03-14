# gemini_module.py

from google import genai
from config import GEMINI_API_KEY

client = genai.Client(api_key=GEMINI_API_KEY)


def analyze_message_with_gemini(message: str) -> dict:
    """
    Analyze message using Gemini LLM.
    Returns a suspicion score (0-100).
    0 = Safe, 50 = Neutral, 100 = Highly Malicious
    """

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
            "raw_response": text
        }

    except Exception as e:
        return {
            "score": 30,  # safe default if error
            "error": str(e)
        }