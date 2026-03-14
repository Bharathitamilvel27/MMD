# url_threat_detector.py
"""
Detect suspicious URL patterns that commonly indicate phishing/malware
"""
import re

# High-risk URL patterns
PHISHING_INDICATORS = {
    # Google Forms/Docs
    r"docs\.google\.com/(forms|spreadsheets|document)": 70,
    
    # Shortened URLs (common in phishing)
    r"(bit\.ly|tinyurl|ow\.ly|short\.link|goo\.gl)": 65,
    
    # Typosquatting patterns (missing letters, extra letters)
    r"(app1e|goog1e|microso1t|amaz0n|paypa1)": 75,
    
    # IP addresses instead of domain
    r"https?://(\d{1,3}\.){3}\d{1,3}": 60,
    
    # Suspicious subdomains
    r"https?://[a-z0-9-]*verify[a-z0-9-]*\.": 70,
    r"https?://[a-z0-9-]*confirm[a-z0-9-]*\.": 70,
    r"https?://[a-z0-9-]*update[a-z0-9-]*\.": 65,
    r"https?://[a-z0-9-]*login[a-z0-9-]*\.": 70,
    
    # Long obfuscated URLs
    r"https?://[a-z0-9]+\.[a-z]+/[a-z0-9?=&_-]{50,}": 60,
}


def detect_url_threat(url: str) -> dict:
    """
    Analyze URL patterns for phishing/malware indicators.
    Returns threat score (0-100).
    """
    url_lower = url.lower()
    max_score = 0
    matched_patterns = []
    
    for pattern, score in PHISHING_INDICATORS.items():
        if re.search(pattern, url_lower):
            max_score = max(max_score, score)
            matched_patterns.append(pattern)
    
    return {
        "url": url,
        "threat_score": max_score,
        "matched_patterns": len(matched_patterns),
        "is_suspicious": max_score >= 60
    }


def analyze_urls_for_threats(urls: list) -> dict:
    """
    Analyze all URLs for threat patterns.
    Returns highest threat score found.
    """
    if not urls:
        return {"highest_threat_score": 0, "has_suspicious_urls": False}
    
    threat_scores = []
    for url in urls:
        result = detect_url_threat(url)
        threat_scores.append(result["threat_score"])
    
    highest_threat = max(threat_scores) if threat_scores else 0
    
    return {
        "highest_threat_score": highest_threat,
        "has_suspicious_urls": highest_threat >= 60,
        "threat_scores": threat_scores
    }
