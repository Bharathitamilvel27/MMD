# decision_engine.py

from config import (
    THRESHOLD_MALICIOUS,
    THRESHOLD_SUSPICIOUS,
    GEMINI_WEIGHT,
    VT_WEIGHT
)
from url_threat_detector import analyze_urls_for_threats


def combine_results(gemini_result: dict, vt_results: list, urls: list = None) -> dict:
    """
    Combine Gemini LLM score + VirusTotal detection ratio + URL pattern analysis.
    
    VT-Driven Decision Logic (PRIORITIZED):
    - If any VT score >= 5 → MALICIOUS (VirusTotal detected threat)
    - If any VT score < 5 but > 0 → SUSPICIOUS (Some detection)
    
    Fallback (only if VT has no detections):
        combined_score = (gemini_score × GEMINI_WEIGHT) + (avg_vt_score × VT_WEIGHT)
        score >= THRESHOLD_MALICIOUS (60) → MALICIOUS
        THRESHOLD_SUSPICIOUS (30) <= score < 60 → SUSPICIOUS
        score < 30 → SAFE
    """

    # Get LLM score
    gemini_score = gemini_result.get("score", 0)

    # Get VT scores and calculate average
    vt_scores = []
    for vt_result in vt_results:
        if isinstance(vt_result, dict) and "score" in vt_result:
            vt_scores.append(vt_result["score"])
    
    vt_score_avg = sum(vt_scores) / len(vt_scores) if vt_scores else 0
    max_vt_score = max(vt_scores) if vt_scores else 0

    # Check for URL threat patterns
    url_threat_analysis = {"highest_threat_score": 0, "has_suspicious_urls": False}
    if urls:
        url_threat_analysis = analyze_urls_for_threats(urls)

    # PRIMARY: VT-driven decision logic
    if max_vt_score >= 5:
        final_verdict = "MALICIOUS"
    elif max_vt_score > 0:
        final_verdict = "SUSPICIOUS"
    else:
        # FALLBACK: Use weighted combined score (only when VT has no detections)
        combined_score = (gemini_score * GEMINI_WEIGHT) + (vt_score_avg * VT_WEIGHT)
        
        # Boost score if URLs match phishing patterns
        if url_threat_analysis["has_suspicious_urls"]:
            url_threat_boost = url_threat_analysis["highest_threat_score"] * 0.3
            combined_score += url_threat_boost

        # Determine verdict based on thresholds
        if combined_score >= THRESHOLD_MALICIOUS:
            final_verdict = "MALICIOUS"
        elif combined_score >= THRESHOLD_SUSPICIOUS:
            final_verdict = "SUSPICIOUS"
        else:
            final_verdict = "SAFE"

    # Calculate combined score for reference
    combined_score = (gemini_score * GEMINI_WEIGHT) + (vt_score_avg * VT_WEIGHT)

    return {
        "status": final_verdict,
        "final_verdict": final_verdict,
        "combined_score": round(combined_score, 2),
        "confidence": "high" if max_vt_score > 0 else "medium",
        "gemini_score": gemini_score,
        "vt_scores": vt_scores,
        "vt_average": round(vt_score_avg, 2),
        "vt_max": max_vt_score,
        "url_threat_score": url_threat_analysis["highest_threat_score"],
        "threshold_malicious": THRESHOLD_MALICIOUS,
        "threshold_suspicious": THRESHOLD_SUSPICIOUS,
        "vt_decision_rule": f"VT max={max_vt_score}: {'>=5→MALICIOUS' if max_vt_score >= 5 else f'1-5→SUSPICIOUS' if max_vt_score > 0 else 'Use fallback logic'}"
    }