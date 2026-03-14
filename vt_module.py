# vt_module.py

import requests
from config import VT_API_KEY
import base64


def scan_url_virustotal(url: str) -> dict:
    """
    Scan URL using VirusTotal.
    Returns detection score (0-100).
    
    Score calculation:
    - (malicious_count / total_count) * 100
    - If no results or error: returns 0 (safe)
    """

    headers = {
        "x-apikey": VT_API_KEY
    }

    # VirusTotal requires base64url encoding of the URL (without padding)
    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip('=')
    
    try:
        # GET existing scan results for this URL
        response = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers,
            timeout=20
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
            
            return {
                "url": url,
                "score": score,
                "malicious_count": malicious,
                "total_scans": total,
                "last_analysis_date": attributes.get("last_analysis_date")
            }
        
        elif response.status_code == 404:
            # URL not yet scanned in VT
            return {
                "url": url,
                "score": 0,
                "status": "not_scanned"
            }
        
        else:
            # API error
            return {
                "url": url,
                "score": 0,
                "error": f"VT API error: {response.status_code}"
            }

    except Exception as e:
        return {
            "url": url,
            "score": 0,
            "error": str(e)
        }