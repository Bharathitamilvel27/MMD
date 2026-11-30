# main_orchestrator.py

from gemini_module import analyze_message_with_gemini, get_gemini_quota_status
from ioc_extractor import extract_urls
from vt_module import (scan_url_virustotal, scan_ip_virustotal, extract_ips_from_urls,
                       get_vt_quota_status)
from decision_engine import combine_results
from config import CHECK_IP_ADDRESSES


def analyze_message(message: str) -> dict:
    """
    Main pipeline controller.
    Analyzes message for security threats using multiple data sources.
    """

    # Step 1: Extract IoCs (URLs)
    urls = extract_urls(message)
    
    # Step 1b: Extract IP addresses from URLs
    ip_addresses = []
    if CHECK_IP_ADDRESSES:
        ip_addresses = extract_ips_from_urls(urls)

    # Step 2: LLM analysis
    gemini_result = analyze_message_with_gemini(message)

    # Step 3: VirusTotal scans for URLs
    vt_results = []
    for url in urls:
        vt_result = scan_url_virustotal(url)
        vt_results.append(vt_result)

    # Step 3b: VirusTotal scans for IP addresses
    ip_vt_results = []
    if CHECK_IP_ADDRESSES:
        for ip in ip_addresses:
            ip_result = scan_ip_virustotal(ip)
            ip_vt_results.append(ip_result)

    # Step 4: Combine
    final_result = combine_results(gemini_result, vt_results, urls)

    # Build comprehensive result
    result = {
        "input_message": message,
        "urls_found": urls,
        "ip_addresses_found": ip_addresses,
        "analysis": final_result,
        "url_scans": vt_results,
        "ip_scans": ip_vt_results if CHECK_IP_ADDRESSES else [],
        "api_quotas": {
            "virustotal": get_vt_quota_status(),
            "gemini": get_gemini_quota_status()
        }
    }

    return result


def print_analysis_report(result: dict):
    """Pretty print the analysis results with quota information."""
    print("\n" + "="*80)
    print("SECURITY ANALYSIS REPORT")
    print("="*80)
    
    print(f"\n📨 Input Message: {result['input_message']}")
    
    # URLs
    if result['urls_found']:
        print(f"\n🔗 URLs Found ({len(result['urls_found'])}):")
        for url in result['urls_found']:
            print(f"   - {url}")
    
    # IP Addresses
    if result['ip_addresses_found']:
        print(f"\n🖥️  IP Addresses Found ({len(result['ip_addresses_found'])}):")
        for ip in result['ip_addresses_found']:
            print(f"   - {ip}")
    
    # Analysis Result
    analysis = result['analysis']
    print(f"\n📊 Final Verdict:")
    print(f"   Status: {analysis.get('status', 'UNKNOWN')}")
    print(f"   Combined Score: {analysis.get('combined_score', 'N/A')}/100")
    print(f"   Confidence: {analysis.get('confidence', 'N/A')}")
    
    # URL Scans
    if result['url_scans']:
        print(f"\n🔗 URL Scan Results:")
        for vt_result in result['url_scans']:
            status = vt_result.get('status', 'scanned')
            cached = " (cached)" if vt_result.get('cached') else ""
            print(f"   {vt_result['url']}")
            print(f"      Score: {vt_result['score']}/100 [{status}{cached}]")
            if vt_result.get('error'):
                print(f"      Error: {vt_result['error']}")
    
    # IP Scans
    if result['ip_scans']:
        print(f"\n🖥️  IP Scan Results:")
        for ip_result in result['ip_scans']:
            status = ip_result.get('status', 'scanned')
            cached = " (cached)" if ip_result.get('cached') else ""
            print(f"   {ip_result['ip']}")
            print(f"      Score: {ip_result['score']}/100 [{status}{cached}]")
            if ip_result.get('error'):
                print(f"      Error: {ip_result['error']}")
    
    # API Quotas
    print(f"\n📈 API Quotas:")
    vt_quota = result['api_quotas']['virustotal']
    print(f"   VirusTotal:")
    print(f"      Daily:  {vt_quota['daily_used']}/{vt_quota['daily_limit']} ({vt_quota['daily_remaining']} remaining)")
    print(f"      Minute: {vt_quota['minute_used']}/{vt_quota['minute_limit']} ({vt_quota['minute_remaining']} remaining)")
    print(f"      Reset:  {vt_quota['daily_reset']}")
    
    gemini_quota = result['api_quotas']['gemini']
    print(f"   Gemini:")
    print(f"      Daily:  {gemini_quota['daily_used']}/{gemini_quota['daily_limit']} ({gemini_quota['daily_remaining']} remaining)")
    print(f"      Minute: {gemini_quota['minute_used']}/{gemini_quota['minute_limit']} ({gemini_quota['minute_remaining']} remaining)")
    print(f"      Reset:  {gemini_quota['daily_reset']}")
    
    print("\n" + "="*80)


# ✅ CLI test
if __name__ == "__main__":
    user_input = input("Enter message: ")
    result = analyze_message(user_input)
    print_analysis_report(result)