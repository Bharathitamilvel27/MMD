# main_orchestrator.py

from gemini_module import analyze_message_with_gemini
from ioc_extractor import extract_urls
from vt_module import scan_url_virustotal
from decision_engine import combine_results


def analyze_message(message: str) -> dict:
    """
    Main pipeline controller.
    """

    # Step 1: Extract IoCs
    urls = extract_urls(message)

    # Step 2: LLM analysis
    gemini_result = analyze_message_with_gemini(message)

    # Step 3: VirusTotal scans
    vt_results = []
    for url in urls:
        vt_result = scan_url_virustotal(url)
        vt_results.append(vt_result)

    # Step 4: Combine
    final_result = combine_results(gemini_result, vt_results, urls)

    return {
        "input_message": message,
        "urls_found": urls,
        "analysis": final_result
    }


# ✅ CLI test
if __name__ == "__main__":
    user_input = input("Enter message: ")
    result = analyze_message(user_input)
    print(result)