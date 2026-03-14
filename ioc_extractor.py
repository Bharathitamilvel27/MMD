# ioc_extractor.py

import re

# Improved regex to catch:
# 1. Full URLs: https://example.com/path
# 2. URLs without protocol: example.com/path
# 3. Just domains: example.com
URL_REGEX = r"(?:https?://)?(?:www\.)?[a-zA-Z0-9][-a-zA-Z0-9]*(?:\.[a-zA-Z0-9][-a-zA-Z0-9]*)+(?:/[^\s]*)?"


def extract_urls(text: str) -> list:
    """
    Extract URLs from input text.
    Matches:
    - Full URLs: https://example.com/path
    - URLs without protocol: example.com/path
    - Domain names: example.com
    """
    matches = re.findall(URL_REGEX, text)
    # Remove duplicates while preserving order
    seen = set()
    result = []
    for url in matches:
        if url not in seen and len(url) > 4:  # Filter out very short matches
            seen.add(url)
            # Ensure URL has protocol for VT scanning
            if not url.startswith('http'):
                url = 'https://' + url
            result.append(url)
    return result