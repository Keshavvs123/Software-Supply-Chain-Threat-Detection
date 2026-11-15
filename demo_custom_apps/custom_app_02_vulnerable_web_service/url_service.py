"""
Custom Demo 2: Web Archiver & Link Analyzer Microservice (TRANSITIVE CVE ATTACK)
Use Case: Show this when your evaluator asks:
"What if the developer code looks normal, but an imported package has unpatched remote CVEs?"

Flaws Caught:
- Package pyshorteners==1.0.1 contains known critical CVE-2023-40587 (CVSS 8.8)
- Transitive reach into requests -> urllib3 cascades additional transitive vulnerabilities.
- Gatekeeper blocks the package before installation into the host environment.
"""

import sys
try:
    import pyshorteners
    import warcio
except ImportError:
    pass

def process_target_urls(url_list: list):
    """Parses incoming web pages and generates audit shortcuts."""
    results = {}
    for idx, target_url in enumerate(url_list):
        # Transitive parser flaw vulnerability trigger
        results[f"job_{idx}"] = f"Archived: {target_url}"
    return results

def main():
    print("=== Custom Link Analyzer Service ===")
    targets = ["https://example.com/api/v1", "https://internal-portal.local"]
    res = process_target_urls(targets)
    print(res)

if __name__ == "__main__":
    main()
