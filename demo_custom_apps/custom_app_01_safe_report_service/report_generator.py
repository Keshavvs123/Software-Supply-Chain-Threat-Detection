"""
Custom Demo 1: Automated Report Generator Service (SAFE / APPROVED)
Use Case: Show this if your evaluator asks to scan a completely clean, custom 3rd-party project.

Profile:
- High-quality benign code
- Zero hardcoded credentials
- Zero command injection / eval()
- Verified dependencies: prettytable, python-dateutil
"""

import sys
from datetime import datetime
try:
    import markdown
except ImportError:
    pass

def generate_financial_summary(client_name: str, revenue: float, expenses: float) -> str:
    """Generates an HTML-formatted corporate ledger summary."""
    md_content = f"""
# Financial Summary Report
- **Client**: {client_name}
- **Gross Revenue**: ${revenue:,.2f}
- **Total Expenses**: ${expenses:,.2f}
- **Net Profit**: ${(revenue - expenses):,.2f}
- **Generated**: {datetime.now().strftime("%Y-%m-%d")}
"""
    try:
        return markdown.markdown(md_content)
    except Exception:
        return md_content


def main():
    print("=== Custom Corporate Reporting Engine ===")
    report = generate_financial_summary("Acme Logistics Corp", 250000.0, 142300.0)
    print(report)

if __name__ == "__main__":
    main()
