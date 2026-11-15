# Custom Demonstration Test Apps (Outside the 10 Benchmark Cases)

Use these folders or files whenever an evaluator or professor asks to test an application **other than the 10 pre-configured benchmark apps**.

---

### Folder 1: `custom_app_01_safe_report_service` (CLEAN / APPROVED)
* **Path to enter in UI**: `demo_custom_apps/custom_app_01_safe_report_service`
* **What it tests**: Clean corporate data report generator using `prettytable` and `python-dateutil`.
* **Expected Result**: **`APPROVED (CLEAN)`** (Risk $\approx 10\%-14\%$).
* **What to explain**: "This proves that completely custom third-party applications without vulnerabilities are accurately approved without false alarms."

---

### Folder 2: `custom_app_02_vulnerable_web_service` (VULNERABLE DEPENDENCIES)
* **Path to enter in UI**: `demo_custom_apps/custom_app_02_vulnerable_web_service`
* **What it tests**: Clean Python code that imports packages containing known high-severity CVEs (`pyshorteners==1.0.1` and `warcio==1.0.0`).
* **Expected Result**: **`QUARANTINED (BLOCKED)`** (Risk $\approx 59.2\%$, Threat Vector T6).
* **What to explain**: "This proves ProTECTION detects supply chain risk propagating through external packages even if the developer wrote clean code."

---

### Folder 3: `custom_app_03_malicious_code_injection` (SOURCE CODE BACKDOOR)
* **Path to enter in UI**: `demo_custom_apps/custom_app_03_malicious_code_injection`
* **What it tests**: Source code containing hardcoded credentials (Bandit B105), shell command injection (`os.system()`), and high-entropy base64 dynamic execution (Shannon Entropy $H > 6.2$).
* **Expected Result**: **`QUARANTINED (BLOCKED)`** (Risk $\approx 64\%-99\%$, Threat Vector T5).
* **What to explain**: "This demonstrates our multi-modal AST inspection and Shannon entropy engine blocking in-source backdoors before build execution."
