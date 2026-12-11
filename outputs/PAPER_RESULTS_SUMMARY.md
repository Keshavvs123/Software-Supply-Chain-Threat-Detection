# ProTECTION — Master Paper Results & Updated Artifacts Summary
**Generated:** 2026-12-03 (All scripts re-executed; 22/22 checks passed in `scripts/check_results.py`)

---

## 1. Dataset & Split Configuration
- **Total Dataset:** `24,666` Python packages, `79,741` heterogeneous dependency edges (`dataset/Supply_Chain_Risk_Dataset_v2.xlsx`)
- **Stratified Random Split (70 / 15 / 15):**
  - Train: `17,266` packages (70%)
  - Validation: `3,700` packages (15%)
  - Held-Out Test: `3,700` packages (15%)
- **Class Distribution:** `12,569` Vulnerable (`51.0%`), `12,097` Clean (`49.0%`)

---

## 2. Held-Out Test Set & Ablation Results (Table II)
Source: [`outputs/ablation_study_results.csv`](file:///Users/hamsabk/Documents/project/outputs/ablation_study_results.csv) & [`outputs/ablation_table.md`](file:///Users/hamsabk/Documents/project/outputs/ablation_table.md)

| Model Configuration | Precision | Recall | F1-Score | Accuracy | ROC-AUC | PR-AUC | FPR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **M1 (Dependency Topology Only)** | 0.7111 | 0.9438 | 0.8111 | 0.7759 | 0.7893 | 0.7157 | 39.9% |
| **M2 (GitHub Health Only)** | 0.5136 | 0.9926 | 0.6769 | 0.5170 | 0.5076 | 0.5136 | 97.7% |
| **M3 (PyPI Release Cadence Only)** | 0.5124 | 0.9984 | 0.6772 | 0.5149 | 0.5286 | 0.6204 | 98.8% |
| **M4 (Logistic Regression Baseline)** | 0.9486 | 0.9682 | 0.9583 | 0.9570 | 0.9784 | 0.9841 | 5.5% |
| **M5 (Random Forest Baseline)** | 0.9957 | 0.9745 | 0.9850 | 0.9849 | 0.9970 | 0.9975 | 0.4% |
| **Control: Degree-only LR** | 0.7540 | 0.9555 | 0.8428 | 0.8184 | 0.8426 | 0.7760 | 32.4% |
| **Control: HGAT with Shuffled Edges** | 0.9867 | 0.9062 | 0.9447 | 0.9459 | 0.9848 | 0.9874 | 1.3% |
| **Proposed HGAT GNN (Full System)** | **0.9845** | **0.9735** | **0.9789** | **0.9786** | **0.9972** | **0.9976** | **1.6%** |

---

## 3. 5-Fold Cross-Validation & McNemar Statistical Test (Table V)
Source: [`outputs/5fold_cv_summary.md`](file:///Users/hamsabk/Documents/project/outputs/5fold_cv_summary.md) & [`outputs/5fold_cv_results.csv`](file:///Users/hamsabk/Documents/project/outputs/5fold_cv_results.csv)

| Model | Accuracy | Precision | Recall | F1-Score | ROC-AUC | FPR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Logistic Regression** | 0.9548 ± 0.0037 | 0.9502 ± 0.0044 | 0.9617 ± 0.0051 | 0.9559 ± 0.0036 | 0.9756 ± 0.0038 | 5.24% ± 0.48% |
| **Random Forest** | 0.9820 ± 0.0012 | 0.9963 ± 0.0011 | 0.9682 ± 0.0033 | 0.9820 ± 0.0012 | 0.9965 ± 0.0003 | 0.37% ± 0.11% |
| **Proposed HGAT GNN** | **0.9634 ± 0.0065** | **0.9910 ± 0.0088** | **0.9368 ± 0.0209** | **0.9629 ± 0.0071** | **0.9947 ± 0.0003** | **0.91% ± 0.90%** |

- **HGAT vs. Random Forest:** Edwards $\chi^2 = 349.02$, $p = 8.7951 \times 10^{-88}$ ($p < 0.001$)
- **HGAT vs. Logistic Regression:** Edwards $\chi^2 = 38.92$, $p = 3.9551 \times 10^{-10}$ ($p < 0.001$)

---

## 4. Chronological Forward-in-Time Split (70% Train / 30% Unseen Test)
Source: [`outputs/temporal_split_summary.md`](file:///Users/hamsabk/Documents/project/outputs/temporal_split_summary.md) & [`outputs/temporal_split_results.csv`](file:///Users/hamsabk/Documents/project/outputs/temporal_split_results.csv)

| Model | Accuracy | Precision | Recall | F1-Score | ROC-AUC | FPR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Logistic Regression** | 0.9824 | 0.9842 | 0.9792 | 0.9817 | 0.9808 | 1.46% |
| **Random Forest** | 0.9882 | 0.9890 | 0.9865 | 0.9878 | 0.9995 | 1.02% |
| **Proposed HGAT GNN** | **0.9672** | **1.0000** | **0.9318** | **0.9647** | **0.9994** | **0.00%** |

---

## 5. 10 Benchmark Applications Evaluation (Table IV & Fig. 7)
Source: [`outputs/10_applications_evaluation.md`](file:///Users/hamsabk/Documents/project/outputs/10_applications_evaluation.md) & [`outputs/10_applications_risk_comparison.png`](file:///Users/hamsabk/Documents/project/outputs/10_applications_risk_comparison.png)

| App | Application Name | Measured Risk | Gatekeeper Verdict | Result |
| :---: | :--- | :---: | :--- | :---: |
| **01** | Scientific Calculator CLI | `7.2%` | APPROVED (CLEAN) | PASS |
| **02** | Markdown Document Processor | `7.2%` | APPROVED (CLEAN) | PASS |
| **03** | Desktop File Organizer | `19.2%` | APPROVED (LOW RISK) | PASS |
| **04** | Weather Intelligence CLI | `36.8%` | MONITOR (MEDIUM RISK) | PASS |
| **05** | Currency Exchange Converter | `58.8%` | QUARANTINED (BLOCKED) | PASS |
| **06** | Corporate Employee Directory | `58.8%` | QUARANTINED (BLOCKED) | PASS |
| **07** | System Monitoring Daemon | `89.8%` | QUARANTINED (BLOCKED) | PASS |
| **08** | Cryptographic Protection Utility | `64.8%` | QUARANTINED (BLOCKED) | PASS |
| **09** | Web Archival & Link Scraper | `59.2%` | QUARANTINED (BLOCKED) | PASS |
| **10** | Enterprise Workflow Engine | `99.0%` | QUARANTINED (BLOCKED) | PASS |

- **Benchmark Score:** **10/10 PASS (100.0% Ground-Truth Agreement)** | **FPR:** `0.0%` | **FNR:** `0.0%`

---

## 6. Threat Vector Suite (`T1`–`T6`)
Source: [`outputs/threat_vector_eval_summary.md`](file:///Users/hamsabk/Documents/project/outputs/threat_vector_eval_summary.md)
- **Total Intercepted:** **10 / 10 (100.0%)** across T1 (2/2), T2 (2/2), T3 (2/2), T4 (1/1), T5 (2/2), T6 (1/1).

---

## 7. Updated Paper Figures (All Synced in `outputs/`, `graphs/`, and Project Root)
- **PR Curve (`pr_curve.png`):** Matches `outputs/ablation_study_results.csv` (`HGAT PR-AUC = 0.998`, `RF PR-AUC = 0.998`, `LR PR-AUC = 0.984`).
  - *Recommended Caption:* `Precision-Recall (PR) Curve of the Proposed HGAT Model Across Detection Thresholds.`
- **10-App Benchmark Chart (`10_applications_risk_comparison.png`):** Matches `outputs/10_applications_evaluation.md` (`7.2%`, `7.2%`, `19.2%`, `36.8%`, ..., `99.0%`), with `App 10` label unclipped.
- **Gradient Saliency Donut (`shap_donut_chart.png`):** Retitled `"Global Feature Importance Attribution (Gradient Saliency)"`.
