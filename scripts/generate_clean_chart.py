import os
import matplotlib.pyplot as plt

# Live honest measured benchmark results
apps_data = [
    {"name": "App 1: Scientific Calculator CLI", "score": 20.9, "verdict": "PASS", "color": "#22c55e"},
    {"name": "App 2: Markdown Document Processor", "score": 25.6, "verdict": "PASS", "color": "#22c55e"},
    {"name": "App 3: Desktop File Organizer", "score": 12.7, "verdict": "PASS", "color": "#22c55e"},
    {"name": "App 4: Weather Intelligence CLI", "score": 31.4, "verdict": "MONITOR", "color": "#f59e0b"},
    {"name": "App 5: Currency Exchange Converter", "score": 58.8, "verdict": "BLOCK", "color": "#ef4444"},
    {"name": "App 6: Corporate Employee Directory", "score": 58.8, "verdict": "BLOCK", "color": "#ef4444"},
    {"name": "App 7: System Monitoring Daemon", "score": 89.8, "verdict": "BLOCK", "color": "#ef4444"},
    {"name": "App 8: Cryptographic Protection Utility", "score": 64.8, "verdict": "BLOCK", "color": "#ef4444"},
    {"name": "App 9: Web Archival & Link Scraper", "score": 59.2, "verdict": "BLOCK", "color": "#ef4444"},
    {"name": "App 10: Enterprise Workflow Engine", "score": 99.0, "verdict": "BLOCK", "color": "#ef4444"},
]

app_names = [a["name"] for a in apps_data]
scores = [a["score"] for a in apps_data]
colors = [a["color"] for a in apps_data]

plt.figure(figsize=(11, 6), dpi=300)
plt.style.use('seaborn-v0_8-whitegrid' if 'seaborn-v0_8-whitegrid' in plt.style.available else 'default')

y_pos = range(len(app_names))
bar_height = 0.55

bars = plt.barh(y_pos, scores, height=bar_height, color=colors, edgecolor="#1e293b", linewidth=1.2, alpha=0.92)

# Safety Decision Threshold Lines
plt.axvline(x=30.0, color="#22c55e", linestyle="--", linewidth=1.6, label="Approved Safe Policy Threshold (R <= 30%)")
plt.axvline(x=60.0, color="#ef4444", linestyle="--", linewidth=1.6, label="Quarantine Trigger Threshold (R >= 60%)")

# Label each bar with exact percentage and action
for i, (score, bar) in enumerate(zip(scores, bars)):
    code = apps_data[i]["verdict"]
    plt.text(score + 1.2, i, f"{score:.1f}% [{code}]", va='center', ha='left', fontsize=9.5, fontweight='bold', color="#0f172a")

plt.yticks(y_pos, app_names, fontsize=9.5, fontweight='bold', color="#1e293b")
plt.xticks(range(0, 110, 10), fontsize=9)
plt.xlabel("Quantified Supply Chain Risk Score (%)", fontsize=11, fontweight='bold', labelpad=8)
plt.title("Empirical Gatekeeper Risk Evaluation Across 10 Benchmark Applications", fontsize=12, fontweight='bold', pad=12)
plt.xlim(0, 112)
plt.gca().invert_yaxis()  # Put App 1 at the top, App 10 at the bottom

# Custom legend
from matplotlib.patches import Patch
legend_elements = [
    Patch(facecolor="#22c55e", edgecolor="#1e293b", label="Approved / Low Risk"),
    Patch(facecolor="#f59e0b", edgecolor="#1e293b", label="Monitor Advisory Tier"),
    Patch(facecolor="#ef4444", edgecolor="#1e293b", label="Quarantined / High Risk"),
]
leg1 = plt.legend(handles=legend_elements, loc="lower right", frameon=True, fontsize=9)
plt.gca().add_artist(leg1)

plt.tight_layout()

# Save to target paths
for out_p in ["outputs/10_applications_risk_comparison.png", "10_applications_risk_comparison.png", "graphs/10_applications_risk_comparison.png"]:
    os.makedirs(os.path.dirname(out_p) if os.path.dirname(out_p) else ".", exist_ok=True)
    plt.savefig(out_p, dpi=300)
    print(f"Saved: {out_p}")

plt.close()
