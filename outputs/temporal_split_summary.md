# Chronological (Temporal Split) Evaluation Summary

Evaluates resistance to temporal drift by training on the oldest 70% of packages and testing on the newest 30% of unseen releases.

| Model               |   Accuracy |   Precision |   Recall |   F1-Score |   ROC-AUC |   PR-AUC |       FPR |
|:--------------------|-----------:|------------:|---------:|-----------:|----------:|---------:|----------:|
| Logistic Regression |   0.982432 |    0.984194 | 0.979219 |   0.9817   |  0.980758 | 0.81417  | 0.0145871 |
| Random Forest       |   0.988243 |    0.98902  | 0.986521 |   0.987769 |  0.999522 | 0.999515 | 0.0101589 |
| Proposed HGAT GNN   |   0.967162 |    1        | 0.931761 |   0.964675 |  0.999391 | 0.999355 | 0         |