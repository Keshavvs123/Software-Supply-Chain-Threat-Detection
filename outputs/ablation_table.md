                               Model Config Precision Recall F1-Score Accuracy ROC-AUC PR-AUC   FPR
              M1 (Dependency Topology Only)    0.7111 0.9438   0.8111   0.7759  0.7893 0.7157 39.9%
                    M2 (GitHub Health Only)    0.5136 0.9926   0.6769   0.5170  0.5076 0.5136 97.7%
             M3 (PyPI Release Cadence Only)    0.5124 0.9984   0.6772   0.5149  0.5286 0.6204 98.8%
          M4 (Logistic Regression Baseline)    0.9486 0.9682   0.9583   0.9570  0.9784 0.9841  5.5%
                M5 (Random Forest Baseline)    0.9957 0.9745   0.9850   0.9849  0.9970 0.9975  0.4%
Control: Degree-only LR (dependency counts)    0.7540 0.9555   0.8428   0.8184  0.8426 0.7760 32.4%
          Control: HGAT with shuffled edges    0.9867 0.9062   0.9447   0.9459  0.9848 0.9874  1.3%
            Proposed HGAT GNN (Full System)    0.9845 0.9735   0.9789   0.9786  0.9972 0.9976  1.6%