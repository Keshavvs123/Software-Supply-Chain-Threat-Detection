# Application 03: File Organizer & Directory Cleaner
- **Category**: Minor / Low Risk Stance
- **Primary Function**: Sorts, classifies, and relocates user files into organized category directories.
- **Security Posture**:
  - Contains basic filesystem manipulation without strict sandbox boundaries.
  - Dependencies are unpinned with loose bounds (`>=`), presenting minor non-critical supply-chain risk.
  - No active malicious indicators or critical CVEs detected.
- **Supply-Chain Security Profile**:
  - Threat Vectors: None critical (Standard Minor Hygiene)
  - Security Profile: Desktop file management with loose dependency bounds.
