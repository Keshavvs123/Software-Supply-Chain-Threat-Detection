# Application 04: Weather Intelligence CLI
- **Category**: Moderate Risk Profile (Needs Monitoring)
- **Primary Function**: Queries remote endpoints to retrieve meteorological metrics and formats terminal reports.
- **Security Posture**:
  - Contains network requests without strict timeouts.
  - Dependencies are unpinned, exposing the application to upstream version drift.
  - Network blast radius and transitive tree depth warrant security logging.
- **Supply-Chain Security Profile**:
  - Threat Vectors: Upstream Unpinned Dependency Boundaries
  - Security Profile: Network fetch client requiring monitoring posture.
