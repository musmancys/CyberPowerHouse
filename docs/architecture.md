# CyberPowerHouse Architecture

CyberPowerHouse uses a deterministic, error-isolated 6-agent pipeline orchestrated by FastAPI and streamed to the browser via Server-Sent Events (SSE).

```mermaid
flowchart TB
  UI[Browser SOC UI / CLI] -->|Consent + Target| Safety[Safety Layer: SSRF, Upload, RateLimit, Consent]
  Safety --> Orch[Async Orchestrator + SSE]
  Orch --> A1[1. ReconMapper]
  A1 --> A2[2. TransportAndCookieAnalyst]
  A1 --> A3[3. CodeInspector]
  A1 --> A4[4. SecretsAndSupplyChain]
  A1 --> A5[5. InfraAndThreatHunter]
  A1 --> A6[6. AuthPrivacyCompliance]
  A2 & A3 & A4 & A5 & A6 --> Synth[Senior Analyst Synthesizer]
  Synth --> Reports[Simple & Expert Reports / PDF / SARIF / SBOM / Badge]
  Synth --> Guide[Guide AI Chat + Fix Diffs + English/Urdu]
```
