# CYBERGUARD Architecture

## 1. Architectural Overview

CYBERGUARD follows a layered architecture where each subsystem has a defined responsibility.

```text
┌─────────────────────────────────────────────────────────────┐
│                         CLIENT                              │
│              HTML / CSS / JavaScript Frontend               │
└────────────────────────────┬────────────────────────────────┘
                             │
                         HTTP / JSON
                             │
                             ▼
┌─────────────────────────────────────────────────────────────┐
│                         API LAYER                            │
│                         FastAPI                              │
│                                                             │
│ API Key Auth │ Request Validation │ Routing │ Error Handling│
└────────────────────────────┬────────────────────────────────┘
                             │
                             ▼
┌─────────────────────────────────────────────────────────────┐
│                       SERVICE LAYER                          │
│                                                             │
│                    Scan Orchestrator                         │
│                             │                               │
│          ┌──────────────────┼──────────────────┐            │
│          ▼                  ▼                  ▼            │
│     URL Analysis       Email Analysis     Content Analysis │
└──────────┬──────────────────┬──────────────────┬────────────┘
           │                  │                  │
           └──────────────────┼──────────────────┘
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                      DETECTION LAYER                         │
│                                                             │
│  Heuristic Rules │ Domain Analysis │ Pattern Detection      │
└────────────────────────────┬────────────────────────────────┘
                             │
                             │ Findings / Signals
                             ▼
┌─────────────────────────────────────────────────────────────┐
│                     INTELLIGENCE LAYER                       │
│                                                             │
│ Decision Model │ Natural Language Model │ Threat Intel │ DNS │
└────────────────────────────┬────────────────────────────────┘
                             │
                             │ Normalized Signals
                             ▼
┌─────────────────────────────────────────────────────────────┐
│                       RISK ENGINE                            │
│                                                             │
│  Signal Normalization → Aggregation → Score → Classification│
└────────────────────────────┬────────────────────────────────┘
                             │
                             ▼
┌─────────────────────────────────────────────────────────────┐
│                       REPORTING                              │
│                                                             │
│       Findings │ Evidence │ Explanation │ Final Result      │
└────────────────────────────┬────────────────────────────────┘
                             │
                    ┌────────┴────────┐
                    ▼                 ▼
              PostgreSQL          API Response
                    │                 │
                    ▼                 ▼
               Scan History        Frontend
                                     │
                              (polls for report
                               upgrade via
                               /report endpoint)
```

### Two-Phase Report Generation

1. **Phase 1 (Synchronous)**: Upon scan completion, a deterministic **template-based report** is generated instantly from findings, signals, and metadata. This is stored as the initial `report_text` (`report_generated_by = "template"`) and the scan is marked `completed`.
2. **Phase 2 (Asynchronous)**: A background task (`_background_generate_report`) invokes the active `NarrativeModel` (natural language model `LFM2.5-8B-A1B`) to produce a **plain-English narrative report**. When ready, it updates `report_text` and sets `report_generated_by = "lfm"` in the database. The frontend polls `GET /api/v1/scans/{id}` to transparently upgrade the displayed report.

---

## 2. Layer Responsibilities

| Layer | Responsibility |
|---|---|
| **Client** | Collect input and present analysis results |
| **API** | Validate requests, expose endpoints, return structured responses |
| **Services** | Coordinate the analysis workflow |
| **Detection** | Generate deterministic findings from input |
| **Intelligence** | Provide decision-based classification, natural language reasoning, DNS, reputation, and external signals |
| **Risk Engine** | Normalize and combine signals into the final risk assessment |
| **Reporting** | Convert analysis results into a consistent report |
| **Database** | Persist scans and findings |

Each layer should depend on defined interfaces (`DecisionModel`, `NarrativeModel`) rather than implementation details of another layer.

---

## 3. Analysis Pipeline

A scan moves through the system in a fixed logical sequence:

```text
Input
  │
  ▼
Validation
  │
  ▼
Normalization
  │
  ▼
Signal Extraction
  │
  ├───────────────┬────────────────┐
  ▼               ▼                ▼
Rules             AI          External Intel
  │               │                │
  └───────────────┴────────────────┘
                  │
                  ▼
            Signal Normalization
                  │
                  ▼
             Risk Engine
                  │
          ┌───────┴────────┐
          ▼                ▼
       Findings          Score
          │                │
          └───────┬────────┘
                  ▼
              Classification
                  │
                  ▼
               Report
                  │
          ┌───────┴───────┐
          ▼               ▼
      PostgreSQL       API Response
```

The pipeline separates **detection** from **decision-making**.

Detection produces evidence. The Risk Engine determines how that evidence contributes to the final assessment.

---

## 4. Component Boundaries

### API

Owns:

```text
HTTP
Request validation
Response schemas
Routing
Error handling
```

Does not own detection logic or scoring formulas.

### Service Layer

Owns:

```text
Scan orchestration
Dependency coordination
Analysis workflow
Persistence coordination
```

It determines **which components execute and in what order**.

### Detection

Owns:

```text
URL rules
Email heuristics
Content indicators
Domain analysis
Identity & log analyzers
Finding generation
```

A detector returns structured findings rather than directly modifying the final risk score.

### Intelligence Adapters

External and local AI systems are isolated behind protocol interfaces (`DecisionModel` and `NarrativeModel`) and resolved via factory functions (`get_decision_model`, `get_narrative_model`).

```text
                Internal Interfaces
        (DecisionModel / NarrativeModel)
                       │
      ┌────────────────┼────────────────┬──────────────┐
      ▼                ▼                ▼              ▼
Decision Model   Natural Language   VirusTotal     urlscan
 (d3-edge CPU)   Model (LFM2.5 GPU)  Adapter       Adapter
```

The rest of CYBERGUARD does not depend directly on specific model implementations or external SDKs.

---

## 5. Risk Engine

The Risk Engine is the central decision boundary.

```text
              Detection Findings
                      │
                      │
                AI Signals
                      │
                      │
              External Signals
                      │
                      ▼
             ┌─────────────────┐
             │  Normalization   │
             └────────┬────────┘
                      ▼
             ┌─────────────────┐
             │   Aggregation   │
             └────────┬────────┘
                      ▼
                Score 0–100
                      │
                      ▼
               Classification
                      │
                      ▼
                  Report
```

Its responsibilities are limited to:

1. Normalize heterogeneous signals using a strict sum-of-weights model (e.g. `raw_sum = sum(finding.weight)`).
2. Apply safety floors based on the highest severity finding (e.g. Critical finding guarantees score ≥ 81).
3. Produce the final composite score (capped at 98).
4. Map the score to a normalized classification (`Safe`, `Low`, `Medium`, `High`, `Critical`).
5. Generate evidence math mapping to preserve the exact arithmetic used to reach the result.

It does not perform HTTP requests, database operations, or model inference.

---

## 6. Data Model

The core persistence model contains `scans`, `scan_findings`, and `idempotency_keys`:

```text
┌──────────────────────┐
│        scans         │
├──────────────────────┤
│ id                   │
│ input_type           │
│ target               │
│ raw_input            │
│ risk_score           │
│ classification       │
│ summary              │
│ explanation          │
│ report_text          │
│ report_generated_by  │
│ status               │
│ created_at           │
└──────────┬───────────┘
           │
           │ 1:N
           ▼
┌──────────────────────┐
│    scan_findings     │
├──────────────────────┤
│ id                   │
│ scan_id              │
│ severity             │
│ title                │
│ description          │
│ category             │
│ signal_type          │
│ weight               │
│ evidence             │
│ source               │
│ created_at           │
└──────────────────────┘
```

---

## 7. Dependency Direction

Dependencies flow toward internal application abstractions.

```text
Frontend
   │
   ▼
API
   │
   ▼
Services
   │
   ├──────────────► Detection
   │
   ├──────────────► Intelligence Interfaces (DecisionModel / NarrativeModel)
   │                         │
   │                         ├── Decision-Based Model (d3-edge)
   │                         ├── Natural Language Model (LFM2.5-8B-A1B)
   │                         ├── VirusTotal
   │                         └── urlscan
   │
   ├──────────────► Risk Engine
   │
   └──────────────► Persistence
```

External implementations remain at the boundary, preventing model-specific formats and failures from propagating through the application.

---

## 8. Failure Boundaries

Optional dependencies must not become mandatory failure points.

```text
                    Scan
                     │
          ┌──────────┼──────────┐
          ▼          ▼          ▼
        Rules    Decision     Threat Intel /
                  Model       Natural Language Model
          │          │          │
          │          X          X
          │       unavailable  timeout
          │          │          │
          └──────────┴──────────┘
                     │
                     ▼
                Risk Engine
                     │
                     ▼
               Valid Report
```

Local deterministic analysis remains capable of producing a valid score and template report when optional intelligence providers or AI models are unavailable.

---

## 9. Context-Aware Detection Philosophy

Detection rules follow a **context-aware** rather than **keyword-matching** model.

A signal like `/login` in a URL path is only meaningful when combined with a domain or behavior mismatch. Each rule asks three questions:

1. **Identity Check**: Does the domain match the claimed brand?
2. **Behavior Check**: Is this action expected in context?
3. **Request Check**: Is something being asked that a real service wouldn't ask?

If all three are clean, the keyword is noise. This prevents false positives on legitimate banking, SaaS, and payment URLs.
