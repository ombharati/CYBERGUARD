# System Requirements & Specifications

CYBERGUARD is a local-first cybersecurity analysis engine designed to evaluate suspicious URLs, phishing emails, authentication logs, identity headers, and raw digital text. It delivers fast, deterministic threat intelligence backed by localized neural models—operating entirely on commodity developer hardware without mandatory cloud subscriptions or third-party data leakage.

---

## 1. Problem Statement & Motivation

Modern security triage workflows frequently suffer from three primary bottlenecks:
1. **Cloud Latency & Subscription Costs**: Relying on external cloud APIs (e.g. VirusTotal, commercial sandbox vendors) for every suspicious link introduces multi-second network roundtrips and steep API tier expenses.
2. **Data Privacy & Compliance Risks**: Submitting internal emails, sensitive employee correspondence, or proprietary staging URLs to external cloud vendors violates corporate privacy policies and regulatory frameworks (e.g. GDPR, HIPAA).
3. **Over-Reliance on Probabilistic AI**: Using unconstrained Large Language Models directly to generate risk scores leads to hallucinated verdicts, prompt injection vulnerabilities, and unpredictable false positives.

CYBERGUARD solves this by combining **fast deterministic rule engines**, a **CPU decision-based model (`d3-edge`)**, and an **on-device natural language model (`LFM2.5-8B-A1B`)** governed by a mathematical risk engine.

---

## 2. Hardware Budget & System Constraints

CYBERGUARD is calibrated to operate smoothly on developer laptops without thermal throttling or Out-Of-Memory (OOM) failures:

| Hardware Resource | Allocation / Budget | Role & Justification |
| :--- | :--- | :--- |
| **GPU (NVIDIA CUDA)** | 6.0 GB VRAM Total | Exclusively reserved for the natural language model (`LFM2.5-8B-A1B`, 8B MoE with 1.5B active parameters in quantized GGUF format via Ollama / `llama.cpp`). |
| **System RAM** | 16.0 GB Total | Accommodates the decision-based model (`d3-edge`, 0.6B on CPU), FastAPI process, PostgreSQL 16 container, Redis 7 container, and OS buffers. |
| **CPU Execution** | Multi-threaded CPU (`device="cpu"`) | Host/container-side execution for `d3-edge` decision inference, regex parsing, and URL tokenization to prevent GPU VRAM contention. |
| **Storage** | ~8 GB Disk Space | Includes GGUF model weights, local `d3-edge` weights (`./d3-edge-weights`), and Podman container images. |
| **Operating System** | Linux (Bluefin / Fedora Atomic via Distrobox, Ubuntu, Debian) or macOS | Direct POSIX socket support, rootless Podman virtualization, and local CUDA/CDI acceleration. |

---

## 3. Functional Requirements (FR)

### FR-1: Multi-Modal Target Intake & Normalization
- The system must accept primary input types:
  - `url`: Single web addresses (HTTP, HTTPS).
  - `email`: Structured email objects (with `sender`, `subject`, and `body`) or raw RFC-822 formatted message headers and content.
  - `content`: Unstructured text excerpts, SMS/smishing messages, or customer support transcripts.
  - `logs`: Authentication and system log streams.
  - `identity` / `headers`: Raw email headers for sender spoofing inspection.
- Input must be normalized before processing: whitespace trimming, URL scheme resolution, email header extraction, and URL extraction from message bodies.

### FR-2: Deterministic Heuristic Detection
- Every scan must execute objective, deterministic pattern checks before any neural inference:
  - **URL Engine**: IP address literals as hostnames, excessive subdomains (>= 3), high Shannon entropy in paths/queries, suspicious Top-Level Domains (TLDs), credential harvester keywords (`login`, `verify`, `banking`, `secure`, `update`), homoglyph/typosquatting indicators, and SSRF subnet validation.
  - **Email Engine**: Display name vs. header mismatches, urgency markers (`immediate`, `suspended`, `unauthorized`), suspicious attachment extensions (`.exe`, `.scr`, `.vbs`, `.iso`, `.zip`), and extraction of all embedded hyperlinks.
- All detected patterns must be emitted as distinct, timestamped findings with associated severity tags (`low`, `medium`, `high`).

### FR-3: Tiered Local AI Intelligence
- **Tier 1 (Decision-Based Model — `d3-edge`)**:
  - System 1 fast decision model running on CPU (`DecisionModel` protocol).
  - Receives compact, focused URL strings and answers typed Choice, Yes/No (`noul`), and Score questions in a single forward pass without generating text.
  - Evaluates phishing probability, brand impersonation, and language urgency. Never receives entire raw email bodies.
- **Tier 2 (Natural Language Model — `LFM2.5-8B-A1B`)**:
  - System 2 contextual reasoning and narrative engine running on GPU via local Ollama or `llama.cpp` (`NarrativeModel` protocol).
  - Evaluates complex social engineering narratives, pretexting, urgency framing, and multi-link email bodies.
  - Emits structured JSON findings and plain-English narrative reports (`report_generated_by: "lfm"`).
  - Constrained by strict generation limits (`num_predict: 200`, 45s timeout) to ensure bounded latency.

### FR-4: Centralized Mathematical Risk Engine
- Risk decisions must be decoupled from individual detectors.
- The Risk Engine must aggregate deterministic findings, neural probability signals, and optional external threat intel into a normalized composite score between `0` and `100`.
- The engine enforces **hard compound rule floors**:
  - Confirmed SSRF / private network target or critical infrastructure risk: minimum score `88`.
  - Brand lookalike domain combined with sensitive path: minimum score `85`.
  - High decision-model phishing probability (>= 0.88): minimum score `80`.
- Final scores map deterministically to classification tiers:
  - `Safe`: `0` to `20`
  - `Low`: `21` to `40`
  - `Medium`: `41` to `60`
  - `High`: `61` to `80`
  - `Critical`: `81` to `100`

### FR-5: Audit Trail & Scan Persistence
- Every completed or failed scan must be persisted to PostgreSQL 16.
- The schema stores parent scan metadata (ID, target, score, classification, summary, signals, report text) and child findings (severity, title, description, category, weight, evidence, source) with foreign key cascade guarantees.
- The API must support querying scan history and individual scan reports by ID.

### FR-6: Telemetry & Executive Reporting
- Reports provide an executive summary, granular findings list, human-readable explanation, recommended actions, and structured signal counts:
  - Deterministic Rules Triggered
  - AI Reasoning Flags
  - External Threat Intel Hits
  - Total Correlated Signals

---

## 4. Non-Functional Requirements (NFR)

### NFR-1: Performance & Latency Budgets
- **Fast Deterministic Path**: Scans relying purely on heuristics and CPU decision inference must remain lightweight and non-blocking.
- **Deep Reasoning Path**: Asynchronous background narrative generation via the natural language model runs outside the synchronous scan response path.
- **Database Query Latency**: Scan history retrieval must return quickly via indexed queries.

### NFR-2: Offline Independence & Zero-Cloud Mandate
- The system must function completely without internet access (`HF_HUB_OFFLINE=1`, `TRANSFORMERS_OFFLINE=1`, `local_files_only=True`).
- Optional external intelligence adapters (VirusTotal, URLScan) must have strict 5-second timeouts and run in non-blocking async tasks.
- If an external adapter fails or is unreachable, the core scan must finish successfully using local detection logic.

### NFR-3: Asynchronous Queueing & Concurrency
- The system supports both direct synchronous execution and decoupled queue-based processing via Redis 7.
- If Redis is unavailable, the application gracefully degrades to in-process synchronous execution.

### NFR-4: Data Privacy & Security Guardrails
- **No Remote Telemetry**: Analyzed employee emails, credentials, and network URLs must never be transmitted to external telemetry endpoints.
- **SSRF Immunity**: The system must never initiate HTTP requests or DNS queries to private networks, loopback addresses, or cloud metadata endpoints.
- **Prompt Injection Resilience**: User content passed to natural language models must be isolated inside structured quotation envelopes. Language models cannot modify risk scores or dismiss objective security findings.

---

## 5. Explicit Non-Goals & System Boundaries

To maintain focus and high operational reliability, CYBERGUARD explicitly defines what it is **not**:

1. **Not an Active Network Proxy or Firewall**: CYBERGUARD does not perform inline packet filtering or automated DNS blackhole routing. It acts as an analysis and triage service called by upstream mail transfer agents (MTAs), webhooks, or SOC analysts.
2. **Not a Dynamic Malware Sandbox**: CYBERGUARD analyzes textual, lexical, and structural features of URLs, emails, and content. It does not spin up virtual machines or execute compiled binaries (`.exe`, `.dll`, `.elf`).
3. **Not a Full-Scale SIEM**: While CYBERGUARD maintains a complete history of its own scans, it does not ingest continuous live syslog streams or endpoint EDR telemetry.
