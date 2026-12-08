# CYBERGUARD

A local-first, privacy-preserving cybersecurity analysis platform designed for security analysts and developers to investigate suspicious URLs, emails, authentication logs, identity headers, and digital content without sending sensitive data to external clouds.

## Architecture
CYBERGUARD is built around a decoupled pipeline that separates deterministic signal extraction, neural inference, and risk scoring into isolated boundaries.

<img width="1600" height="1194" alt="CYBERGUARD Architecture" src="https://github.com/user-attachments/assets/d67ee7fd-1814-4172-92af-e384f7182ea5" />

- **Client**: Vanilla HTML/CSS/JavaScript single-page interface with live status polling and report exports.
- **API Layer**: FastAPI application providing REST endpoints, input validation, and optional API key middleware.
- **Service Layer**: Scan orchestrator managing synchronous and asynchronous scan execution via Redis and workers.
- **Detection Layer**: Deterministic rules extracting structural indicators, Shannon entropy, homoglyphs, SSRF, email heuristics, identity headers, and log anomalies.
- **Intelligence Layer**: Local model adapters implementing unified `DecisionModel` (`d3-edge` on CPU) and `NarrativeModel` (`LFM2.5-8B-A1B` on GPU via Ollama or `llama.cpp`) protocols, plus optional external threat intelligence.
- **Risk Engine**: Deterministic synthesis engine aggregating verified evidence into a 0–100 risk score and tier.
- **Reporting**: Immediate template report generation followed by asynchronous plain-English narrative reports.

## The two models

| Component | Architecture & Runtime | Role | Characteristics |
|---|---|---|---|
| **Decision-Based Model (`d3-edge`)** | 0.6B bidirectional decision model (CPU via `transformers`) | System 1 URL Classifier | Single forward pass without text generation; evaluates Yes/No, Choice, and Score questions (`phishing_probability`, `brand_impersonation`, `urgency_score`). |
| **Natural Language Model (`LFM2.5-8B-A1B`)** | 8B MoE (1.5B active parameters) quantized GGUF via Ollama / `llama.cpp` (GPU) | System 2 Semantic Reasoner & Narrator | Contextual reasoning, intent analysis, and plain-English narrative report generation (`num_predict: 200`, 45s timeout). |
| **Risk Engine** | Pure Python Logic (No I/O) | Final Scoring & Classification | Mathematical aggregation and evidence weighting. No model calls. |

Neither model decides the final score. The Risk Engine does.

## How to run

### Option A: Distrobox + Podman on Bluefin / Immutable Linux (Recommended)
Runs the entire stack (PostgreSQL, Redis, Ollama, FastAPI, and worker) inside a reproducible Fedora Distrobox container (`cyberguard-dev`) without modifying the host OS:

```bash
# 1. Create the Distrobox container once
distrobox-assemble create --file infrastructure/distrobox/distrobox.ini

# 2. Start CYBERGUARD (auto-enters cyberguard-dev and configures GPU/CPU overrides)
./scripts/start_server.sh
```
The application dashboard is available at `http://localhost:8000`.

To stop all services:
```bash
./scripts/stop_server.sh        # Stops API server, worker, and tunnel
./scripts/stop_server.sh --all  # Also stops PostgreSQL, Redis, and Ollama containers
```

### Option B: Local / Manual Execution inside Distrobox

1. **Enter the Container & Start Infrastructure**:
   ```bash
   distrobox enter cyberguard-dev
   podman-compose -f infrastructure/compose/docker-compose.yml -f infrastructure/compose/docker-compose.gpu-podman.yml up -d postgres redis ollama
   ollama create lfm2.5:8b-a1b -f infrastructure/ollama/Modelfile
   ```

2. **Environment & Dependencies**:
   ```bash
   uv venv --python 3.11 .venv
   source .venv/bin/activate
   uv pip install -r requirements.txt
   ```

3. **Database Migrations**:
   ```bash
   alembic upgrade head
   ```

4. **Start API Server**:
   ```bash
   python main.py
   ```

5. **Start Background Worker** (in a separate terminal):
   ```bash
   python -m app.backend.services.worker
   ```

### Environment Variables
Configure via `.env` or system environment variables:
- `DATABASE_URL` — PostgreSQL connection string (default: `postgresql+psycopg://cyberguard:cyberguard@localhost:5432/cyberguard`)
- `REDIS_URL` — Redis connection string (default: `redis://localhost:6379/0`)
- `DECISION_MODEL` — Active decision-based model adapter (`d3-edge` default, or `none`)
- `D3_EDGE_WEIGHTS_PATH` — Local directory for `d3-edge` weights (default: `./d3-edge-weights`)
- `D3_EDGE_DEVICE` — Execution device for decision-based model (default: `cpu`)
- `NARRATIVE_MODEL` — Active natural language model adapter (`lfm` default, or `none`)
- `LFM_BACKEND` — Inference server backend: `ollama` or `llamacpp` (default: `ollama`)
- `LFM_BASE_URL` — Natural language model endpoint (default: `http://localhost:11434`)
- `LFM_MODEL` — Model name (default: `lfm2.5:8b-a1b`)
- `API_KEY` — Optional shared-secret API key required via `X-API-Key` header (default: unset / disabled)
- `ALLOWED_ORIGINS` — Allowed CORS origins (default: `*`)

## Design decisions
- **Detection produces evidence; Risk Engine decides**: Models and heuristic detectors output raw evidence observations; the deterministic Risk Engine computes scores and bounds.
- **Local-first AI (no data leaves the machine)**: Sensitive URLs, credentials, and internal logs are processed entirely on-device with zero telemetry sent to cloud LLM providers.
- **Failure boundaries**: If the natural language model or decision-based model is offline or times out, the engine gracefully falls back to deterministic heuristics and template reports without breaking the scan.
- **Explainable**: Every finding displays its exact contributing weight and supporting signal evidence, avoiding black-box verdicts.

## Limitations
- Small local natural language models occasionally produce observations that fail evidence validation against the submitted input; strict Pydantic validation rejects ungrounded claims.
- Decision-based model thresholds may require local calibration for specialized enterprise domains.
- Designed as a single-user security analyst tool, not for multi-tenant high-throughput production workloads.
- External threat intelligence adapters (e.g., VirusTotal, URLScan) are optional and disabled by default.

## Tech stack
Python 3.11, FastAPI, PostgreSQL, Redis, background worker, `d3-edge` (CPU), `LFM2.5-8B-A1B` via Ollama/`llama.cpp` (GPU), vanilla JS frontend, Distrobox + Podman Compose.

## License
MIT
