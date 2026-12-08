# Developer Guide & Local Workflow

This guide covers setting up your local environment, code conventions, test execution, and architectural rules for contributing to CYBERGUARD.

---

## 1. Environment Setup

### Prerequisites
- Linux (Bluefin / Fedora Atomic via Distrobox, Ubuntu, or Debian) or macOS
- Distrobox + Podman (for immutable hosts like Bluefin)
- `uv` with pinned Python 3.11 (automatically provisioned inside `cyberguard-dev` via `infrastructure/distrobox/post-create.sh`)
- Local weights for the decision-based model (`./d3-edge-weights`) and natural language model (`LFM2.5-8B-A1B` GGUF under `~/.cache/huggingface/hub/`)

### Initial Workspace Setup (Distrobox)
```bash
# Clone the repository
git clone https://github.com/ombharati/CYBERGUARD.git
cd CYBERGUARD

# Create and enter the reproducible Fedora Distrobox environment
distrobox-assemble create --file infrastructure/distrobox/distrobox.ini
distrobox enter cyberguard-dev

# Create and activate virtual environment using pinned Python 3.11
uv venv --python 3.11 .venv
source .venv/bin/activate

# Install application and testing dependencies
uv pip install -r requirements.txt pytest pytest-asyncio
```

---

## 2. Directory Structure

```text
CYBERGUARD/
├── app/
│   ├── frontend/                 # Static vanilla JS, HTML, and CSS UI
│   └── backend/
│       ├── api/
│       │   ├── v1/               # Versioned REST endpoints (/api/v1/scans)
│       │   └── frontend_compat.py # Direct endpoints (/api/scans) for script.js
│       ├── core/                 # Config (pydantic-settings), DB engine, logging
│       ├── models/               # SQLAlchemy 2.0 models (Scan, ScanFinding)
│       ├── schemas/              # Pydantic validation models
│       └── services/
│           ├── ai/               # DecisionModel (d3-edge), NarrativeModel (LFM2.5), factory & reporting
│           ├── external_intel.py # Non-blocking VirusTotal / urlscan adapters
│           ├── orchestrator.py   # Pipeline coordinator
│           ├── queue.py          # Redis job queue client
│           ├── recommendation.py # Action mapping from response_rules.json
│           ├── risk_engine.py    # Pure mathematical risk calculation (0-100)
│           ├── scan_service.py   # Service layer coordinating DB and workers
│           └── worker.py         # Asynchronous background job consumer
├── database/
│   └── migrations/               # Alembic version migrations
├── detection/
│   ├── url/                      # URL feature extraction & SSRF checks
│   ├── email/                    # RFC 822 parser & threat heuristics
│   ├── identity/                 # Email header & spoofing detector
│   ├── logs/                     # Auth & syslog anomaly detector
│   └── rules/                    # Response recommendation rules
├── infrastructure/
│   ├── compose/                  # Podman/Docker Compose base + GPU/CPU overrides
│   ├── distrobox/                # Reproducible Distrobox container definition
│   └── ollama/                   # Modelfile template for LFM2.5-8B-A1B GGUF
├── scripts/                      # Distrobox-aware startup/stop scripts
└── tests/                        # Automated unit and integration test suite
```

---

## 3. Testing Strategy

CYBERGUARD maintains a 100+ unit test suite designed to run quickly without mandatory network or GPU access during CI:

### Running Fast Deterministic Unit Tests (~2 seconds)
These tests mock AI models and verify URL parsing, SSRF subnets, email/identity/log heuristics, risk scoring math, adapters, and API route validation:
```bash
.venv/bin/pytest -v tests/ --ignore=tests/test_live_integration.py
```

### Running Live Model Integration Tests
Requires running PostgreSQL and Redis:
```bash
.venv/bin/pytest -v tests/test_live_integration.py
```

### Mocking AI Models in Tests
The `DecisionModel` and `NarrativeModel` adapters support constructor dependency injection and `unittest.mock.patch`:
```python
from unittest.mock import AsyncMock, MagicMock
from app.backend.services.ai.d3_edge_adapter import D3EdgeAdapter
from app.backend.services.ai.lfm_adapter import LFMAdapter

# Mock decision-based model without loading local weights
mock_model = MagicMock()
mock_model.system_one.return_value = {
    "answers": {"phishing_intent": {"type": "noul", "noul": 0.05}}
}
mock_decision = D3EdgeAdapter(model=mock_model, available=True)

# Mock natural language model without Ollama/llama.cpp running
mock_narrative = LFMAdapter()
mock_narrative.analyze_content = AsyncMock(
    return_value={"available": True, "signals": {}, "findings": []}
)
```

---

## 4. Architectural Rules & Best Practices

1. **Deterministic First**: Always extract objective features (scheme, IP address, subdomain count, file extensions, keywords) before calling AI models.
2. **Strict Separation of Concerns**:
   - Routes (`app/backend/api/`) handle HTTP validation and response codes only.
   - The Risk Engine (`app/backend/services/risk_engine.py`) is a pure function: **zero I/O, no DB calls, no HTTP requests, no model calls**.
   - External intelligence services are strictly optional and must never fail a scan on timeout.
3. **Commit Messages**: Follow Conventional Commits format:
   - `feat(api): add export endpoint`
   - `fix(queue): resolve socket timeout`
   - `perf(ai): cache singleton model`
   - `docs(readme): update setup steps`
4. **Non-Blocking Reports**: Never re-introduce synchronous sequential natural language model calls in the scan pipeline. Narrative reports are generated asynchronously via `_background_generate_report` and polled by the frontend.
5. **GPU Serialization**: All natural language model inference calls must be serialized through `_gpu_lock` to prevent VRAM contention on 6 GB GPUs.
