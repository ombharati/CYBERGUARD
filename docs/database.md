# Database Architecture & Schema

CYBERGUARD uses **PostgreSQL 16** as its primary persistence engine. The schema is intentionally kept normalized, compact, and relational, separating high-level scan records from their detailed individual findings while supporting flexible telemetry through JSON columns.

---

## 1. Entity Relationship Overview

```text
┌─────────────────────────────────┐
│              scans              │
├─────────────────────────────────┤
│ id (PK, VARCHAR)                │◄───┐
│ input_type (VARCHAR)            │    │
│ target (TEXT)                   │    │ 1-to-Many
│ raw_input (JSON)                │    │ (CASCADE DELETE)
│ status (VARCHAR)                │    │
│ risk_score (INTEGER)            │    │
│ classification (VARCHAR)        │    │
│ summary (TEXT)                  │    │
│ explanation (TEXT)              │    │
│ signals (JSON)                  │    │
│ report_text (TEXT)              │    │
│ report_generated_by (VARCHAR)   │    │
│ recommended_actions (JSON)      │    │
│ idempotency_key (VARCHAR)       │    │
│ error_message (TEXT)            │    │
│ retries (INTEGER)               │    │
│ created_at (TIMESTAMPTZ)        │    │
│ updated_at (TIMESTAMPTZ)        │    │
└─────────────────────────────────┘    │
                                       │
┌─────────────────────────────────┐    │
│          scan_findings          │    │
├─────────────────────────────────┤    │
│ id (PK, INTEGER)                │    │
│ scan_id (FK, VARCHAR)           │────┘
│ severity (VARCHAR)              │
│ title (VARCHAR)                 │
│ description (TEXT)              │
│ category (VARCHAR)              │
│ signal_type (VARCHAR)           │
│ weight (INTEGER)                │
│ evidence (TEXT)                 │
│ source (VARCHAR)                │
│ recommended_actions (JSON)      │
│ created_at (TIMESTAMPTZ)        │
└─────────────────────────────────┘
```

---

## 2. Table Definitions

### 2.1 `scans`
Stores the overall scan execution metadata, user input target, aggregated risk metrics, and synthesized executive summary.

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `VARCHAR(36)` | `PRIMARY KEY` | Custom identifier formatted as `CG-<8-hex-chars>` (e.g. `CG-B85CBFEB`). |
| `input_type` | `VARCHAR(20)` | `NOT NULL` | Analysis category: `url`, `email`, `content`, `logs`, `identity`, or `headers`. Indexed for filtering. |
| `target` | `TEXT` | `NOT NULL` | Sanitized submitted URL, email subject/sender, or content excerpt. |
| `raw_input` | `JSON` | `NOT NULL` | Raw submitted payload. |
| `status` | `VARCHAR(20)` | `NOT NULL`, `DEFAULT 'queued'` | Scan lifecycle state: `queued`, `processing`, `completed`, `failed`. |
| `risk_score` | `INTEGER` | `NULLABLE` | Final aggregated score between `0` and `100`. |
| `classification` | `VARCHAR(20)` | `NULLABLE` | Risk tier (`Safe`, `Low`, `Medium`, `High`, `Critical`). |
| `summary` | `TEXT` | `NULLABLE` | Concise sentence describing key warning signs or benign baseline. |
| `explanation` | `TEXT` | `NULLABLE` | Detailed narrative analysis explaining the risk verdict to end users. |
| `signals` | `JSON` | `NULLABLE` | Structured array of signal counts (e.g. `[{"name": "Deterministic Rules Triggered", "value": 2}]`). |
| `report_text` | `TEXT` | `NULLABLE` | Plain-text 6-section security report (instant template or natural language model narrative). |
| `report_generated_by` | `VARCHAR(20)` | `NULLABLE` | Report generator tag: `"template"` or `"lfm"` (`"qwen"` supported for legacy rows). |
| `recommended_actions` | `JSON` | `NULLABLE` | Prioritized response actions mapped from findings and rules. |
| `idempotency_key` | `VARCHAR(64)` | `UNIQUE`, `NULLABLE` | Optional deduplication key for `POST /api/v1/scans`. |
| `error_message` | `TEXT` | `NULLABLE` | Stack trace or exception message if the scan status is `failed`. |
| `retries` | `INTEGER` | `NOT NULL`, `DEFAULT 0` | Number of worker execution attempts before marking permanently failed. |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL` | Timestamp scan was submitted (UTC). Indexed for history ordering. |
| `updated_at` | `TIMESTAMPTZ` | `NOT NULL` | Timestamp of last status change or result persistence (UTC). |

---

### 2.2 `scan_findings`
Stores granular, individual threat findings produced by deterministic detectors, the decision-based model, or the natural language model.

| Column | Type | Constraints | Description |
| :--- | :--- | :--- | :--- |
| `id` | `INTEGER` | `PRIMARY KEY`, Auto-increment | Unique finding ID. |
| `scan_id` | `VARCHAR(36)` | `FK -> scans(id)`, `ON DELETE CASCADE` | Associated parent scan identifier. |
| `severity` | `VARCHAR(10)` | `NOT NULL` | Severity tier: `low`, `medium`, `high`, or `critical`. |
| `title` | `VARCHAR(255)` | `NOT NULL` | Short title of the indicator (e.g. "SSRF / Private Network Target"). |
| `description` | `TEXT` | `NOT NULL` | Human-readable explanation and captured evidence for the finding. |
| `category` | `VARCHAR(50)` | `NULLABLE` | Source engine tag: `deterministic_url`, `email_heuristics`, `d3_edge_ai`, `lfm_ai`, `threat_intel`, `log_anomaly`. |
| `signal_type` | `VARCHAR(50)` | `NULLABLE` | Normalized signal identifier for recommendation mapping. |
| `weight` | `INTEGER` | `NULLABLE` | Exact score contribution assigned by the Risk Engine. |
| `evidence` | `TEXT` | `NULLABLE` | Supporting literal substring or target value. |
| `source` | `VARCHAR(50)` | `NULLABLE` | Source group (`deterministic`, `ai`, `external`). |
| `recommended_actions` | `JSON` | `NULLABLE` | Finding-specific mitigation actions. |
| `created_at` | `TIMESTAMPTZ` | `NOT NULL` | Timestamp finding was recorded (UTC). |

---

## 3. Indexing Strategy

To maintain sub-10ms response times for history queries and worker polling:

```sql
-- Fast sorting and pagination for recent scans
CREATE INDEX ix_scans_created_at ON scans (created_at DESC);

-- Fast lookup for background worker job processing
CREATE INDEX ix_scans_status ON scans (status);

-- Filtering scans by category (URL vs Email)
CREATE INDEX ix_scans_input_type ON scans (input_type);

-- Join index for finding lookups by scan
CREATE INDEX ix_scan_findings_scan_id ON scan_findings (scan_id);
```

---

## 4. Database Migrations (Alembic)

Database schema changes are versioned using **Alembic**. Migration scripts reside in `database/migrations/versions/`.

### Migration Commands

```bash
# Check current migration version
alembic current

# Apply all pending migrations to PostgreSQL
alembic upgrade head

# Rollback the last applied migration
alembic downgrade -1

# Generate a new migration after modifying models in app/backend/models/
alembic revision --autogenerate -m "add_new_column_to_scans"
```

---

## 5. Connection Pooling & Resilience

The SQLAlchemy engine is configured in `app/backend/core/database.py` with safe defaults:
- **Pool Type**: `QueuePool` with pool size `5` and `max_overflow=10` to avoid exhausting connection limits on developer hardware.
- **Connection Pre-Ping (`pool_pre_ping=True`)**: Emits `SELECT 1` before checking out connections from the pool to automatically recycle connections dropped during container restarts.
- **Timezone**: All timestamps are persisted as timezone-aware UTC (`DateTime(timezone=True)`).
