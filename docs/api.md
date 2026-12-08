# API Reference

The CYBERGUARD API provides endpoints for analyzing suspicious URLs, emails, logs, identity headers, and raw digital content. It combines deterministic pattern detection, a local decision-based model (`d3-edge`), and a local natural language model (`LFM2.5-8B-A1B`) into a single unified JSON interface.

---

## 1. Overview & Routing Strategy

The API is structured into two route sets:
1. **Versioned API (`/api/v1/scans`)**: Follows REST conventions for production clients. Scan submissions are enqueued to Redis and return `201 Created` (queued) or synchronous results when `?sync=true`.
2. **Frontend Compatibility API (`/api/scans`)**: Provides synchronous endpoints expected by the vanilla JavaScript frontend, returning the completed scan report immediately.

All endpoints accept and return UTF-8 JSON payloads.

---

## 1.5 Authentication (Optional)

### Overview
CYBERGUARD supports an optional shared-secret API key to deter unauthorized usage when exposed publicly (e.g., via Cloudflare Tunnels). This acts as a simple speed bump rather than full authentication.

### Threat Model
**What it protects against:** Casual URL discovery. If someone stumbles upon your Cloudflare Tunnel URL, they will not be able to consume your GPU resources by submitting scans.
**What it does NOT protect against:** Anyone who opens browser DevTools and reads the network requests (the key is sent as a plain header), or anyone you share the key with.

### Setting the key on the backend
To enable it, export the `API_KEY` environment variable before starting the backend.
Example using a random 16-byte hex string:
```bash
export API_KEY=$(openssl rand -hex 16)
uvicorn app.backend.main:app --port 8000
```
The `/health` endpoint remains exempt and is always accessible without a key.

### Configuring the frontend
1. Open the CYBERGUARD frontend.
2. Click the **Settings** button in the navigation bar to open the Settings modal.
3. Paste your backend URL and the API key.
4. Click **Test connection**. It will test if the server is reachable and if the key is accepted.
5. Click **Save**.

### Share link format
For convenience, you can share a pre-configured link with authorized users:
`https://ombharati.github.io/CYBERGUARD/?api=URL&key=KEY`

When loaded, the frontend automatically saves the `api` and `key` parameters to local storage, and strips them from the visible URL using `history.replaceState` so the address bar stays clean.

### Disabling auth
To disable authentication entirely, simply unset the `API_KEY` environment variable and restart the backend. Any shared links with a key still work because the backend ignores the key header when auth is disabled.

### Rotating the key
If a key is compromised, change the environment variable on the backend and restart it. Old keys stop working immediately.

### Error codes
- `401 Unauthorized` with `{"detail": "Missing API key"}`: The backend has auth enabled, but no key was provided.
- `401 Unauthorized` with `{"detail": "Invalid API key"}`: The key provided does not match the backend.

---

## 2. Endpoints

### 2.1 Health & Telemetry Check
Returns the operational status of the service and its local dependencies.

- **Method**: `GET`
- **Path**: `/health`
- **Response**: `200 OK`

```json
{
  "status": "ok",
  "version": "0.1.0",
  "database": true,
  "redis": true,
  "ollama": true,
  "laya_available": true
}
```
> **Note**: `ollama` reports availability of the active natural language model server (`LFM2.5-8B-A1B`), and `laya_available` is retained as the schema field reporting availability of the active decision-based model (`d3-edge`).

---

### 2.2 Create Scan (Synchronous / Direct)
Accepts an input target, runs the full analysis pipeline synchronously, persists the result to PostgreSQL, and returns the finished evaluation.

- **Method**: `POST`
- **Path**: `/api/scans` (or `/api/v1/scans?sync=true`)
- **Headers**: `Content-Type: application/json`

#### Request Body (URL Analysis)
```json
{
  "input_type": "url",
  "data": "https://secure-login-paypal.com/verify-account"
}
```

#### Request Body (Email Analysis - Structured)
```json
{
  "input_type": "email",
  "data": {
    "sender": "security-alerts@paypa1.com",
    "subject": "URGENT: Your account has been suspended",
    "body": "Your account was locked. Verify your identity immediately at https://paypa1-verify-login.xyz/auth"
  }
}
```

#### Request Body (Email Analysis - Raw RFC 822)
```json
{
  "input_type": "email",
  "data": "From: billing@unknown-host.net\nSubject: Invoice Overdue\n\nPlease find attached invoice: http://192.168.1.10/invoice.exe"
}
```

#### Response (`200 OK`)
```json
{
  "id": "CG-B85CBFEB",
  "type": "URL",
  "target": "https://secure-login-paypal.com/verify-account",
  "status": "completed",
  "score": 80,
  "classification": "High",
  "summary": "High-risk security threats detected in this URL. Primary indicators: AI Detected High Phishing Probability (d3-edge), Potential Brand Spoofing Detected by AI (PayPal).",
  "findings": [
    {
      "severity": "high",
      "title": "AI Detected High Phishing Probability (d3-edge)",
      "description": "d3-edge decision model evaluated this URL with a 95.5% phishing probability.",
      "category": "d3_edge_ai",
      "source": "ai"
    },
    {
      "severity": "medium",
      "title": "Potential Brand Spoofing Detected by AI (PayPal)",
      "description": "d3-edge identified structural patterns characteristic of PayPal impersonation.",
      "category": "d3_edge_ai",
      "source": "ai"
    },
    {
      "severity": "medium",
      "title": "Multiple Security-Sensitive Keywords",
      "description": "The URL contains keywords often targeted by phishing kits: verify, secure, login, account, paypal.",
      "category": "deterministic_url",
      "source": "deterministic"
    }
  ],
  "signals": [
    { "name": "Deterministic Rules Triggered", "value": 1 },
    { "name": "AI Reasoning Flags", "value": 2 },
    { "name": "External Threat Intel Hits", "value": 0 },
    { "name": "Total Correlated Signals", "value": 3 }
  ],
  "explanation": "Multi-engine inspection confirmed deceptive patterns or malicious mechanisms.",
  "report_generated_by": "template",
  "timestamp": "2026-10-02T13:34:19.004772Z"
}
```

---

### 2.3 Create Scan (Asynchronous / Queue Mode)
Pushes the scan request to the Redis job queue (`cyberguard:scans`) for background worker consumption.

- **Method**: `POST`
- **Path**: `/api/v1/scans`
- **Headers**: `Content-Type: application/json`
- **Response**: `201 Created`

```json
{
  "id": "CG-4E10C8A2",
  "type": "URL",
  "target": "https://suspicious-target.com",
  "status": "queued",
  "score": 0,
  "classification": "Queued",
  "summary": "Scan queued for multi-engine analysis.",
  "findings": [],
  "signals": [],
  "explanation": "Awaiting worker processing.",
  "timestamp": "2026-10-02T14:15:00.000000Z"
}
```

---

### 2.4 Get Scan Report by ID
Retrieves an existing scan report and all associated findings from PostgreSQL.

- **Method**: `GET`
- **Path**: `/api/v1/scans/{scan_id}`
- **Parameters**: `scan_id` (string, e.g. `CG-B85CBFEB`)
- **Responses**:
  - `200 OK`: Returns the complete `ScanResponse` object, including `report_text` and `report_generated_by` fields.
  - `404 Not Found`: If no scan with the given ID exists.

> **Note**: The response includes `report_text` (the narrative report body) and `report_generated_by` (`"template"` for the instant deterministic report, `"lfm"` after the async natural language model narrative upgrade completes; legacy `"qwen"` values on older persisted rows remain supported).

---

### 2.5 Download Plain-Text Security Report
Downloads the plain-text security report (`report_text` or deterministic template baseline) for a scan.

- **Method**: `GET`
- **Path**: `/api/scans/{scan_id}/report` or `/api/v1/scans/{scan_id}/report`
- **Parameters**: `scan_id` (string)
- **Response**: `200 OK` (`text/plain; charset=utf-8`)

```text
1. What was analyzed
Input type: URL
Target inspected: https://example.com

2. Verdict
Verdict: Safe (Risk Score: 10/100)
...
```

To check whether the background natural language narrative upgrade has completed (`report_generated_by === "lfm"`), the frontend polls `GET /api/v1/scans/{scan_id}`.

---

### 2.6 List Scan History
Returns a reverse-chronological list of recent scans.

- **Method**: `GET`
- **Path**: `/api/scans` or `/api/v1/scans`
- **Query Parameters**:
  - `limit` (optional integer, default `50`, maximum `100`)
- **Response**: `200 OK` (Array of `ScanResponse` objects)

---

## 3. Error Responses

The API uses standard HTTP status codes:

| Status Code | Reason | Example Response |
| :--- | :--- | :--- |
| **`400 Bad Request`** | Input validation failure (e.g. empty target, URL exceeds 2048 chars, email body exceeds 20KB). | `{"detail": "URL exceeds maximum length of 2048 characters."}` |
| **`404 Not Found`** | Resource does not exist. | `{"detail": "Scan CG-UNKNOWN not found."}` |
| **`422 Unprocessable Entity`** | Pydantic schema validation failure. | Standard FastAPI error detailing offending field. |
| **`500 Internal Server Error`** | Unrecoverable backend fault. | `{"detail": "Analysis failed: connection lost"}` |

---

## 4. cURL Usage Examples

### Submit URL Analysis
```bash
curl -X POST http://localhost:8000/api/scans \
  -H "Content-Type: application/json" \
  -d '{"input_type": "url", "data": "https://www.wikipedia.org"}'
```

### Submit Email Analysis
```bash
curl -X POST http://localhost:8000/api/scans \
  -H "Content-Type: application/json" \
  -d '{
    "input_type": "email",
    "data": {
      "sender": "support@chase-verify.com",
      "subject": "Action Required: Suspicious Login Detected",
      "body": "Please login to your account immediately at http://192.168.1.1/login.php"
    }
  }'
```

### Check System Health
```bash
curl -s http://localhost:8000/health
```
