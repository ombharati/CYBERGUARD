# Deployment & Operations Guide

CYBERGUARD is designed as a **local-first cybersecurity platform**. On immutable Fedora atomic hosts such as **Bluefin**, the entire development and runtime stack runs inside a dedicated **Distrobox** container (`cyberguard-dev`) using **Podman** and **podman-compose**.

---

## Bluefin / Immutable Hosts — Distrobox Workflow

> [!IMPORTANT]
> **The immutable host is never modified.** Never run `rpm-ostree install`, `dnf install`, or write dependencies into `/usr/local` on the Bluefin host. All packages, pinned Python 3.11 (`uv`), and the Podman compose stack live strictly inside the `cyberguard-dev` Distrobox container.

### 1. Create the Container (One Command)
Create the reproducible `cyberguard-dev` Fedora container (with `--init` for systemd, `--nvidia` for GPU passthrough, Podman, `podman-compose`, and `uv` + Python 3.11) from [distrobox.ini](../infrastructure/distrobox/distrobox.ini):

```bash
distrobox-assemble create --file infrastructure/distrobox/distrobox.ini
```

### 2. Enter the Container (One Command)
```bash
distrobox enter cyberguard-dev
```
Because Distrobox shares `$HOME` with the host, local Hugging Face weights under `~/.cache/huggingface/hub/` are visible inside the box with no extra volume mounts.

### 3. Start CYBERGUARD (One Command)
Run from either the Bluefin host or inside `cyberguard-dev`:
```bash
./scripts/start_server.sh
```
- If run on the host, `start_server.sh` detects it is outside `cyberguard-dev`, checks `distrobox list`, and automatically re-execs inside `cyberguard-dev` (or exits non-zero with the `distrobox-assemble create` / `distrobox create` command if the box is missing).
- Inside the box, `start_server.sh` checks `nvidia-smi`:
  - **GPU visible**: starts the Podman stack with `infrastructure/compose/docker-compose.gpu-podman.yml`.
  - **GPU not visible**: falls back to `infrastructure/compose/docker-compose.cpu.yml` and logs `"GPU not visible inside Distrobox; narrative reports will remain on template."`

### 4. Stop CYBERGUARD
```bash
./scripts/stop_server.sh        # Auto-enters cyberguard-dev and stops API, worker, and tunnel
./scripts/stop_server.sh --all  # Also stops Postgres, Redis, and Ollama containers
```

### 5. Troubleshooting & Resetting the Box
```bash
# Inspect existing Distrobox containers
distrobox list

# Verify host GPU passthrough inside the container
distrobox enter cyberguard-dev -- nvidia-smi

# Remove and recreate the environment from scratch
distrobox rm cyberguard-dev
distrobox-assemble create --file infrastructure/distrobox/distrobox.ini
```

---

## 1. Hardware Architecture & Model Allocation

CYBERGUARD is optimized for developer laptops (specifically calibrated on an **NVIDIA GeForce RTX 3050 Laptop GPU with 6 GB VRAM and 16 GB System RAM**):

| Service | Runtime Location | Memory / VRAM Impact |
| :--- | :--- | :--- |
| **Natural Language Model (`LFM2.5-8B-A1B`)** | GPU via Ollama / `llama.cpp` (`http://localhost:11434`) | 8B MoE (1.5B active parameters, quantized GGUF) |
| **Decision-Based Model (`d3-edge`)** | In-box CPU (`transformers`, `device="cpu"`) | 0.6B bidirectional model in System RAM, **0 MB VRAM** |
| **FastAPI Backend** | Distrobox process or Podman container (Port `8000`) | ~120 MB RAM |
| **Background Worker** | Distrobox process or Podman container (Python process) | ~100 MB RAM |
| **PostgreSQL 16** | Podman container (Port `5432`) | ~60 MB RAM |
| **Redis 7** | Podman container (Port `6379`) | ~30 MB RAM |

> **Why `d3-edge` runs on CPU:** Reserving GPU VRAM for the natural language model (`LFM2.5-8B-A1B`) prevents Out-Of-Memory (OOM) contention on 6 GB VRAM laptops while `d3-edge` handles single-pass typed decisions on CPU.

---

## 2. Option A: One-Click Distrobox Start (+ Optional Tunnel)

This is the fastest method on Bluefin or any Linux host with Distrobox:

```bash
./scripts/start_server.sh
```

### Behind the Scenes:
1. Checks if running inside `cyberguard-dev`; if on the host, automatically enters `cyberguard-dev` via `distrobox enter`.
2. Checks `nvidia-smi` inside the box and selects `docker-compose.gpu-podman.yml` (or falls back to `docker-compose.cpu.yml`).
3. Starts `cyberguard-postgres`, `cyberguard-redis`, and `cyberguard-ollama` using `podman-compose` / `podman compose`.
4. Verifies local GGUF weights under `~/.cache/huggingface/hub/` (registering `lfm2.5:8b-a1b` in Ollama) and `./d3-edge-weights`.
5. Starts the FastAPI server (`0.0.0.0:8000`) and the background queue worker.
6. If `ENABLE_TUNNEL=1` is set, launches a Cloudflare Tunnel container exposing an HTTPS subdomain.

### Stopping the Server:
```bash
./scripts/stop_server.sh        # Stops API server, worker, and tunnel
./scripts/stop_server.sh --all  # Also stops PostgreSQL, Redis, and Ollama containers
```

---

## 3. Option B: Podman Compose Stack Inside Distrobox

To run the API, worker, Ollama, PostgreSQL, and Redis as Podman containers inside `cyberguard-dev`:

```bash
# Start all services in the background with Podman GPU passthrough
podman-compose -f infrastructure/compose/docker-compose.yml -f infrastructure/compose/docker-compose.gpu-podman.yml up -d

# Check running status and health checks
podman-compose -f infrastructure/compose/docker-compose.yml ps

# View live API logs
podman-compose -f infrastructure/compose/docker-compose.yml logs -f api
```

### Reaching Host Services from Inside Compose
Containers communicate with the Distrobox/host network using `host.docker.internal`:
- Inside `docker-compose.yml`, `extra_hosts: ["host.docker.internal:host-gateway"]` maps the gateway IP.
- The `ollama` container runs inside the same compose network at `http://ollama:11434`.

---

## 4. Option C: GitHub Pages Frontend + Remote Server

The frontend is a lightweight Single-Page Application (HTML, Vanilla CSS, JS) that can be hosted on GitHub Pages while connecting to your backend:

- **Deployed URL**: `https://ombharati.github.io/CYBERGUARD/`
- **Deployment Workflow**: Configured in `.github/workflows/deploy-pages.yml`. Any push affecting `app/frontend/` automatically deploys to GitHub Pages.
- **Connecting GitHub Pages to Your Backend**:
  In `app/frontend/script.js`, settings or query parameters (`?api=...&key=...`) configure the backend URL in `localStorage`:
  ```javascript
  localStorage.setItem("cyberguard_api_url", "https://your-tunnel-subdomain.trycloudflare.com");
  ```

---

## 5. Operations & Troubleshooting

### Port Conflicts
If port 5432 or 6379 is already in use:
```bash
# Check what process owns port 5432
sudo lsof -i :5432

# Stop conflicting service if needed
sudo systemctl stop postgresql
```

### Checking Logs
```bash
# PostgreSQL logs
podman logs --tail 50 cyberguard-postgres

# Redis logs
podman logs --tail 50 cyberguard-redis

# Ollama logs
podman logs --tail 50 cyberguard-ollama

# Background worker process status
ps aux | grep "app.backend.services.worker"
```

### Resetting Local Database
```bash
# Caution: deletes existing scan records
podman-compose -f infrastructure/compose/docker-compose.yml down -v
podman-compose -f infrastructure/compose/docker-compose.yml up -d postgres redis
alembic upgrade head
```
