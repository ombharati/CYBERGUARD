#!/usr/bin/env bash
set -e

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BOX_NAME="cyberguard-dev"
DISTROBOX_INI="infrastructure/distrobox/distrobox.ini"

is_inside_cyberguard_box() {
    if [ "${CONTAINER_ID:-}" = "$BOX_NAME" ]; then
        return 0
    fi
    if [ -f "/.dockerenv" ] && [ -f "/run/.containerenv" ]; then
        if grep -qs "name=\"${BOX_NAME}\"" /run/.containerenv 2>/dev/null; then
            return 0
        fi
    fi
    if [ -f "/run/.containerenv" ] && grep -qs "name=\"${BOX_NAME}\"" /run/.containerenv 2>/dev/null; then
        return 0
    fi
    return 1
}

if ! is_inside_cyberguard_box; then
    if ! command -v distrobox >/dev/null 2>&1; then
        echo "ERROR: Not inside Distrobox container '${BOX_NAME}' and 'distrobox' CLI is unavailable." >&2
        echo "Create the container first with:" >&2
        echo "  distrobox-assemble create --file ${DISTROBOX_INI}" >&2
        echo "  (equivalent: distrobox create --name ${BOX_NAME} --image registry.fedoraproject.org/fedora:latest --init --nvidia)" >&2
        exit 1
    fi

    if ! distrobox list --no-color 2>/dev/null | awk -F'|' '{gsub(/^[ \t]+|[ \t]+$/, "", $2); if ($2 == "'"${BOX_NAME}"'") found=1} END {exit !found}'; then
        echo "ERROR: Distrobox container '${BOX_NAME}' does not exist." >&2
        echo "Create it with:" >&2
        echo "  distrobox-assemble create --file ${DISTROBOX_INI}" >&2
        echo "  (or: distrobox create --name ${BOX_NAME} --image registry.fedoraproject.org/fedora:latest --init --nvidia)" >&2
        exit 1
    fi

    echo "→ Entering Distrobox container '${BOX_NAME}'..."
    exec distrobox enter "${BOX_NAME}" -- bash -lc 'cd "'"$PROJECT_DIR"'" && ./scripts/start_server.sh "$@"' _ "$@"
fi

cd "$PROJECT_DIR"

echo "=========================================================="
echo "🛡️  Starting CYBERGUARD Inside Distrobox (${BOX_NAME})"
echo "=========================================================="

# Resolve container runtime & compose command (Podman-first inside Distrobox)
if command -v podman >/dev/null 2>&1; then
    CONTAINER_RT="podman"
    if command -v podman-compose >/dev/null 2>&1; then
        COMPOSE_CMD=(podman-compose)
    else
        COMPOSE_CMD=(podman compose)
    fi
elif command -v docker >/dev/null 2>&1; then
    CONTAINER_RT="docker"
    COMPOSE_CMD=(docker compose)
else
    echo "ERROR: Neither podman nor docker is installed inside '${BOX_NAME}'." >&2
    exit 1
fi

# 1. GPU detection inside Distrobox & compose override selection
echo "[1/5] Checking GPU passthrough inside Distrobox..."
COMPOSE_BASE=(-f infrastructure/compose/docker-compose.yml)
if command -v nvidia-smi >/dev/null 2>&1 && nvidia-smi >/dev/null 2>&1; then
    echo "  ✓ Host NVIDIA GPU visible inside Distrobox."
    if [ "$CONTAINER_RT" = "podman" ]; then
        COMPOSE_OVERRIDE=(-f infrastructure/compose/docker-compose.gpu-podman.yml)
    else
        COMPOSE_OVERRIDE=(-f infrastructure/compose/docker-compose.gpu-docker.yml)
    fi
    GPU_ENABLED=1
else
    echo "GPU not visible inside Distrobox; narrative reports will remain on template."
    COMPOSE_OVERRIDE=(-f infrastructure/compose/docker-compose.cpu.yml)
    GPU_ENABLED=0
    export NARRATIVE_MODEL="${NARRATIVE_MODEL:-none}"
fi

# 2. Start PostgreSQL, Redis, and Ollama containers inside the box
echo "[2/5] Starting PostgreSQL, Redis, and Ollama (${CONTAINER_RT})..."
"${COMPOSE_CMD[@]}" "${COMPOSE_BASE[@]}" "${COMPOSE_OVERRIDE[@]}" up -d postgres redis ollama

# 3. Verify or register LFM2.5-8B-A1B weights in Ollama
echo "[3/5] Checking LFM2.5-8B-A1B & d3-edge local weights..."
HUB_CACHE="${HF_HUB_CACHE:-${HF_HOME:+$HF_HOME/hub}}"
HUB_CACHE="${HUB_CACHE:-$HOME/.cache/huggingface/hub}"
LFM_GGUF_REL="models--unsloth--LFM2.5-8B-A1B-GGUF/snapshots/37563684c4a625e9958906fd924e15095cf9c896/LFM2.5-8B-A1B-UD-Q4_K_XL.gguf"
if [ -f "${HUB_CACHE}/${LFM_GGUF_REL}" ]; then
    echo "  ✓ LFM2.5 GGUF found at ${HUB_CACHE}/${LFM_GGUF_REL}"
    if [ "$GPU_ENABLED" -eq 1 ]; then
        if ! curl -sf http://localhost:11434/api/tags | grep -q "lfm2.5:8b-a1b"; then
            TMP_MODELFILE="/tmp/cyberguard-lfm.Modelfile"
            sed "s|\${LFM_GGUF_PATH}|/root/.cache/huggingface/hub/${LFM_GGUF_REL}|g" infrastructure/ollama/Modelfile > "$TMP_MODELFILE"
            "$CONTAINER_RT" cp "$TMP_MODELFILE" cyberguard-ollama:/tmp/Modelfile 2>/dev/null || true
            "$CONTAINER_RT" exec cyberguard-ollama ollama create lfm2.5:8b-a1b -f /tmp/Modelfile 2>/dev/null || true
        fi
    fi
else
    echo "  ⚠️ LFM2.5 GGUF not found in ${HUB_CACHE}; narrative reports will fall back to template."
    echo "     Run: hf download unsloth/LFM2.5-8B-A1B-GGUF LFM2.5-8B-A1B-UD-Q4_K_XL.gguf"
fi

if [ -d "${PROJECT_DIR}/d3-edge-weights" ]; then
    echo "  ✓ d3-edge weights verified at ./d3-edge-weights"
else
    echo "  ⚠️ ./d3-edge-weights not found; URL System 1 will fall back to deterministic heuristics."
fi

# 4. Ensure in-box Python virtual environment & start API + Worker
echo "[4/5] Starting FastAPI API server and Background Worker..."
if [ ! -x "$PROJECT_DIR/.venv/bin/python" ]; then
    echo "  → Initializing .venv with pinned Python 3.11 inside Distrobox..."
    UV_BIN="$(command -v uv || echo /usr/local/bin/uv)"
    if [ -x "$UV_BIN" ]; then
        "$UV_BIN" venv --python 3.11 "$PROJECT_DIR/.venv"
        "$UV_BIN" pip install --python "$PROJECT_DIR/.venv/bin/python" -r requirements.txt
    else
        python3.11 -m venv "$PROJECT_DIR/.venv"
        "$PROJECT_DIR/.venv/bin/pip" install -r requirements.txt
    fi
fi

"$PROJECT_DIR/.venv/bin/python" -m uvicorn app.backend.main:app --host 0.0.0.0 --port 8000 &
SERVER_PID=$!

"$PROJECT_DIR/.venv/bin/python" -m app.backend.services.worker &
WORKER_PID=$!

sleep 2

# 5. Optional Cloudflare Tunnel
TUNNEL_PID=""
if [ "${ENABLE_TUNNEL:-0}" = "1" ]; then
    echo "[5/5] Exposing public HTTPS subdomain via Cloudflare Tunnel..."
    "$CONTAINER_RT" run --network host --rm docker.io/cloudflare/cloudflared:latest tunnel --url http://127.0.0.1:8000 2>&1 | tee /tmp/cyberguard-tunnel.log &
    TUNNEL_PID=$!
else
    echo "[5/5] Local mode active (set ENABLE_TUNNEL=1 to expose via Cloudflare Tunnel)."
fi

echo ""
echo "=========================================================="
echo "✨ CYBERGUARD is running inside Distrobox (${BOX_NAME})!"
echo "   - Local Dashboard: http://localhost:8000"
echo "   - API Docs:        http://localhost:8000/docs"
echo "   - Health Check:    http://localhost:8000/health"
echo "=========================================================="

trap 'kill $SERVER_PID $WORKER_PID ${TUNNEL_PID:+$TUNNEL_PID} 2>/dev/null || true' EXIT
wait
