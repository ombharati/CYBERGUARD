#!/usr/bin/env bash
# ==============================================================================
# CYBERGUARD — Server Stopper (Distrobox-Aware)
# Gracefully stops the FastAPI server, background worker, and in-box containers.
# Usage:
#   ./scripts/stop_server.sh        # Stops API server, worker, and tunnel
#   ./scripts/stop_server.sh --all  # Also stops Postgres, Redis, and Ollama
# ==============================================================================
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
        exit 1
    fi

    echo "→ Entering Distrobox container '${BOX_NAME}'..."
    ENTER_TTY_FLAG=""
    if [ ! -t 0 ] || [ ! -t 1 ]; then
        ENTER_TTY_FLAG="--no-tty"
    fi
    exec distrobox enter ${ENTER_TTY_FLAG} "${BOX_NAME}" -- bash -lc 'cd "'"$PROJECT_DIR"'" && ./scripts/stop_server.sh "$@"' _ "$@"
fi

cd "$PROJECT_DIR"

if command -v distrobox-host-exec >/dev/null 2>&1 && ! grep -qs "^${USER}:" /etc/subuid 2>/dev/null; then
    SHIM_DIR="/tmp/cyberguard-podman-bin"
    mkdir -p "$SHIM_DIR"
    printf '#!/usr/bin/env bash\nexec distrobox-host-exec /usr/bin/podman "$@"\n' > "$SHIM_DIR/podman"
    chmod +x "$SHIM_DIR/podman"
    export PATH="$SHIM_DIR:$PATH"
fi

if command -v podman >/dev/null 2>&1; then
    CONTAINER_RT="podman"
elif command -v docker >/dev/null 2>&1; then
    CONTAINER_RT="docker"
else
    CONTAINER_RT=""
fi

echo "=========================================================="
echo "🛑 Stopping CYBERGUARD Services inside ${BOX_NAME}..."
echo "=========================================================="

# 1. Stop FastAPI server (port 8000 / uvicorn)
echo "[1/4] Stopping FastAPI API server (port 8000)..."
pkill -f "uvicorn app.backend.main:app" 2>/dev/null || true
if command -v fuser >/dev/null 2>&1; then
    fuser -k 8000/tcp 2>/dev/null || true
fi
echo "  ✓ API server stopped."

# 2. Stop Background Worker
echo "[2/4] Stopping Background Worker..."
pkill -f "app.backend.services.worker" 2>/dev/null || true
echo "  ✓ Background worker stopped."

# 3. Stop Cloudflare Tunnel
echo "[3/4] Stopping Cloudflare Tunnel..."
if [ -n "$CONTAINER_RT" ]; then
    "$CONTAINER_RT" stop cyberguard-tunnel 2>/dev/null || true
fi
pkill -f "cloudflared" 2>/dev/null || true
echo "  ✓ Tunnel stopped."

# 4. Optional: Stop PostgreSQL, Redis & Ollama if --all is passed
if [ "${1:-}" = "--all" ] || [ "${1:-}" = "-a" ]; then
    echo "[4/4] Stopping PostgreSQL, Redis, and Ollama (${CONTAINER_RT:-none})..."
    if [ -n "$CONTAINER_RT" ]; then
        "$CONTAINER_RT" stop cyberguard-postgres cyberguard-redis cyberguard-ollama 2>/dev/null || true
    fi
    if [ -f "/tmp/cyberguard-ollama.started" ]; then
        if command -v distrobox-host-exec >/dev/null 2>&1; then
            distrobox-host-exec pkill -f "ollama serve" 2>/dev/null || true
        else
            pkill -f "ollama serve" 2>/dev/null || true
        fi
        rm -f "/tmp/cyberguard-ollama.started"
    fi
    echo "  ✓ Database, cache, and model services stopped."
else
    echo "[4/4] Preserving PostgreSQL, Redis & Ollama for fast restart."
    echo "      (Pass --all to stop them as well: ./scripts/stop_server.sh --all)"
fi

echo ""
echo "=========================================================="
echo "✅ CYBERGUARD server is stopped."
echo "   To start again anytime: ./scripts/start_server.sh"
echo "=========================================================="
