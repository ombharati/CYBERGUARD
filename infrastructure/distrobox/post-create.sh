#!/usr/bin/env bash
# ==============================================================================
# CYBERGUARD Distrobox Post-Create Hook
# Runs inside the cyberguard-dev Fedora container during `distrobox-assemble`.
# Never modifies the immutable Bluefin host.
# ==============================================================================
set -euo pipefail

echo "[cyberguard-dev] Installing uv inside container (/usr/local/bin)..."
if ! command -v uv >/dev/null 2>&1; then
    curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh
fi

UV_BIN="$(command -v uv || echo /usr/local/bin/uv)"

echo "[cyberguard-dev] Installing pinned Python 3.11 via uv (/opt/uv/python)..."
mkdir -p /opt/uv/python
env UV_PYTHON_INSTALL_DIR=/opt/uv/python "$UV_BIN" python install 3.11

cat <<'EOF' > /etc/profile.d/cyberguard-uv.sh
export UV_PYTHON_INSTALL_DIR=/opt/uv/python
export PATH="/usr/local/bin:$PATH"
EOF
chmod 644 /etc/profile.d/cyberguard-uv.sh

echo "[cyberguard-dev] Distrobox environment setup complete."
