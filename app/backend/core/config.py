"""CYBERGUARD Configuration Management."""
import os
from pathlib import Path
from typing import List, Optional
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Server settings
    HOST: str = "0.0.0.0"
    PORT: int = 8000
    DEBUG: bool = False
    ALLOWED_ORIGINS: str = "*"

    # Database
    DATABASE_URL: str = "postgresql+psycopg://cyberguard:cyberguard@localhost:5432/cyberguard"

    # Redis & Queue
    REDIS_URL: str = "redis://localhost:6379/0"
    SCAN_QUEUE_NAME: str = "cyberguard:scans"
    SCAN_TIMEOUT_SECONDS: int = 120
    MAX_SCAN_RETRIES: int = 2

    # AI Model Selection Flags (supports rollback via DECISION_MODEL=laya / NARRATIVE_MODEL=qwen)
    DECISION_MODEL: str = "d3-edge"
    NARRATIVE_MODEL: str = "lfm"

    # Local AI - d3-edge (URL System 1 Decision Model on CPU)
    D3_EDGE_WEIGHTS_PATH: str = "./d3-edge-weights"
    D3_EDGE_DEVICE: str = "cpu"
    D3_EDGE_TIMEOUT_SECONDS: float = 15.0

    # Local AI - LFM2.5-8B-A1B (System 2 Narrative & Reasoning Model on GPU)
    LFM_BACKEND: str = "ollama"  # "ollama" or "llamacpp"
    LFM_BASE_URL: str = "http://localhost:11434"
    LFM_MODEL: str = "lfm2.5:8b-a1b"
    LFM_TIMEOUT_SECONDS: float = 45.0
    LFM_MAX_TOKENS: int = 200
    LFM_GGUF_PATH: Optional[str] = None

    # Legacy Local AI - Ollama (Qwen) [kept for rollback via NARRATIVE_MODEL=qwen]
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "qwen3:8b"
    OLLAMA_TIMEOUT_SECONDS: float = 60.0

    # Legacy Local AI - Laya [kept for rollback via DECISION_MODEL=laya]
    LAYA_VENV_PATH: Optional[str] = None
    LAYA_DEVICE: str = "cpu"
    LAYA_TIMEOUT_SECONDS: float = 15.0

    # Optional External Threat Intelligence
    ENABLE_EXTERNAL_INTEL: bool = False
    VIRUSTOTAL_API_KEY: Optional[str] = None
    URLSCAN_API_KEY: Optional[str] = None
    EXTERNAL_INTEL_TIMEOUT_SECONDS: float = 5.0

    # Security & Input Limits
    MAX_URL_LENGTH: int = 2048
    MAX_EMAIL_BODY_LENGTH: int = 20000
    MAX_CONTENT_LENGTH: int = 20000
    API_KEY: str = ""

    @property
    def auth_enabled(self) -> bool:
        return bool(self.API_KEY)

    @property
    def cors_origins(self) -> List[str]:
        if self.ALLOWED_ORIGINS == "*":
            return ["*"]
        return [origin.strip() for origin in self.ALLOWED_ORIGINS.split(",") if origin.strip()]

    def resolve_laya_path(self) -> Optional[Path]:
        """Locate Laya venv or package directory without hardcoding user home paths."""
        if self.LAYA_VENV_PATH:
            p = Path(self.LAYA_VENV_PATH).expanduser()
            if p.exists():
                return p

        # Check environment variable
        env_path = os.environ.get("LAYA_VENV_PATH")
        if env_path:
            p = Path(env_path).expanduser()
            if p.exists():
                return p

        # Auto-discover under user home directory
        home = Path.home()
        candidates = [
            home / "laya-test" / ".venv",
            home / ".venv-laya",
            home / "laya" / ".venv",
        ]
        for candidate in candidates:
            if candidate.exists():
                return candidate

        return None

    def resolve_hf_hub_cache(self) -> Path:
        """Resolve Hugging Face hub cache via HF_HOME -> HF_HUB_CACHE -> ~/.cache/huggingface/hub."""
        hf_home = os.environ.get("HF_HOME")
        hf_hub_cache = os.environ.get("HF_HUB_CACHE")
        if hf_home:
            return Path(hf_home).expanduser() / "hub"
        if hf_hub_cache:
            return Path(hf_hub_cache).expanduser()
        return Path.home() / ".cache" / "huggingface" / "hub"

    def resolve_lfm_gguf_path(self) -> Optional[Path]:
        """Locate local LFM2.5-8B-A1B GGUF weights without hardcoded user home paths."""
        if self.LFM_GGUF_PATH:
            p = Path(self.LFM_GGUF_PATH).expanduser()
            if p.exists():
                return p

        hub_cache = self.resolve_hf_hub_cache()
        model_dir = hub_cache / "models--unsloth--LFM2.5-8B-A1B-GGUF"
        if not model_dir.exists():
            return None

        snapshots_dir = model_dir / "snapshots"
        if snapshots_dir.exists():
            ggufs = sorted(snapshots_dir.glob("*/*.gguf"))
            if ggufs:
                return ggufs[0]
        return model_dir


settings = Settings()
