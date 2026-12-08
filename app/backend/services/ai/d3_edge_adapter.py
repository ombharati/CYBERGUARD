"""d3-edge AI Adapter for compact URL decision analysis (System 1 on CPU).

d3-edge is a 0.6B multimodal decision model based on Qwen3.5-0.8B that answers
typed Choice, Yes/No (noul), and Score questions in one forward pass without
generating text.

Architectural constraints:
- URL analysis only.
- Compact URL inputs only (never entire emails).
- Produces structured signals and findings; never determines the final risk score.
- Loads strictly from local weights (./d3-edge-weights) with offline flags set.
- Runs on CPU to protect 6 GB GPU VRAM for LFM2.5.
- Singleton model instance to prevent duplicate allocations in production.
"""
import concurrent.futures
import logging
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.backend.core.config import settings
from detection.url.detector import Finding

logger = logging.getLogger(__name__)

# Module-level singleton instance for d3-edge to prevent duplicate model loads
_shared_d3_model = None
_d3_initialized = False
_d3_available = False
_d3_init_error: Optional[str] = None

BRAND_OPTIONS = ["None", "PayPal", "Microsoft", "Apple", "Amazon", "Bank"]
URGENCY_LEVELS = [
    "0 - No urgency",
    "1 - Mild urgency",
    "2 - Moderate urgency",
    "3 - High urgency",
    "4 - Critical urgency",
]


def _get_d3_edge_url_questions() -> List[Dict[str, Any]]:
    """Typed decision questions for d3-edge URL analysis."""
    return [
        {
            "id": "phishing_intent",
            "type": "noul",
            "instructions": "Is this URL likely a phishing attempt?",
        },
        {
            "id": "brand_impersonation",
            "type": "choice",
            "instructions": "What brand, if any, does this URL impersonate?",
            "criteria": {brand: None for brand in BRAND_OPTIONS},
        },
        {
            "id": "urgency_score",
            "type": "score",
            "instructions": "Rate the urgency of the language in this URL on a scale of 0–4.",
            "criteria": list(URGENCY_LEVELS),
        },
    ]


class D3EdgeAdapter:
    """Adapter for local d3-edge model inference on CPU implementing DecisionModel."""

    def __init__(
        self,
        model: Optional[Any] = None,
        available: Optional[bool] = None,
        timeout: Optional[float] = None,
        weights_path: Optional[str] = None,
        device: Optional[str] = None,
    ):
        self._custom_model = model
        self._custom_available = available
        self.timeout = timeout if timeout is not None else settings.D3_EDGE_TIMEOUT_SECONDS
        self.weights_path = weights_path or settings.D3_EDGE_WEIGHTS_PATH
        self.device = device or settings.D3_EDGE_DEVICE

    def _resolve_weights_dir(self) -> Path:
        p = Path(self.weights_path).expanduser()
        if not p.is_absolute():
            # Resolve relative to current working directory or repo root
            cwd_candidate = Path.cwd() / p
            if cwd_candidate.exists():
                return cwd_candidate
            repo_candidate = Path(__file__).resolve().parents[4] / p
            if repo_candidate.exists():
                return repo_candidate
        return p

    def initialize(self) -> bool:
        """Load d3-edge weights from local disk on CPU as a singleton (offline-only)."""
        global _shared_d3_model, _d3_initialized, _d3_available, _d3_init_error

        if self._custom_available is not None:
            return self._custom_available

        if self._custom_model is not None:
            return True

        if _d3_initialized:
            return _d3_available

        _d3_initialized = True
        try:
            os.environ.setdefault("HF_HUB_OFFLINE", "1")
            os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")

            weights_dir = self._resolve_weights_dir()
            if not weights_dir.exists() or not (weights_dir / "config.json").exists():
                raise FileNotFoundError(
                    f"Local d3-edge weights directory not found or incomplete: {weights_dir}"
                )

            from transformers import AutoModel

            logger.info(
                "[d3_edge_init] Initializing singleton d3-edge model from %s on device: %s",
                weights_dir,
                self.device,
            )
            _shared_d3_model = AutoModel.from_pretrained(
                str(weights_dir),
                trust_remote_code=True,
                local_files_only=True,
                device=self.device,
            )
            _d3_available = True
            _d3_init_error = None
            logger.info("[d3_edge_init] d3-edge model initialized successfully (CPU RAM singleton).")
            return True
        except Exception as exc:
            _d3_available = False
            _d3_init_error = str(exc)
            logger.warning(
                "[d3_edge_init] d3-edge model is unavailable: %s. Scans will proceed using deterministic heuristics.",
                exc,
            )
            return False

    def is_available(self) -> bool:
        """Return whether the local d3-edge model is loaded and ready."""
        if self._custom_available is not None:
            return self._custom_available
        if self._custom_model is not None:
            return True
        global _d3_initialized, _d3_available
        if not _d3_initialized:
            self.initialize()
        return _d3_available

    def predict(self, text: str, questions: list[dict]) -> dict:
        """DecisionModel protocol method: evaluate typed questions against text in one pass."""
        global _shared_d3_model, _d3_init_error

        if not self.is_available():
            raise RuntimeError(_d3_init_error or "d3-edge not available")

        model_instance = self._custom_model or _shared_d3_model
        if model_instance is None:
            raise RuntimeError("d3-edge model instance is None")

        questions_dict: Dict[str, Dict[str, Any]] = {}
        for idx, q in enumerate(questions):
            q_id = str(q.get("id") or f"q_{idx}")
            questions_dict[q_id] = {k: v for k, v in q.items() if k != "id"}

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(
                model_instance.system_one,
                state=text,
                questions=questions_dict,
            )
            return future.result(timeout=self.timeout)

    def analyze_url(self, compact_url: str) -> Dict[str, Any]:
        """Analyze a compact URL string with d3-edge and timeout protection."""
        if self._custom_available is False:
            return {
                "available": False,
                "error": "d3-edge disabled",
                "signals": {},
                "findings": [],
            }

        clean_url = compact_url.strip()[: settings.MAX_URL_LENGTH]
        start_time = time.perf_counter()

        try:
            questions = _get_d3_edge_url_questions()
            logger.info("[d3_edge_inference] Starting inference for URL: %s (timeout=%ss)", clean_url, self.timeout)

            result = self.predict(clean_url, questions)
            latency_ms = (time.perf_counter() - start_time) * 1000

            answers = result.get("answers", result) if isinstance(result, dict) else {}

            # 1. Yes/No phishing probability -> mapped to laya_phishing_probability for RiskEngine compatibility
            phishing_ans = answers.get("phishing_intent", {})
            if isinstance(phishing_ans, dict):
                phishing_score = float(phishing_ans.get("noul", 0.0))
            else:
                phishing_score = float(phishing_ans or 0.0)
            if not phishing_score and isinstance(result, dict) and "laya_phishing_probability" in result:
                phishing_score = float(result["laya_phishing_probability"])

            # 2. Choice brand impersonation -> mapped to brand_impersonation signal
            brand_ans = answers.get("brand_impersonation", {})
            brand_choice = "None"
            brand_prob = 0.0
            brand_conf = max(phishing_score, 1.0 - phishing_score)
            if isinstance(brand_ans, dict):
                brand_choice = str(brand_ans.get("choice", "None"))
                probs = brand_ans.get("probabilities", {})
                if isinstance(probs, dict) and "None" in probs:
                    brand_prob = max(0.0, min(1.0, 1.0 - float(probs["None"])))
                elif "noul" in brand_ans:
                    brand_prob = float(brand_ans["noul"])
                elif brand_choice != "None":
                    brand_prob = float(brand_ans.get("confidence", 0.75))
                if "confidence" in brand_ans:
                    brand_conf = float(brand_ans["confidence"])

            # 3. Score urgency (0-4) -> mapped to urgency_score signal
            urgency_ans = answers.get("urgency_score", {})
            if isinstance(urgency_ans, dict):
                urgency_val = float(urgency_ans.get("score", 0.0))
            else:
                urgency_val = float(urgency_ans or 0.0)

            signals = {
                "laya_phishing_probability": round(phishing_score, 3),
                "brand_impersonation": round(brand_prob, 3),
                "urgency_score": round(urgency_val, 2),
            }

            findings: List[Finding] = []

            if phishing_score >= 0.70:
                findings.append(
                    Finding(
                        severity="high",
                        title="AI Detected High Phishing Probability (d3-edge)",
                        description=(
                            f"d3-edge decision model evaluated this URL with a "
                            f"{phishing_score:.1%} phishing probability."
                        ),
                        category="d3_edge_ai",
                        signal_type="phishing",
                        evidence=clean_url,
                        source="ai",
                    )
                )
            elif phishing_score >= 0.45:
                findings.append(
                    Finding(
                        severity="medium",
                        title="AI Suspicious Link Pattern (d3-edge)",
                        description=(
                            f"d3-edge evaluated this URL with elevated suspicion "
                            f"({phishing_score:.1%} probability of deception)."
                        ),
                        category="d3_edge_ai",
                        signal_type="phishing",
                        evidence=clean_url,
                        source="ai",
                    )
                )

            if brand_prob >= 0.65 and brand_choice != "None":
                findings.append(
                    Finding(
                        severity="medium",
                        title=f"Potential Brand Spoofing Detected by AI ({brand_choice})",
                        description=(
                            f"d3-edge identified structural patterns characteristic of "
                            f"{brand_choice} impersonation."
                        ),
                        category="d3_edge_ai",
                        signal_type="brand_spoofing",
                        evidence=clean_url,
                        source="ai",
                    )
                )

            logger.info(
                "[d3_edge_inference] Completed in %.2fms for URL %s (phishing_p=%.2f, brand=%s, urgency=%.2f)",
                latency_ms,
                clean_url,
                phishing_score,
                brand_choice,
                urgency_val,
            )
            return {
                "available": True,
                "signals": signals,
                "confidence": round(brand_conf, 3),
                "brand_choice": brand_choice,
                "findings": findings,
            }

        except concurrent.futures.TimeoutError:
            logger.warning("[d3_edge_inference] Timed out after %ss for URL %s", self.timeout, clean_url)
            return {
                "available": False,
                "error": f"d3-edge inference timed out after {self.timeout}s",
                "signals": {},
                "findings": [],
            }
        except Exception as exc:
            logger.warning("[d3_edge_inference] Failed for URL %s: %s", clean_url, exc)
            return {
                "available": False,
                "error": str(exc),
                "signals": {},
                "findings": [],
            }
