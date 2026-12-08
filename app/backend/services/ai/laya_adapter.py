"""Laya AI Adapter for compact URL analysis.

Laya is an RL-calibrated System 1 decision engine (ModernBERT-large backbone).
Architectural constraints:
- URL analysis only.
- Compact URL inputs only (never entire emails).
- Produces structured signals, never determines the final risk score.
- Runs strictly on CPU to protect RTX 3050 VRAM for Qwen.
- Singleton model instance: prevents duplicate model allocations in production.
- Allows test-level dependency injection for fast mocking.
- Graceful degradation if unavailable.
"""
import sys
import time
import concurrent.futures
import logging
from typing import Dict, Any, Optional, List
from pathlib import Path
from app.backend.core.config import settings
from detection.url.detector import Finding

logger = logging.getLogger(__name__)

# Module-level singleton instance for Laya Agent to prevent duplicate model loads
_shared_laya_agent = None
_laya_initialized = False
_laya_available = False
_laya_init_error = None


def _get_laya_url_questions() -> Dict[str, Any]:
    """Compact typed decision questions for Laya URL analysis."""
    return {
        "phishing_intent": {
            "type": "noul",
            "instructions": "Does `url` appear to be a phishing, scam, credential harvesting, or deceptive link?",
            "criteria": {"true": "phishing or deceptive", "false": "legitimate link"},
        },
        "brand_impersonation": {
            "type": "noul",
            "instructions": "Does `url` appear to impersonate, typosquat, or spoof an established brand, login portal, or institution?",
        },
        "suspicion_level": {
            "type": "score",
            "instructions": "How suspicious is `url`?",
            "criteria": [
                "ordinary benign website",
                "mildly unusual or obscure domain",
                "suspicious patterns or misleading name",
                "dangerous credential harvesting or malware portal",
            ],
        },
    }


class LayaAdapter:
    """Adapter for local Laya model inference on CPU."""

    def __init__(self, agent: Optional[Any] = None, available: Optional[bool] = None, timeout: float = 10.0):
        self._custom_agent = agent
        self._custom_available = available
        self.timeout = timeout

    def _ensure_laya_in_sys_path(self):
        """Add Laya's virtualenv site-packages to sys.path if not already present."""
        laya_path = settings.resolve_laya_path()
        if not laya_path:
            return

        candidate_site_packages = [
            laya_path / "lib64" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages",
            laya_path / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages",
            laya_path / "site-packages",
        ]
        for sp in candidate_site_packages:
            sp_str = str(sp)
            if sp.exists() and sp_str not in sys.path:
                sys.path.insert(0, sp_str)
                logger.info("[laya_init] Added Laya site-packages to sys.path: %s", sp_str)
                break

    def initialize(self) -> bool:
        """Attempt to load Laya on CPU as a singleton."""
        global _shared_laya_agent, _laya_initialized, _laya_available, _laya_init_error

        if self._custom_available is not None:
            return self._custom_available

        if _laya_initialized:
            return _laya_available

        _laya_initialized = True
        try:
            self._ensure_laya_in_sys_path()
            import os
            os.environ.setdefault("HF_HUB_OFFLINE", "1")
            os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
            from laya import Agent

            logger.info("[laya_init] Initializing singleton Laya Agent on device: %s", settings.LAYA_DEVICE)
            _shared_laya_agent = Agent(
                "convaiinnovations/laya",
                device=settings.LAYA_DEVICE,
            )
            _laya_available = True
            logger.info("[laya_init] Laya Agent initialized successfully (singleton cached in CPU RAM).")
            return True
        except Exception as exc:
            _laya_available = False
            _laya_init_error = str(exc)
            logger.warning("[laya_init] Laya Agent is unavailable: %s. Scans will proceed using deterministic heuristics.", exc)
            return False

    def is_available(self) -> bool:
        if self._custom_available is not None:
            return self._custom_available
        global _laya_initialized, _laya_available
        if not _laya_initialized:
            self.initialize()
        return _laya_available

    def predict(self, text: str, questions: list[dict]) -> dict:
        """DecisionModel protocol method: evaluate typed questions against input text."""
        global _shared_laya_agent, _laya_init_error

        if not self.is_available():
            raise RuntimeError(_laya_init_error or "Laya not available")

        agent_instance = self._custom_agent or _shared_laya_agent
        if agent_instance is None:
            raise RuntimeError("Laya agent instance is None")

        questions_dict: Dict[str, Any] = {}
        for idx, q in enumerate(questions):
            q_id = str(q.get("id") or f"q_{idx}")
            questions_dict[q_id] = {k: v for k, v in q.items() if k != "id"}

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future = executor.submit(
                agent_instance.predict,
                {"url": text},
                questions=questions_dict,
            )
            return future.result(timeout=self.timeout)

    def analyze_url(self, compact_url: str) -> Dict[str, Any]:
        """
        Analyze a compact URL string with Laya with timeout protection.
        Returns validated structured signals and findings.
        """
        global _shared_laya_agent, _laya_init_error

        if not self.is_available():
            return {
                "available": False,
                "error": _laya_init_error or "Laya not available",
                "signals": {},
                "findings": [],
            }

        agent_instance = self._custom_agent or _shared_laya_agent
        if agent_instance is None:
            return {
                "available": False,
                "error": "Laya agent instance is None",
                "signals": {},
                "findings": [],
            }

        # Strict input limiting: URLs only, capped length
        clean_url = compact_url.strip()[:settings.MAX_URL_LENGTH]
        start_time = time.perf_counter()

        try:
            questions = _get_laya_url_questions()
            logger.info("[laya_inference] Starting inference for URL: %s (timeout=%ss)", clean_url, self.timeout)

            # Enforce strict timeout via ThreadPoolExecutor
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                future = executor.submit(
                    agent_instance.predict,
                    {"url": clean_url},
                    questions=questions,
                )
                try:
                    result = future.result(timeout=self.timeout)
                except concurrent.futures.TimeoutError:
                    logger.warning("[laya_inference] Timed out after %ss for URL %s", self.timeout, clean_url)
                    return {
                        "available": False,
                        "error": f"Laya inference timed out after {self.timeout}s",
                        "signals": {},
                        "findings": [],
                    }

            latency_ms = (time.perf_counter() - start_time) * 1000
            answers = result.get("answers", {})

            # Extract calibrated probabilities and scores
            phishing_ans = answers.get("phishing_intent", {})
            phishing_score = float(phishing_ans.get("noul", 0.0))
            phishing_conf = float(phishing_ans.get("answer_confidence", 0.5))

            brand_ans = answers.get("brand_impersonation", {})
            brand_score = float(brand_ans.get("noul", 0.0))

            suspicion_ans = answers.get("suspicion_level", {})
            suspicion_level = float(suspicion_ans.get("score", 0.0))

            signals = {
                "laya_phishing_probability": round(phishing_score, 3),
                "laya_brand_impersonation": round(brand_score, 3),
                "laya_suspicion_score": round(suspicion_level, 2),
                "laya_confidence": round(phishing_conf, 3),
            }

            findings: List[Finding] = []

            if phishing_score >= 0.70:
                findings.append(Finding(
                    severity="high",
                    title="AI Detected High Phishing Probability (Laya)",
                    description=f"Laya neural classification evaluated this URL with a {phishing_score:.1%} phishing probability.",
                    category="laya_ai",
                ))
            elif phishing_score >= 0.45:
                findings.append(Finding(
                    severity="medium",
                    title="AI Suspicious Link Pattern (Laya)",
                    description=f"Laya evaluated this URL with elevated suspicion ({phishing_score:.1%} probability of deception).",
                    category="laya_ai",
                ))

            if brand_score >= 0.65:
                findings.append(Finding(
                    severity="medium",
                    title="Potential Brand Spoofing Detected by AI (Laya)",
                    description="Laya identified language and structural patterns characteristic of brand impersonation.",
                    category="laya_ai",
                ))

            logger.info("[laya_inference] Completed in %.2fms for URL %s (phishing_p=%.2f)", latency_ms, clean_url, phishing_score)
            return {
                "available": True,
                "signals": signals,
                "confidence": phishing_conf,
                "findings": findings,
            }

        except Exception as exc:
            logger.warning("[laya_inference] Failed for URL %s: %s", clean_url, exc)
            return {
                "available": False,
                "error": f"Inference failure: {str(exc)}",
                "signals": {},
                "findings": [],
            }
