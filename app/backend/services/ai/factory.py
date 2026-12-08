"""Factory resolution for DecisionModel and NarrativeModel adapters."""
import logging
from typing import Any, Dict, List, Optional

from app.backend.core.config import settings
from app.backend.services.ai.base import DecisionModel, NarrativeModel
from app.backend.services.ai.d3_edge_adapter import D3EdgeAdapter
from app.backend.services.ai.lfm_adapter import LFMAdapter
from app.backend.services.ai.reporting import build_deterministic_report

logger = logging.getLogger(__name__)


class _DisabledDecisionAdapter:
    """Fallback no-op decision adapter when DECISION_MODEL is disabled or unknown."""

    def initialize(self) -> bool:
        return False

    def is_available(self) -> bool:
        return False

    def predict(self, text: str, questions: list[dict]) -> dict:
        raise RuntimeError("Decision model is disabled")

    def analyze_url(self, compact_url: str) -> Dict[str, Any]:
        return {
            "available": False,
            "error": "Decision model disabled",
            "signals": {},
            "findings": [],
        }


class _DisabledNarrativeAdapter:
    """Fallback no-op narrative adapter when NARRATIVE_MODEL is disabled or unknown."""

    async def is_available(self) -> bool:
        return False

    async def warmup(self) -> bool:
        return False

    async def generate(self, content: str) -> str:
        return ""

    async def analyze_url(self, url: str, **kwargs) -> Dict[str, Any]:
        return {"available": False, "signals": {}, "findings": []}

    async def analyze_content(self, text_content: str, context_hints: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return {"available": False, "signals": {}, "findings": []}

    async def generate_narrative_report(
        self,
        input_type: str,
        target: str,
        risk_score: int,
        classification: str,
        findings: List[Any],
        providers_used: Optional[List[str]] = None,
        providers_not_used: Optional[List[str]] = None,
        **kwargs,
    ) -> Dict[str, Any]:
        return {
            "report_text": build_deterministic_report(
                input_type=input_type,
                target=target,
                risk_score=risk_score,
                classification=classification,
                findings=findings,
                providers_used=providers_used or [],
                providers_not_used=providers_not_used or [],
            ),
            "generated_by": "template",
        }


def get_decision_model(model_name: Optional[str] = None) -> DecisionModel:
    """Resolve the active System 1 DecisionModel from settings.DECISION_MODEL."""
    selected = (model_name or settings.DECISION_MODEL or "d3-edge").strip().lower()
    if selected in ("d3-edge", "d3_edge", "d3"):
        return D3EdgeAdapter()
    if selected == "laya":
        from app.backend.services.ai.laya_adapter import LayaAdapter

        return LayaAdapter()
    if selected in ("none", "disabled", "off"):
        return _DisabledDecisionAdapter()

    logger.warning("[ai_factory] Unknown DECISION_MODEL '%s'; falling back to deterministic-only mode.", selected)
    return _DisabledDecisionAdapter()


def get_narrative_model(model_name: Optional[str] = None) -> NarrativeModel:
    """Resolve the active System 2 NarrativeModel from settings.NARRATIVE_MODEL."""
    selected = (model_name or settings.NARRATIVE_MODEL or "lfm").strip().lower()
    if selected in ("lfm", "lfm2.5", "lfm2.5-8b-a1b"):
        return LFMAdapter()
    if selected == "qwen":
        from app.backend.services.ai.qwen_adapter import QwenAdapter

        return QwenAdapter()
    if selected in ("none", "disabled", "off"):
        return _DisabledNarrativeAdapter()

    logger.warning("[ai_factory] Unknown NARRATIVE_MODEL '%s'; falling back to template-only mode.", selected)
    return _DisabledNarrativeAdapter()
