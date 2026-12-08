"""Shared AI Adapter protocols and GPU synchronization primitives."""
import asyncio
from typing import Any, Protocol, runtime_checkable

# Serialize GPU calls so concurrent scans or background reports do not contend on VRAM
_gpu_lock = asyncio.Lock()


@runtime_checkable
class DecisionModel(Protocol):
    """Protocol for fast System 1 typed decision models (e.g., d3-edge, Laya)."""

    def predict(self, text: str, questions: list[dict]) -> dict:
        """Evaluate typed questions against the input text in one pass."""
        ...


@runtime_checkable
class NarrativeModel(Protocol):
    """Protocol for System 2 generative narrative & reasoning models (e.g., LFM2.5, Qwen)."""

    async def generate(self, content: str) -> str:
        """Generate narrative or structured response text for the given prompt/content."""
        ...
