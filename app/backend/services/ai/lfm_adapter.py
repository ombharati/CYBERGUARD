"""LFM2.5-8B-A1B AI Adapter for Reasoning & Narrative Reports (System 2 on GPU).

Replaces dense Qwen 8B with LFM2.5-8B-A1B (8B MoE with 1.5B active parameters),
served locally via Ollama (or llama.cpp) from local GGUF weights.
All GPU requests are serialized via the shared _gpu_lock to protect VRAM.
Enforces the 200-token generation cap (num_predict: 200) and 45s timeout per security.md.
"""
import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

import httpx
from pydantic import BaseModel, Field

from app.backend.core.config import settings
from app.backend.services.ai.base import _gpu_lock
from app.backend.services.ai.reporting import (
    REPORT_SYSTEM_PROMPT,
    build_deterministic_report,
    clean_report_text,
    is_valid_report,
)
from detection.url.detector import Finding

logger = logging.getLogger(__name__)
_lfm_weights_checked = False


class LFMSignal(BaseModel):
    type: str
    severity: Literal["low", "medium", "high"]
    evidence: str


class LFMResponse(BaseModel):
    signals: List[LFMSignal] = Field(default_factory=list)
    confidence: float
    notes: str


def _validate_lfm_response(structured: LFMResponse, text_content: str) -> bool:
    if structured.confidence < 0.0 or structured.confidence > 1.0:
        logger.warning("[lfm_adapter] Invalid confidence value: %s", structured.confidence)
        return False
    if len(structured.signals) > 10:
        logger.warning("[lfm_adapter] Too many signals generated: %d", len(structured.signals))
        return False
    for sig in structured.signals:
        if sig.evidence not in text_content:
            logger.warning("[lfm_adapter] Hallucinated evidence rejected: '%s'", sig.evidence)
            return False
    return True


def _repair_json_structure(candidate: str) -> str:
    """Repair unterminated strings and unclosed braces/brackets in truncated JSON."""
    in_quote = False
    escape = False
    for ch in candidate:
        if escape:
            escape = False
        elif ch == "\\":
            escape = True
        elif ch == '"':
            in_quote = not in_quote

    repaired = candidate
    if in_quote:
        repaired += '"'

    open_brackets = []
    in_quote = False
    escape = False
    for ch in repaired:
        if escape:
            escape = False
        elif ch == "\\":
            escape = True
        elif ch == '"':
            in_quote = not in_quote
        elif not in_quote:
            if ch in "{[":
                open_brackets.append(ch)
            elif ch in "}]":
                if open_brackets:
                    last = open_brackets[-1]
                    if (last == "{" and ch == "}") or (last == "[" and ch == "]"):
                        open_brackets.pop()

    for br in reversed(open_brackets):
        if br == "{":
            repaired += "}"
        elif br == "[":
            repaired += "]"

    return repaired


def _safe_parse_lfm_json(raw: str) -> Dict[str, Any]:
    """Parse JSON output with fallback repair for truncated or markdown-wrapped responses."""
    text = re.sub(r"<think>[\s\S]*?</think>", "", raw, flags=re.IGNORECASE).strip()
    text = re.sub(r"<think>[\s\S]*$", "", text, flags=re.IGNORECASE).strip()
    if "```" in text:
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.IGNORECASE)
        text = re.sub(r"\s*```$", "", text)
        text = text.strip()

    try:
        return json.loads(text)
    except Exception:
        pass

    start = text.find("{")
    if start == -1:
        raise ValueError("No JSON object found in model response")
    candidate = text[start:]

    try:
        return json.loads(candidate)
    except Exception:
        pass

    repaired = _repair_json_structure(candidate)
    try:
        return json.loads(repaired)
    except Exception:
        pass

    extracted: Dict[str, Any] = {"signals": [], "confidence": 0.0, "notes": ""}

    notes_match = re.search(r'"notes"\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*)"', candidate)
    if notes_match:
        extracted["notes"] = notes_match.group(1)

    conf_match = re.search(r'"confidence"\s*:\s*([\d\.]+)', candidate)
    if conf_match:
        try:
            extracted["confidence"] = float(conf_match.group(1))
        except ValueError:
            pass

    if extracted.get("notes") or extracted.get("confidence") > 0.0:
        return extracted

    raise ValueError(f"Could not parse or repair valid JSON: {text[:120]}")


SYSTEM_PROMPT = """You are a Senior Cybersecurity Threat Intelligence Analyst.

Output valid JSON only. No prose. No markdown. No code fences.
Only use information present in the input. Do not invent domains, IPs, file hashes, or behaviors that are not explicitly in the text.
If the input does not contain enough information to conclude, return an empty signals array and set confidence to 0.
Every signal must include an evidence field containing a literal substring copied from the input that supports it.

Output schema EXACTLY:
{
  "signals": [
    {"type": "string", "severity": "low|medium|high", "evidence": "string"}
  ],
  "confidence": 0.0,
  "notes": "string"
}
"""


class LFMAdapter:
    """Adapter for local LFM2.5-8B-A1B inference via Ollama or llama.cpp implementing NarrativeModel."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        timeout: Optional[float] = None,
        max_tokens: Optional[int] = None,
        backend: Optional[str] = None,
    ):
        self.base_url = (base_url or settings.LFM_BASE_URL).rstrip("/")
        self.model = model or settings.LFM_MODEL
        self.timeout = float(timeout if timeout is not None else settings.LFM_TIMEOUT_SECONDS)
        self.max_tokens = min(int(max_tokens if max_tokens is not None else settings.LFM_MAX_TOKENS), 200)
        self.backend = (backend or settings.LFM_BACKEND).lower()
        self.gguf_path: Optional[Path] = self.verify_local_weights()

    def verify_local_weights(self) -> Optional[Path]:
        """Confirm local LFM2.5 GGUF visibility via HF_HOME -> HF_HUB_CACHE -> ~/.cache/huggingface/hub."""
        global _lfm_weights_checked
        resolved = settings.resolve_lfm_gguf_path()
        if not _lfm_weights_checked:
            _lfm_weights_checked = True
            if resolved is not None and resolved.exists():
                logger.info("[lfm_weights] Local LFM2.5 GGUF weights verified at: %s", resolved)
            else:
                hub_cache = settings.resolve_hf_hub_cache()
                logger.warning(
                    "[lfm_weights] Local LFM2.5-8B-A1B GGUF directory missing under %s; "
                    "run `hf download unsloth/LFM2.5-8B-A1B-GGUF LFM2.5-8B-A1B-UD-Q4_K_XL.gguf` "
                    "to populate local weights.",
                    hub_cache / "models--unsloth--LFM2.5-8B-A1B-GGUF",
                )
        return resolved

    async def is_available(self) -> bool:
        """Check if the local LFM2.5 server (Ollama or llama.cpp) is responding."""
        endpoint = "/health" if self.backend == "llamacpp" else "/api/tags"
        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                res = await client.get(f"{self.base_url}{endpoint}")
                return res.status_code == 200
        except httpx.TimeoutException:
            logger.info("[lfm_ping] LFM server ping timed out after 2.0s")
            return False
        except Exception as exc:
            logger.info("[lfm_ping] LFM server ping failed: %s", exc)
            return False

    async def warmup(self) -> bool:
        """Pre-load LFM2.5 weights into GPU VRAM and keep active to eliminate cold start."""
        if not await self.is_available():
            logger.info("[lfm_warmup] Skipping warmup; LFM server is currently unavailable.")
            return False
        try:
            logger.info("[lfm_warmup] Warming up model '%s' in GPU VRAM (timeout=20.0s)", self.model)
            if self.backend == "llamacpp":
                payload = {
                    "model": self.model,
                    "messages": [{"role": "user", "content": "ping"}],
                    "max_tokens": 1,
                    "stream": False,
                }
                url = f"{self.base_url}/v1/chat/completions"
            else:
                payload = {
                    "model": self.model,
                    "prompt": "ping",
                    "stream": False,
                    "keep_alive": "24h",
                    "options": {"num_ctx": 2048, "num_predict": 1},
                }
                url = f"{self.base_url}/api/generate"

            async with _gpu_lock:
                async with httpx.AsyncClient(timeout=20.0) as client:
                    res = await client.post(url, json=payload)
                    if res.status_code == 200:
                        logger.info("[lfm_warmup] Model '%s' successfully warmed up in GPU VRAM.", self.model)
                        return True
        except httpx.TimeoutException:
            logger.warning("[lfm_warmup] Model warmup timed out after 20.0s")
        except Exception as exc:
            logger.warning("[lfm_warmup] Model warmup failed: %s", exc)
        return False

    async def generate(
        self,
        content: str,
        *,
        system_prompt: Optional[str] = None,
        format_json: bool = False,
        temperature: float = 0.2,
    ) -> str:
        """NarrativeModel protocol method: generate bounded response text under _gpu_lock."""
        if self.backend == "llamacpp":
            messages: List[Dict[str, str]] = []
            if system_prompt:
                messages.append({"role": "system", "content": system_prompt})
            messages.append({"role": "user", "content": content})
            payload: Dict[str, Any] = {
                "model": self.model,
                "messages": messages,
                "temperature": temperature,
                "max_tokens": self.max_tokens,
                "stream": False,
            }
            if format_json:
                payload["response_format"] = {"type": "json_object"}
            endpoint = f"{self.base_url}/v1/chat/completions"
        else:
            payload = {
                "model": self.model,
                "prompt": content,
                "stream": False,
                "keep_alive": "24h",
                "options": {
                    "temperature": temperature,
                    "num_ctx": 4096,
                    "num_predict": self.max_tokens,
                },
            }
            if system_prompt:
                payload["system"] = system_prompt
            if format_json:
                payload["format"] = "json"
            endpoint = f"{self.base_url}/api/generate"

        async with _gpu_lock:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.post(endpoint, json=payload)

        if response.status_code != 200:
            raise RuntimeError(f"LFM server HTTP {response.status_code}: {response.text[:200]}")

        data = response.json()
        if self.backend == "llamacpp":
            choices = data.get("choices", [])
            if choices and isinstance(choices[0], dict):
                return choices[0].get("message", {}).get("content", "")
            return ""
        return data.get("response", "")

    async def analyze_url(
        self,
        url: str,
        deterministic_signals: Optional[Dict[str, Any]] = None,
        decision_signals: Optional[Dict[str, Any]] = None,
        **kwargs,
    ) -> Dict[str, Any]:
        """Reason over URL structure, brand identity, and behavior context."""
        clean_url = url.strip()[: settings.MAX_URL_LENGTH]
        sys1_signals = decision_signals if decision_signals is not None else kwargs.get("laya_signals", {})

        user_prompt = (
            "Analyze the following URL under the IDENTITY, BEHAVIOR, and REQUEST rules:\n"
            f"TARGET URL: {clean_url}\n\n"
            f"DETERMINISTIC HEURISTIC TELEMETRY:\n{json.dumps(deterministic_signals or {}, default=str, indent=2)}\n\n"
            f"SYSTEM 1 DECISION CLASSIFIER OUTPUT:\n{json.dumps(sys1_signals or {}, default=str, indent=2)}\n\n"
            "Keep observations concise (maximum 3 key observations) and reasoning succinct to ensure complete output.\n"
            "Respond ONLY with a JSON object matching the exact schema."
        )

        return await self._query_lfm(prompt=user_prompt, tag="LFM URL", target_label=clean_url)

    async def analyze_content(
        self,
        text_content: str,
        context_hints: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Reason over email/text content or generate a plain-English narrative report."""
        if context_hints and context_hints.get("mode") == "report":
            if not await self.is_available():
                logger.info("[lfm_report] LFM server unavailable. Using deterministic report template.")
                return {"available": False, "report_text": "", "generated_by": "template"}
            try:
                raw_response = await self.generate(
                    text_content,
                    system_prompt=REPORT_SYSTEM_PROMPT,
                    format_json=False,
                    temperature=0.2,
                )
                return {"available": True, "report_text": raw_response, "generated_by": "lfm"}
            except httpx.TimeoutException as timeout_exc:
                logger.warning("[lfm_report] Report generation timed out after %ss: %s", self.timeout, timeout_exc)
                return {"available": False, "error": "timeout", "report_text": "", "generated_by": "template"}
            except Exception as exc:
                logger.warning("[lfm_report] Report generation exception: %s", exc)
                return {"available": False, "error": str(exc), "report_text": "", "generated_by": "template"}

        lines = text_content.splitlines()
        MAX_LINES = 50
        MAX_BYTES = 4096

        if len(lines) > MAX_LINES:
            logger.info("[lfm_adapter] Truncating input from %d lines to %d lines to prevent context overflow", len(lines), MAX_LINES)
            text_content = "\n".join(lines[:MAX_LINES]) + "\n...[TRUNCATED]"

        if len(text_content) > MAX_BYTES:
            logger.info("[lfm_adapter] Truncating input from %d chars to %d chars to prevent context overflow", len(text_content), MAX_BYTES)
            text_content = text_content[:MAX_BYTES] + "...[TRUNCATED]"

        truncated_text = text_content.strip()
        hints_str = ""
        if context_hints:
            hints_str = f"\nEXTRACTED CONTEXT & SIGNALS:\n{json.dumps(context_hints, default=str, indent=2)}\n"

        user_prompt = (
            "Analyze the following email/text communication under the IDENTITY, BEHAVIOR, and REQUEST rules:\n"
            f'COMMUNICATION CONTENT:\n"""\n{truncated_text}\n"""\n'
            f"{hints_str}\n"
            "Keep observations concise (maximum 3 key observations) and reasoning succinct to ensure complete output.\n"
            "Respond ONLY with a JSON object matching the exact schema."
        )

        return await self._query_lfm(prompt=user_prompt, tag="LFM CONTENT", target_label=truncated_text[:60])

    async def _query_lfm(self, prompt: str, tag: str, target_label: str) -> Dict[str, Any]:
        """Execute structured threat reasoning query against LFM2.5 under _gpu_lock."""
        start_time = time.perf_counter()
        logger.info("[%s] Request sent to LFM model='%s' for '%s'", tag, self.model, target_label)

        try:
            raw_response = await self.generate(
                prompt,
                system_prompt=SYSTEM_PROMPT,
                format_json=True,
                temperature=0.1,
            )
            latency_ms = (time.perf_counter() - start_time) * 1000
            logger.info("[%s] Response received in %.2fms: %s", tag, latency_ms, raw_response)

            try:
                parsed_json = _safe_parse_lfm_json(raw_response)
                structured = LFMResponse.model_validate(parsed_json)
            except Exception as parse_err:
                logger.warning("[%s] Malformed output: %s (raw: %s)", tag, parse_err, raw_response)
                return {
                    "available": True,
                    "provider_status": "lfm_invalid",
                    "error": f"Malformed model response: {parse_err}",
                    "signals": {},
                    "findings": [],
                }

            if not _validate_lfm_response(structured, prompt):
                return {
                    "available": True,
                    "provider_status": "lfm_invalid",
                    "error": "Validation failed: Hallucinated evidence or invalid confidence.",
                    "signals": {},
                    "findings": [],
                }

            if structured.confidence > 0.85 and not any(s.severity == "high" for s in structured.signals):
                structured.confidence = 0.85

            findings: List[Finding] = []
            for sig in structured.signals:
                findings.append(
                    Finding(
                        severity=sig.severity,
                        title=sig.type,
                        description=sig.evidence,
                        category="lfm_ai",
                        signal_type=sig.type,
                        evidence=sig.evidence,
                        source="ai",
                    )
                )

            if structured.confidence > 0.85 and any(s.severity == "high" for s in structured.signals):
                verdict = "likely_phishing"
            elif structured.confidence > 0.5:
                verdict = "suspicious"
            else:
                verdict = "likely_legitimate"

            signals = {
                "lfm_verdict": verdict,
                "lfm_is_phishing": verdict == "likely_phishing",
                "lfm_suspicious": verdict == "suspicious",
                "lfm_legitimate": verdict == "likely_legitimate",
                "lfm_confidence": structured.confidence,
                "lfm_signals_count": len(structured.signals),
            }

            return {
                "available": True,
                "signals": signals,
                "verdict": verdict,
                "reasoning": structured.notes,
                "legitimate_explanations": [],
                "what_would_change_my_mind": "",
                "observations": [],
                "findings": findings,
            }

        except httpx.TimeoutException:
            logger.warning("[%s] LFM inference timed out after %ss", tag, self.timeout)
            return {
                "available": False,
                "error": "Model inference timeout",
                "signals": {},
                "findings": [],
            }
        except Exception as exc:
            logger.warning("[%s] Inference failed: %s", tag, exc)
            return {
                "available": False,
                "error": str(exc),
                "signals": {},
                "findings": [],
            }

    async def generate_narrative_report(
        self,
        input_type: str,
        target: str,
        risk_score: int,
        classification: str,
        findings: List[Finding],
        detector_signals: Optional[Dict[str, Any]] = None,
        decision_signals: Optional[Dict[str, Any]] = None,
        reasoner_signals: Optional[Dict[str, Any]] = None,
        providers_used: Optional[List[str]] = None,
        providers_not_used: Optional[List[str]] = None,
        **kwargs,
    ) -> Dict[str, Any]:
        """Generate a one-page plain-English narrative report via LFM2.5 or fallback template."""
        providers_used = providers_used or []
        providers_not_used = providers_not_used or []
        detector_signals = detector_signals or {}
        decision_signals = decision_signals if decision_signals is not None else kwargs.get("laya_signals", {})
        reasoner_signals = reasoner_signals if reasoner_signals is not None else kwargs.get("qwen_signals", {})

        template_text = build_deterministic_report(
            input_type=input_type,
            target=target,
            risk_score=risk_score,
            classification=classification,
            findings=findings,
            providers_used=providers_used,
            providers_not_used=providers_not_used,
        )

        summarized_findings = [
            {
                "severity": f.severity.upper(),
                "title": f.title,
                "description": f.description[:200],
            }
            for f in findings[:12]
        ]
        report_input = {
            "input_type": input_type,
            "target": target[:200],
            "risk_score": risk_score,
            "classification": classification,
            "findings": summarized_findings,
            "detector_signals": {k: v for k, v in detector_signals.items() if not str(k).startswith("_")},
            "decision_signals": {k: v for k, v in (decision_signals or {}).items() if not str(k).startswith("_")},
            "reasoner_signals": {k: v for k, v in (reasoner_signals or {}).items() if not str(k).startswith("_")},
            "providers_used": providers_used,
            "providers_not_used": providers_not_used,
        }

        report_prompt = f"Write the 6-section security report for this scan:\n{json.dumps(report_input, indent=2)}"

        try:
            res = await self.analyze_content(
                report_prompt,
                context_hints={"mode": "report", "report_input": report_input},
            )
            if res and res.get("available"):
                raw_text = res.get("report_text") or res.get("reasoning") or ""
                cleaned = clean_report_text(raw_text)
                if is_valid_report(cleaned):
                    return {
                        "report_text": cleaned,
                        "generated_by": res.get("generated_by", "lfm"),
                    }
                logger.warning("[lfm_report] Report failed validation (%d words). Retrying once...", len(cleaned.split()))

                # Retry once with explicit concise prompt
                retry_prompt = (
                    f"Please write a concise 6-section plain text security report under 180 words for:\n"
                    f"{json.dumps(report_input)}"
                )
                retry_res = await self.analyze_content(
                    retry_prompt,
                    context_hints={"mode": "report", "report_input": report_input},
                )
                if retry_res and retry_res.get("available"):
                    cleaned_retry = clean_report_text(retry_res.get("report_text") or retry_res.get("reasoning") or "")
                    if is_valid_report(cleaned_retry):
                        return {
                            "report_text": cleaned_retry,
                            "generated_by": retry_res.get("generated_by", "lfm"),
                        }
        except Exception as exc:
            logger.warning("[lfm_report] Narrative report generation failed: %s. Falling back to template.", exc)

        return {
            "report_text": template_text,
            "generated_by": "template",
        }
