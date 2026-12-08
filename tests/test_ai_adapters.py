"""Unit tests for DecisionModel (d3-edge, Laya) and NarrativeModel (LFM2.5, Qwen) adapters."""
import time
import pytest
from unittest.mock import MagicMock, AsyncMock, patch
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.backend.core.database import Base
from app.backend.models.scan import Scan, generate_scan_id
from app.backend.schemas.scan import ScanResponse
from app.backend.services.ai.base import DecisionModel, NarrativeModel
from app.backend.services.ai.d3_edge_adapter import D3EdgeAdapter
from app.backend.services.ai.factory import get_decision_model, get_narrative_model
from app.backend.services.ai.laya_adapter import LayaAdapter
from app.backend.services.ai.lfm_adapter import LFMAdapter
from app.backend.services.ai.qwen_adapter import QwenAdapter
from app.backend.services.orchestrator import ScanOrchestrator
from detection.url.detector import Finding


def test_laya_adapter_fallback_when_unavailable():
    adapter = LayaAdapter(available=False)

    result = adapter.analyze_url("https://example.com")
    assert result["available"] is False
    assert result["signals"] == {}
    assert result["findings"] == []


def test_laya_adapter_successful_mock_prediction():
    mock_agent = MagicMock()
    mock_agent.predict.return_value = {
        "answers": {
            "phishing_intent": {"noul": 0.88, "answer_confidence": 0.95},
            "brand_impersonation": {"noul": 0.75},
            "suspicion_level": {"score": 2.5},
        }
    }
    adapter = LayaAdapter(agent=mock_agent, available=True)

    result = adapter.analyze_url("https://paypa1-security.com/login")
    assert result["available"] is True
    assert result["signals"]["laya_phishing_probability"] == 0.88
    assert result["signals"]["laya_brand_impersonation"] == 0.75
    assert len(result["findings"]) >= 1
    assert any("Phishing Probability" in f.title for f in result["findings"])


@pytest.mark.asyncio
async def test_qwen_adapter_fallback_on_timeout():
    adapter = QwenAdapter()
    with patch("httpx.AsyncClient.post", side_effect=Exception("Connection refused")):
        result = await adapter.analyze_content("Urgent account suspended")
        assert result["available"] is False
        assert result["signals"] == {}
        assert result["findings"] == []


@pytest.mark.asyncio
async def test_qwen_adapter_structured_parsing():
    adapter = QwenAdapter()
    mock_json_response = {
        "response": (
            '{\n'
            '  "signals": [\n'
            '    {"type": "Password solicitation", "severity": "high", "evidence": "verify your account password"}\n'
            '  ],\n'
            '  "confidence": 0.90,\n'
            '  "notes": "Asking for password is an illegitimate request."\n'
            '}'
        )
    }

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = mock_json_response

    with patch("httpx.AsyncClient.post", new_callable=AsyncMock, return_value=mock_resp):
        result = await adapter.analyze_content("Please verify your account password immediately.")
        assert result["available"] is True
        assert result.get("provider_status") != "qwen_invalid"
        assert result["signals"]["qwen_is_phishing"] is True
        assert result["signals"]["qwen_verdict"] == "likely_phishing"
        assert len(result["findings"]) == 1
        assert "Password solicitation" in result["findings"][0].title

@pytest.mark.asyncio
async def test_qwen_adapter_malformed_output():
    adapter = QwenAdapter()
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"response": "This is plain text not valid JSON!"}

    with patch("httpx.AsyncClient.post", new_callable=AsyncMock, return_value=mock_resp):
        result = await adapter.analyze_content("Hello")
        assert result["provider_status"] == "qwen_invalid"
        assert "Malformed model response" in result["error"]

@pytest.mark.asyncio
async def test_qwen_adapter_analyze_url_phishing():
    adapter = QwenAdapter()
    mock_json_response = {
        "response": (
            '{\n'
            '  "signals": [\n'
            '    {"type": "Unauthorized lookalike", "severity": "high", "evidence": "chase-security"}\n'
            '  ],\n'
            '  "confidence": 0.95,\n'
            '  "notes": "Identity mismatch."\n'
            '}'
        )
    }

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = mock_json_response

    with patch("httpx.AsyncClient.post", new_callable=AsyncMock, return_value=mock_resp):
        result = await adapter.analyze_url(
            "https://chase-security-update-verify.com/login",
            deterministic_signals={"matched_keywords": ["chase", "login"], "is_lookalike_domain": True},
            laya_signals={"laya_phishing_probability": 0.95},
        )
        assert result["available"] is True
        assert result.get("provider_status") != "qwen_invalid"
        assert result["signals"]["qwen_is_phishing"] is True
        assert result["signals"]["qwen_verdict"] == "likely_phishing"
        assert len(result["findings"]) == 1

@pytest.mark.asyncio
async def test_qwen_adapter_hallucinated_evidence():
    adapter = QwenAdapter()
    mock_json_response = {
        "response": (
            '{\n'
            '  "signals": [\n'
            '    {"type": "Fake Signal", "severity": "high", "evidence": "something totally made up"}\n'
            '  ],\n'
            '  "confidence": 0.95,\n'
            '  "notes": "Invented stuff."\n'
            '}'
        )
    }

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = mock_json_response

    with patch("httpx.AsyncClient.post", new_callable=AsyncMock, return_value=mock_resp):
        result = await adapter.analyze_content("Just a normal message.")
        assert result["provider_status"] == "qwen_invalid"
        assert "Validation failed" in result["error"]
        assert len(result["findings"]) == 0

@pytest.mark.asyncio
async def test_qwen_adapter_confidence_clamping():
    adapter = QwenAdapter()
    mock_json_response = {
        "response": (
            '{\n'
            '  "signals": [\n'
            '    {"type": "Minor issue", "severity": "low", "evidence": "normal"}\n'
            '  ],\n'
            '  "confidence": 0.99,\n'
            '  "notes": "High confidence but no high severity signals."\n'
            '}'
        )
    }

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = mock_json_response

    with patch("httpx.AsyncClient.post", new_callable=AsyncMock, return_value=mock_resp):
        result = await adapter.analyze_content("Just a normal message.")
        assert result["available"] is True
        assert result.get("provider_status") != "qwen_invalid"
        # Confidence should be clamped to 0.85
        assert result["signals"]["qwen_confidence"] == 0.85
        assert result["signals"]["qwen_verdict"] == "suspicious" # >0.5


@pytest.mark.asyncio
async def test_qwen_generate_narrative_report_success():
    adapter = QwenAdapter()
    sample_qwen_report = (
        "1. What was analyzed\n"
        "Input type: URL\n"
        "Target inspected: https://hdfc-bank-kyc-update.com/login/verify\n\n"
        "2. Verdict\n"
        "Verdict: High Risk (Risk Score: 98/100)\n\n"
        "3. Key findings\n"
        "High Severity:\n"
        "- Unauthorized Brand Lookalike Domain: Domain mimics HDFC Bank without authorization.\n"
        "- Credential Harvesting Path: Sensitive login and verification path on untrusted domain.\n\n"
        "4. Why this verdict\n"
        "This verdict was reached because the domain mimics an official financial institution while requesting credentials.\n\n"
        "5. What was checked\n"
        "- Deterministic URL Heuristics Detector\n"
        "- Laya Neural Decision Engine (CPU)\n"
        "- Qwen Semantic Threat Reasoner (GPU)\n\n"
        "6. Recommendation\n"
        "Do not click, open, or provide account credentials to this link. Delete and report it immediately."
    )
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"response": sample_qwen_report}

    with patch.object(adapter, "is_available", new_callable=AsyncMock, return_value=True):
        with patch("httpx.AsyncClient.post", new_callable=AsyncMock, return_value=mock_resp):
            res = await adapter.generate_narrative_report(
                input_type="URL",
                target="https://hdfc-bank-kyc-update.com/login/verify",
                risk_score=98,
                classification="High Risk",
                findings=[Finding(severity="high", title="Lookalike", description="Spoofed brand")],
                providers_used=["Deterministic URL Heuristics Detector"],
                providers_not_used=["External Threat Intel (disabled)"],
            )
            assert res["generated_by"] == "qwen"
            assert "1. What was analyzed" in res["report_text"]
            assert "2. Verdict" in res["report_text"]
            assert "98/100" in res["report_text"]
            assert "6. Recommendation" in res["report_text"]
            assert "**" not in res["report_text"]
            assert "#" not in res["report_text"]


@pytest.mark.asyncio
async def test_qwen_generate_narrative_report_fallback_when_unavailable():
    adapter = QwenAdapter()
    with patch.object(adapter, "is_available", new_callable=AsyncMock, return_value=False):
        res = await adapter.generate_narrative_report(
            input_type="URL",
            target="https://legitimate-service.com/dashboard",
            risk_score=10,
            classification="Safe",
            findings=[],
            providers_used=["Deterministic Heuristics Engine"],
            providers_not_used=["External Threat Intel (disabled)"],
        )
        assert res["generated_by"] == "template"
        assert "1. What was analyzed" in res["report_text"]
        assert "2. Verdict" in res["report_text"]
        assert "Safe (Risk Score: 10/100)" in res["report_text"]
        assert "3. Key findings" in res["report_text"]
        assert "4. Why this verdict" in res["report_text"]
        assert "5. What was checked" in res["report_text"]
        assert "6. Recommendation" in res["report_text"]


def test_laya_adapter_timeout_handling():
    import time
    mock_slow_agent = MagicMock()
    def slow_predict(*args, **kwargs):
        time.sleep(0.5)
        return {}

    mock_slow_agent.predict.side_effect = slow_predict
    # Instantiate with very short timeout of 0.1s
    adapter = LayaAdapter(agent=mock_slow_agent, available=True, timeout=0.1)
    result = adapter.analyze_url("https://example.com/test-timeout")
    assert result["available"] is False
    assert "timed out" in result["error"]
    assert result["signals"] == {}
    assert result["findings"] == []


# =====================================================================
# Protocol & Factory Tests (Part C)
# =====================================================================

def test_adapters_implement_unified_protocols():
    assert isinstance(D3EdgeAdapter(), DecisionModel)
    assert isinstance(LayaAdapter(), DecisionModel)
    assert isinstance(LFMAdapter(), NarrativeModel)
    assert isinstance(QwenAdapter(), NarrativeModel)


def test_model_factories_and_rollback():
    assert isinstance(get_decision_model("d3-edge"), D3EdgeAdapter)
    assert isinstance(get_decision_model("laya"), LayaAdapter)
    assert isinstance(get_narrative_model("lfm"), LFMAdapter)
    assert isinstance(get_narrative_model("qwen"), QwenAdapter)


# =====================================================================
# D3EdgeAdapter Tests (Part A)
# =====================================================================

def test_d3_edge_adapter_fallback_when_unavailable():
    adapter = D3EdgeAdapter(available=False)
    result = adapter.analyze_url("https://example.com")
    assert result["available"] is False
    assert result["signals"] == {}
    assert result["findings"] == []


def test_d3_edge_adapter_missing_weights_graceful_offline():
    adapter = D3EdgeAdapter(weights_path="/nonexistent/path/d3-edge-weights")
    # Reset singleton state for isolated check
    import app.backend.services.ai.d3_edge_adapter as d3_mod
    prev_init, prev_avail = d3_mod._d3_initialized, d3_mod._d3_available
    try:
        d3_mod._d3_initialized = False
        d3_mod._d3_available = False
        assert adapter.is_available() is False
        res = adapter.analyze_url("https://example.com")
        assert res["available"] is False
        assert res["signals"] == {}
    finally:
        d3_mod._d3_initialized, d3_mod._d3_available = prev_init, prev_avail


def test_d3_edge_adapter_successful_mock_prediction():
    mock_model = MagicMock()
    mock_model.system_one.return_value = {
        "model": "d3-edge",
        "answers": {
            "phishing_intent": {"type": "noul", "noul": 0.94},
            "brand_impersonation": {
                "type": "choice",
                "choice": "PayPal",
                "probabilities": {
                    "None": 0.05,
                    "PayPal": 0.85,
                    "Microsoft": 0.04,
                    "Apple": 0.02,
                    "Amazon": 0.02,
                    "Bank": 0.02,
                },
                "confidence": 0.80,
            },
            "urgency_score": {"type": "score", "score": 3.2},
        },
    }
    adapter = D3EdgeAdapter(model=mock_model, available=True)
    result = adapter.analyze_url("https://paypa1-security.com/login")

    assert result["available"] is True
    assert result["signals"]["laya_phishing_probability"] == 0.94
    assert result["signals"]["brand_impersonation"] == 0.95
    assert result["signals"]["urgency_score"] == 3.2
    assert len(result["findings"]) == 2
    assert any("d3-edge" in f.title for f in result["findings"])
    assert any("PayPal" in f.title for f in result["findings"])


def test_d3_edge_adapter_timeout_handling():
    mock_slow_model = MagicMock()

    def slow_system_one(*args, **kwargs):
        time.sleep(0.4)
        return {}

    mock_slow_model.system_one.side_effect = slow_system_one
    adapter = D3EdgeAdapter(model=mock_slow_model, available=True, timeout=0.05)
    result = adapter.analyze_url("https://example.com/slow")
    assert result["available"] is False
    assert "timed out" in result["error"]


@pytest.mark.asyncio
async def test_orchestrator_with_mocked_d3_edge_predict_respects_floor():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db = SessionLocal()

    try:
        scan = Scan(
            id=generate_scan_id(),
            input_type="url",
            target="https://unknown-login-portal.example/auth",
            raw_input="https://unknown-login-portal.example/auth",
            status="queued",
        )
        db.add(scan)
        db.commit()

        d3_adapter = D3EdgeAdapter()
        lfm_adapter = LFMAdapter()

        mock_predict_return = {
            "model": "d3-edge",
            "answers": {
                "phishing_intent": {"type": "noul", "noul": 0.96},
                "brand_impersonation": {
                    "type": "choice",
                    "choice": "Microsoft",
                    "probabilities": {
                        "None": 0.10,
                        "PayPal": 0.05,
                        "Microsoft": 0.75,
                        "Apple": 0.04,
                        "Amazon": 0.03,
                        "Bank": 0.03,
                    },
                    "confidence": 0.78,
                },
                "urgency_score": {"type": "score", "score": 2.8},
            },
        }

        with patch.object(D3EdgeAdapter, "predict", return_value=mock_predict_return) as mock_pred:
            with patch.object(lfm_adapter, "analyze_url", new_callable=AsyncMock, return_value={"available": False, "signals": {}, "findings": []}):
                with patch("app.backend.services.orchestrator.asyncio.create_task", side_effect=lambda coro: coro.close()):
                    orchestrator = ScanOrchestrator(
                        decision_model=d3_adapter,
                        narrative_model=lfm_adapter,
                    )
                    completed = await orchestrator.execute_scan(db, scan.id)

        mock_pred.assert_called_once()
        response = ScanResponse.model_validate(completed.to_dict())
        assert response.status == "completed"
        assert response.score >= 80  # RiskEngine floor for laya_phishing_probability >= 0.88
        assert response.report_generated_by == "template"
    finally:
        db.close()


# =====================================================================
# LFMAdapter Tests (Part B)
# =====================================================================

@pytest.mark.asyncio
async def test_lfm_adapter_fallback_on_timeout():
    adapter = LFMAdapter()
    with patch("httpx.AsyncClient.post", side_effect=Exception("Connection refused")):
        result = await adapter.analyze_content("Urgent account suspended")
        assert result["available"] is False
        assert result["signals"] == {}
        assert result["findings"] == []


@pytest.mark.asyncio
async def test_lfm_adapter_enforces_200_token_cap_and_45s_timeout():
    adapter = LFMAdapter()
    assert adapter.timeout == 45.0
    assert adapter.max_tokens == 200

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "response": (
            '{"signals": [{"type": "Credential request", "severity": "high", '
            '"evidence": "verify your password"}], "confidence": 0.92, "notes": "Phishing"}'
        )
    }

    with patch("httpx.AsyncClient.post", new_callable=AsyncMock, return_value=mock_resp) as mock_post:
        res = await adapter.analyze_content("Please verify your password immediately.")
        assert res["available"] is True
        assert res["verdict"] == "likely_phishing"
        assert res["signals"]["lfm_is_phishing"] is True
        sent_json = mock_post.call_args.kwargs["json"]
        assert sent_json["options"]["num_predict"] == 200


@pytest.mark.asyncio
async def test_lfm_background_report_upgrade_and_template_fallback():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db = SessionLocal()

    sample_lfm_report = (
        "1. What was analyzed\n"
        "Input type: EMAIL\n"
        "Target inspected: Urgent Alert (security@paypa1.com)\n\n"
        "2. Verdict\n"
        "Verdict: Critical (Risk Score: 92/100)\n\n"
        "3. Key findings\n"
        "High Severity:\n"
        "- Lookalike domain paypa1.com impersonating PayPal.\n\n"
        "4. Why this verdict\n"
        "Domain spoofing combined with credential harvesting.\n\n"
        "5. What was checked\n"
        "- Deterministic Email Heuristics Engine\n"
        "- LFM2.5 Semantic Reasoner\n\n"
        "6. Recommendation\n"
        "Delete the email and do not click any links."
    )

    try:
        scan_id = generate_scan_id()
        scan_target = "Urgent Alert (security@paypa1.com)"
        scan = Scan(
            id=scan_id,
            input_type="email",
            target=scan_target,
            raw_input={"sender": "security@paypa1.com", "subject": "Urgent Alert", "body": "Verify now"},
            status="completed",
            risk_score=92,
            classification="Critical",
            report_text="1. What was analyzed\nTemplate baseline",
            report_generated_by="template",
        )
        db.add(scan)
        db.commit()
        db.close()

        lfm_adapter = LFMAdapter()
        orchestrator = ScanOrchestrator(
            decision_model=D3EdgeAdapter(available=False),
            narrative_model=lfm_adapter,
        )

        # 1. Mock LFMAdapter.analyze_content returning unavailable -> stays template
        with patch.object(
            LFMAdapter,
            "analyze_content",
            new_callable=AsyncMock,
            return_value={"available": False, "report_text": "", "generated_by": "template"},
        ):
            with patch("app.backend.core.database.SessionLocal", SessionLocal):
                await orchestrator._background_generate_report(
                    scan_id=scan_id,
                    input_type="EMAIL",
                    target=scan_target,
                    risk_score=92,
                    classification="Critical",
                    findings=[Finding(severity="high", title="Spoofed Domain", description="paypa1.com")],
                    meta={"providers_used": ["Deterministic Email Heuristics Engine"]},
                )
        with SessionLocal() as check_db:
            refreshed = check_db.query(Scan).filter(Scan.id == scan_id).first()
            assert refreshed.report_generated_by == "template"
            assert "1. What was analyzed" in refreshed.report_text

        # 2. Mock LFMAdapter.analyze_content returning LFM report -> upgrades to "lfm"
        with patch.object(
            LFMAdapter,
            "analyze_content",
            new_callable=AsyncMock,
            return_value={"available": True, "report_text": sample_lfm_report, "generated_by": "lfm"},
        ):
            with patch("app.backend.core.database.SessionLocal", SessionLocal):
                await orchestrator._background_generate_report(
                    scan_id=scan_id,
                    input_type="EMAIL",
                    target=scan_target,
                    risk_score=92,
                    classification="Critical",
                    findings=[Finding(severity="high", title="Spoofed Domain", description="paypa1.com")],
                    meta={"providers_used": ["Deterministic Email Heuristics Engine"]},
                )
        with SessionLocal() as check_db:
            refreshed = check_db.query(Scan).filter(Scan.id == scan_id).first()
            assert refreshed.report_generated_by == "lfm"
            assert "6. Recommendation" in refreshed.report_text
    finally:
        db.close()


def test_lfm_gguf_path_resolution_and_missing_warning(tmp_path, monkeypatch, caplog):
    import logging
    import app.backend.services.ai.lfm_adapter as lfm_mod
    from app.backend.core.config import settings

    caplog.set_level(logging.WARNING)

    # 1. Missing directory logs structured hf download warning without crashing
    missing_hf = tmp_path / "missing_hf"
    monkeypatch.setenv("HF_HOME", str(missing_hf))
    monkeypatch.delenv("HF_HUB_CACHE", raising=False)
    lfm_mod._lfm_weights_checked = False
    adapter_missing = LFMAdapter()
    assert adapter_missing.gguf_path is None
    assert any("hf download" in r.message for r in caplog.records)

    # 2. Existing GGUF under HF_HOME/hub is resolved cleanly
    snap_dir = missing_hf / "hub" / "models--unsloth--LFM2.5-8B-A1B-GGUF" / "snapshots" / "rev1"
    snap_dir.mkdir(parents=True)
    gguf_file = snap_dir / "LFM2.5-8B-A1B-UD-Q4_K_XL.gguf"
    gguf_file.write_bytes(b"GGUF")
    lfm_mod._lfm_weights_checked = False
    adapter_found = LFMAdapter()
    assert adapter_found.gguf_path == gguf_file
    assert settings.resolve_hf_hub_cache() == missing_hf / "hub"


@pytest.mark.asyncio
async def test_lfm_strips_think_tags_and_rejects_unclosed_think():
    adapter = LFMAdapter()
    unclosed_think = (
        "<think>\n1. What was analyzed\n2. Verdict\n6. Recommendation\n"
        "Still thinking about how to write this report within the word limit..."
    )
    with patch.object(
        LFMAdapter,
        "analyze_content",
        new_callable=AsyncMock,
        return_value={"available": True, "report_text": unclosed_think, "generated_by": "lfm"},
    ):
        res = await adapter.generate_narrative_report(
            input_type="URL",
            target="https://paypa1-verify-login.xyz/auth",
            risk_score=98,
            classification="Critical",
            findings=[Finding(severity="high", title="Lookalike", description="Spoofed PayPal")],
            providers_used=["Deterministic URL Heuristics Detector"],
        )
    assert res["generated_by"] == "template"
    assert "<think>" not in res["report_text"]


