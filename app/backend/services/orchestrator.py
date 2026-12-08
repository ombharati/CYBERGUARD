"""CYBERGUARD Scan Orchestration Service.

Coordinates:
Input Validation → Deterministic Detection → Decision Model (URL System 1) → Narrative/Reasoning Model (System 2)
→ Optional Threat Intel → Risk Engine → Database Persistence.
"""
import asyncio
import logging
from typing import Dict, Any, List, Optional
from sqlalchemy.orm import Session
from app.backend.models.scan import Scan, ScanFinding
from detection.url.detector import analyze_url, Finding
from detection.email.parser import parse_email, extract_urls_from_text
from detection.email.heuristics import analyze_email_heuristics
from app.backend.services.ai.base import DecisionModel, NarrativeModel
from app.backend.services.ai.factory import get_decision_model, get_narrative_model
from app.backend.services.ai.reporting import build_deterministic_report
from app.backend.services.external_intel import ExternalThreatIntelAdapter
from app.backend.services.risk_engine import RiskEngine

logger = logging.getLogger(__name__)


def _merge_decision_signals(target_signals: Dict[str, Any], new_signals: Dict[str, Any]) -> None:
    """Safely merge numeric and scalar signals across multiple extracted URLs."""
    for k, v in new_signals.items():
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            prev = target_signals.get(k, 0)
            target_signals[k] = max(prev, v) if isinstance(prev, (int, float)) else v
        elif k not in target_signals:
            target_signals[k] = v


class ScanOrchestrator:
    """Orchestrates end-to-end multi-engine cybersecurity analysis."""

    def __init__(
        self,
        decision_model: Optional[DecisionModel] = None,
        narrative_model: Optional[NarrativeModel] = None,
        threat_intel_adapter: Optional[ExternalThreatIntelAdapter] = None,
    ):
        self.decision_model = decision_model or get_decision_model()
        self.narrative_model = narrative_model or get_narrative_model()
        self.threat_intel = threat_intel_adapter or ExternalThreatIntelAdapter()

    async def execute_scan(self, db: Session, scan_id: str) -> Scan:
        """Execute a queued scan by ID and record all findings and risk results."""
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            raise ValueError(f"Scan ID {scan_id} not found in database.")

        scan.status = "processing"
        db.commit()

        try:
            input_type = scan.input_type.lower()
            raw_data = scan.raw_input
            logger.info("[orchestrator_start] Starting scan pipeline for %s (type: %s)", scan.id, input_type)

            if input_type == "url":
                assessment = await self._analyze_url_pipeline(str(raw_data))
            elif input_type == "email":
                assessment = await self._analyze_email_pipeline(raw_data)
            elif input_type == "logs":
                assessment = await self._analyze_logs_pipeline(str(raw_data))
            elif input_type in ("identity", "headers"):
                assessment = await self._analyze_identity_pipeline(str(raw_data))
            else:  # content / text
                assessment = await self._analyze_content_pipeline(str(raw_data))

            # Update scan with risk results
            scan.risk_score = assessment.score
            scan.classification = assessment.classification
            scan.summary = assessment.summary
            scan.explanation = assessment.explanation
            scan.signals = assessment.signals

            # Extract recommended actions from response rules and findings
            from app.backend.services.recommendation import get_recommended_actions
            top_signal = None
            for f in assessment.findings:
                if f.severity in ("high", "medium") and getattr(f, "signal_type", None):
                    top_signal = f.signal_type
                    break
            if not top_signal and assessment.findings:
                top_signal = getattr(assessment.findings[0], "signal_type", None)

            finding_actions: List[str] = []
            for f in assessment.findings:
                for act in getattr(f, "recommended_actions", []):
                    if act not in finding_actions:
                        finding_actions.append(act)

            scan.recommended_actions = get_recommended_actions(
                classification=assessment.classification or "Safe",
                top_signal_type=top_signal,
                input_type=scan.input_type,
                existing_finding_actions=finding_actions,
            )

            # Instant deterministic 7-section report baseline
            meta = getattr(assessment, "meta", {})
            scan.report_text = build_deterministic_report(
                input_type=scan.input_type,
                target=scan.target,
                risk_score=scan.risk_score or 0,
                classification=scan.classification or "Safe",
                findings=assessment.findings,
                providers_used=meta.get("providers_used", []),
                providers_not_used=meta.get("providers_not_used", []),
            )
            scan.report_generated_by = "template"
            scan.status = "completed"

            # Persist findings with weights and evidence
            db.query(ScanFinding).filter(ScanFinding.scan_id == scan.id).delete()
            for finding in assessment.findings:
                w = getattr(finding, "weight", 0)
                if not w:
                    w = 35 if finding.severity in ("high", "critical") else (20 if finding.severity == "medium" else 5)
                src = getattr(finding, "source", None) or "deterministic"
                ev = getattr(finding, "evidence", None) or scan.target
                sig = getattr(finding, "signal_type", None) or finding.category or "indicator"

                finding.weight = w
                finding.source = src
                finding.evidence = ev
                finding.signal_type = sig

                db_finding = ScanFinding(
                    scan_id=scan.id,
                    severity=finding.severity,
                    title=finding.title,
                    description=finding.description,
                    category=finding.category,
                    signal_type=sig,
                    weight=w,
                    evidence=ev,
                    source=src,
                    recommended_actions=getattr(finding, "recommended_actions", []),
                )
                db.add(db_finding)

            db.commit()
            db.refresh(scan)
            logger.info("[orchestrator_complete] Scan %s completed with score %s (%s) [Initial report: %s]", scan.id, scan.risk_score, scan.classification, scan.report_generated_by)

            # Trigger narrative report upgrade asynchronously in the background
            asyncio.create_task(
                self._background_generate_report(
                    scan_id=scan.id,
                    input_type=scan.input_type,
                    target=scan.target,
                    risk_score=scan.risk_score or 0,
                    classification=scan.classification or "Safe",
                    findings=assessment.findings,
                    meta=meta,
                )
            )

            return scan

        except Exception as exc:
            logger.error("[orchestrator_error] Scan %s failed during execution: %s", scan_id, exc, exc_info=True)
            scan.status = "failed"
            scan.error_message = str(exc)
            scan.retries += 1
            db.commit()
            db.refresh(scan)
            return scan

    async def _background_generate_report(
        self,
        scan_id: str,
        input_type: str,
        target: str,
        risk_score: int,
        classification: str,
        findings: List[Finding],
        meta: Dict[str, Any],
    ) -> None:
        """Asynchronously upgrades the scan report with a plain-English narrative without blocking scan finalization."""
        try:
            report_res = await self.narrative_model.generate_narrative_report(
                input_type=input_type,
                target=target,
                risk_score=risk_score,
                classification=classification,
                findings=findings,
                detector_signals=meta.get("detector_signals", {}),
                decision_signals=meta.get("decision_signals", {}),
                reasoner_signals=meta.get("reasoner_signals", {}),
                providers_used=meta.get("providers_used", []),
                providers_not_used=meta.get("providers_not_used", []),
            )
            report_text = report_res.get("report_text")
            generated_by = report_res.get("generated_by", "template")

            from app.backend.core.database import SessionLocal
            with SessionLocal() as db:
                db_scan = db.query(Scan).filter(Scan.id == scan_id).first()
                if db_scan and report_text:
                    db_scan.report_text = report_text
                    db_scan.report_generated_by = generated_by
                    db.commit()
                    logger.info("[orchestrator_narrative] Scan %s narrative report upgraded [generated_by: %s]", scan_id, generated_by)
        except Exception as exc:
            logger.warning("[orchestrator_narrative_error] Background narrative report generation for scan %s failed: %s", scan_id, exc)

    async def _analyze_url_pipeline(self, raw_url: str):
        """Pipeline for standalone URL analysis (Heuristics → System 1 Decision → System 2 Reasoner → Intel → Risk Engine)."""
        all_findings: List[Finding] = []

        # 1. Deterministic URL Analysis
        det_result = analyze_url(raw_url)
        all_findings.extend(det_result.findings)

        # 2. System 1 Neural Decision (URL only, CPU)
        decision_res = self.decision_model.analyze_url(det_result.normalized_url or raw_url)
        all_findings.extend(decision_res.get("findings", []))

        # 3. System 2 Deep Semantic Analysis (GPU)
        reasoner_res = await self.narrative_model.analyze_url(
            det_result.normalized_url or raw_url,
            deterministic_signals=det_result.signals,
            decision_signals=decision_res.get("signals", {}),
        )
        all_findings.extend(reasoner_res.get("findings", []))

        # 4. Optional External Threat Intel
        intel_res = await self.threat_intel.query_url_intel(det_result.normalized_url or raw_url)
        all_findings.extend(intel_res.get("findings", []))

        # Providers accounting for honest reporting
        providers_used = ["Deterministic URL Heuristics Detector"]
        providers_not_used = []

        if decision_res.get("available"):
            providers_used.append("Neural Decision Engine (CPU System 1)")
        else:
            providers_not_used.append("Neural Decision Engine (unavailable)")

        if reasoner_res.get("provider_status") in ("lfm_invalid", "invalid"):
            providers_not_used.append("Semantic Threat Reasoner (invalid/hallucinated)")
        elif reasoner_res.get("available"):
            providers_used.append("Semantic Threat Reasoner (GPU System 2)")
        else:
            providers_not_used.append("Semantic Threat Reasoner (unavailable)")

        if intel_res.get("enabled") and intel_res.get("providers_queried"):
            providers_used.extend(intel_res.get("providers_queried"))
        else:
            providers_not_used.append("External Threat Intel (VirusTotal / URLScan: disabled in local mode)")
        providers_not_used.append("WHOIS Domain Registration Records (not configured)")

        meta = {
            "detector_signals": det_result.signals,
            "decision_signals": decision_res.get("signals", {}),
            "reasoner_signals": reasoner_res.get("signals", {}),
            "providers_used": providers_used,
            "providers_not_used": providers_not_used,
        }

        # 5. Pure Risk Engine Scoring
        return RiskEngine.calculate_risk(
            "URL",
            det_result.normalized_url or raw_url,
            det_result.signals,
            decision_res.get("signals", {}),
            reasoner_res.get("signals", {}),
            intel_res.get("signals", {}),
            all_findings,
            reasoner_res.get("summary", ""),
            reasoner_res.get("reasoning", ""),
            reasoner_res.get("verdict", ""),
            reasoner_res.get("legitimate_explanations", []),
            reasoner_res.get("what_would_change_my_mind", ""),
            meta,
        )

    async def _analyze_email_pipeline(self, raw_email_input: Any):
        """Pipeline for email analysis (Heuristics → URLs/Decision → Reasoner → Risk Engine)."""
        all_findings: List[Finding] = []

        # 1. Parse Email
        parsed = parse_email(raw_email_input)
        if not parsed.is_valid:
            all_findings.append(Finding(
                severity="low",
                title="Malformed Email Format",
                description=parsed.error_message or "Email content could not be cleanly parsed.",
                category="parser"
            ))

        # 2. Deterministic Email Heuristics
        heuristics = analyze_email_heuristics(parsed)
        all_findings.extend(heuristics["findings"])
        email_detector_signals = dict(heuristics["signals"])

        # 3. URL Extraction & Deterministic URL Analysis & System 1 URL Decision Analysis
        # Deterministic URL analyzer runs BEFORE System 1 on any extracted URLs
        decision_combined_signals: Dict[str, Any] = {}
        decision_ran = False
        top_urls = parsed.extracted_urls[:3]  # Resource conscious: inspect top extracted URLs
        for url in top_urls:
            # Deterministic URL analyzer runs first
            url_det = analyze_url(url)
            all_findings.extend(url_det.findings)
            for sig_key, sig_val in url_det.signals.items():
                if isinstance(sig_val, bool):
                    email_detector_signals[sig_key] = email_detector_signals.get(sig_key, False) or sig_val
                elif isinstance(sig_val, (int, float)):
                    email_detector_signals[sig_key] = max(email_detector_signals.get(sig_key, 0), sig_val)
                elif isinstance(sig_val, list):
                    existing_list = email_detector_signals.get(sig_key, [])
                    email_detector_signals[sig_key] = list(set(existing_list + sig_val))
                elif sig_key not in email_detector_signals:
                    email_detector_signals[sig_key] = sig_val

            # System 1 URL-only scan (runs after deterministic URL analysis)
            decision_res = self.decision_model.analyze_url(url)
            if decision_res.get("available"):
                decision_ran = True
            all_findings.extend(decision_res.get("findings", []))
            _merge_decision_signals(decision_combined_signals, decision_res.get("signals", {}))

        # 4. System 2 Semantic Analysis
        # Receives relevant email content and structured URL/Decision indicators
        context_hints = {
            "sender": parsed.sender,
            "sender_name": parsed.sender_name,
            "subject": parsed.subject,
            "heuristic_signals": email_detector_signals,
            "url_signals": decision_combined_signals,
        }
        content_for_reasoner = f"From: {parsed.sender}\nSubject: {parsed.subject}\n\n{parsed.plain_body}"
        reasoner_res = await self.narrative_model.analyze_content(content_for_reasoner, context_hints=context_hints)
        all_findings.extend(reasoner_res.get("findings", []))

        # Providers accounting for honest reporting
        providers_used = ["Email Format & Header Parser", "Deterministic Email Heuristics Engine"]
        providers_not_used = []
        if top_urls:
            providers_used.append("Deterministic URL Heuristics Detector")
            if decision_ran:
                providers_used.append("Neural URL Decision Engine (CPU System 1)")
            else:
                providers_not_used.append("Neural URL Decision Engine (unavailable)")
        if reasoner_res.get("available"):
            providers_used.append("Semantic Content Reasoner (GPU System 2)")
        else:
            providers_not_used.append("Semantic Content Reasoner (unavailable)")
        providers_not_used.append("External Threat Intel (VirusTotal / URLScan: disabled in local mode)")
        providers_not_used.append("Live DNS MX/SPF/DKIM Records (not configured)")

        meta = {
            "detector_signals": email_detector_signals,
            "decision_signals": decision_combined_signals,
            "reasoner_signals": reasoner_res.get("signals", {}),
            "providers_used": providers_used,
            "providers_not_used": providers_not_used,
        }

        # 5. Risk Engine
        target_display = f"{parsed.subject or 'Email'} ({parsed.sender or 'Unknown'})"
        return RiskEngine.calculate_risk(
            "Email",
            target_display,
            email_detector_signals,
            decision_combined_signals,
            reasoner_res.get("signals", {}),
            {},
            all_findings,
            reasoner_res.get("summary", ""),
            reasoner_res.get("reasoning", ""),
            reasoner_res.get("verdict", ""),
            reasoner_res.get("legitimate_explanations", []),
            reasoner_res.get("what_would_change_my_mind", ""),
            meta,
        )

    async def _analyze_content_pipeline(self, raw_text: str):
        """Pipeline for raw text / snippet content analysis."""
        all_findings: List[Finding] = []

        # 1. Check for any embedded URLs or direct URL target in text
        extracted_urls = extract_urls_from_text(raw_text)[:3]
        if not extracted_urls:
            trimmed = raw_text.strip()
            if trimmed and not any(c.isspace() for c in trimmed) and "." in trimmed:
                extracted_urls = [trimmed if (trimmed.startswith("http://") or trimmed.startswith("https://")) else f"http://{trimmed}"]

        decision_combined_signals: Dict[str, Any] = {}
        decision_ran = False
        content_url_signals: Dict[str, Any] = {}
        for url in extracted_urls:
            # Deterministic URL analyzer runs BEFORE System 1
            url_det = analyze_url(url)
            all_findings.extend(url_det.findings)
            for sig_key, sig_val in url_det.signals.items():
                if isinstance(sig_val, bool):
                    content_url_signals[sig_key] = content_url_signals.get(sig_key, False) or sig_val
                elif isinstance(sig_val, (int, float)):
                    content_url_signals[sig_key] = max(content_url_signals.get(sig_key, 0), sig_val)
                elif isinstance(sig_val, list):
                    existing_list = content_url_signals.get(sig_key, [])
                    content_url_signals[sig_key] = list(set(existing_list + sig_val))
                elif sig_key not in content_url_signals:
                    content_url_signals[sig_key] = sig_val

            # System 1 URL-only scan (runs after deterministic URL analysis)
            decision_res = self.decision_model.analyze_url(url)
            if decision_res.get("available"):
                decision_ran = True
            all_findings.extend(decision_res.get("findings", []))
            _merge_decision_signals(decision_combined_signals, decision_res.get("signals", {}))

        # 2. System 2 Semantic Analysis
        reasoner_res = await self.narrative_model.analyze_content(raw_text, context_hints={"urls": extracted_urls})
        all_findings.extend(reasoner_res.get("findings", []))

        # 3. Simple text indicators merged with deterministic URL signals
        lower = raw_text.lower()
        signals = {
            "has_urls": bool(extracted_urls),
            "content_length": len(raw_text),
            "urgent_keywords": any(k in lower for k in ("urgent", "immediately", "account suspended")),
            "credential_keywords": any(k in lower for k in ("password", "credential", "verify login")),
            **content_url_signals,
        }
        if signals["urgent_keywords"]:
            all_findings.append(Finding(
                severity="low",
                title="Urgency Indicators",
                description="The text content communicates pressure or tight deadlines.",
                category="content",
                signal_type="urgency",
                weight=10,
                evidence="Urgent language detected",
                source="deterministic",
            ))
        if signals["credential_keywords"]:
            all_findings.append(Finding(
                severity="medium",
                title="Credential References",
                description="The text mentions authentication credentials, account passwords, or login access.",
                category="content",
                signal_type="credentials",
                weight=20,
                evidence="Credential references detected",
                source="deterministic",
            ))

        # Providers accounting for honest reporting
        providers_used = ["Deterministic Content & Keyword Detector"]
        providers_not_used = []
        if extracted_urls:
            providers_used.insert(0, "Deterministic URL Heuristics Detector")
            if decision_ran:
                providers_used.append("Neural URL Decision Engine (CPU System 1)")
            else:
                providers_not_used.append("Neural URL Decision Engine (unavailable)")
        if reasoner_res.get("available"):
            providers_used.append("Semantic Content Reasoner (GPU System 2)")
        else:
            providers_not_used.append("Semantic Content Reasoner (unavailable)")
        providers_not_used.append("External Threat Intel (not applicable to raw text)")

        meta = {
            "detector_signals": signals,
            "decision_signals": decision_combined_signals,
            "reasoner_signals": reasoner_res.get("signals", {}),
            "providers_used": providers_used,
            "providers_not_used": providers_not_used,
        }

        # 4. Risk Engine
        target_display = (raw_text.strip()[:60] + "...") if len(raw_text) > 60 else raw_text.strip()
        return RiskEngine.calculate_risk(
            "Content",
            target_display,
            signals,
            decision_combined_signals,
            reasoner_res.get("signals", {}),
            {},
            all_findings,
            reasoner_res.get("summary", ""),
            reasoner_res.get("reasoning", ""),
            reasoner_res.get("verdict", ""),
            reasoner_res.get("legitimate_explanations", []),
            reasoner_res.get("what_would_change_my_mind", ""),
            meta,
        )

    async def _analyze_logs_pipeline(self, raw_logs: str):
        """Pipeline for raw authentication & system log analysis."""
        from detection.logs.detector import analyze_logs

        det_result = analyze_logs(raw_logs)
        all_findings: List[Finding] = list(det_result.findings)

        providers_used = ["Deterministic Auth & Syslog Analyzer"]
        providers_not_used = [
            "Neural Decision Engine (URL/Email only)",
            "External Threat Intel (VirusTotal/URLScan: not applicable to system logs)",
            "Semantic Reasoner (GPU: bypassed for deterministic log stream)"
        ]

        meta = {
            "detector_signals": det_result.signals,
            "providers_used": providers_used,
            "providers_not_used": providers_not_used,
        }

        total_lines = det_result.signals.get("total_lines_analyzed", 0)
        target_display = f"Log Stream ({total_lines} lines)"

        return RiskEngine.calculate_risk(
            "Logs",
            target_display,
            det_result.signals,
            {},
            {},
            {},
            all_findings,
            meta=meta,
        )

    async def _analyze_identity_pipeline(self, raw_headers: str):
        """Pipeline for raw email headers & identity impersonation analysis."""
        from detection.identity.detector import analyze_identity_headers

        det_result = analyze_identity_headers(raw_headers)
        all_findings: List[Finding] = list(det_result.findings)

        providers_used = ["Deterministic Header & Identity Impersonation Analyzer"]
        providers_not_used = [
            "Neural Decision Engine (URL/Email body only)",
            "External Threat Intel (VirusTotal/URLScan: disabled in local mode)",
            "Live WHOIS Server Query (local baseline mode)",
        ]

        meta = {
            "detector_signals": det_result.signals,
            "impersonation_confidence": det_result.impersonation_confidence,
            "providers_used": providers_used,
            "providers_not_used": providers_not_used,
        }

        sender_label = det_result.sender_address or det_result.sender_domain or "Unknown Sender"
        target_display = f"Identity Header ({sender_label})"

        return RiskEngine.calculate_risk(
            "Identity",
            target_display,
            det_result.signals,
            {},
            {},
            {},
            all_findings,
            meta=meta,
        )
