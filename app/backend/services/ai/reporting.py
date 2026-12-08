"""Narrative Report Prompts, Sanitization, Validation, and Deterministic Fallback Logic."""
import re
from typing import List
from detection.url.detector import Finding

REPORT_SYSTEM_PROMPT = (
    "You are a Senior Cybersecurity Analyst writing a clear, one-page executive security report for an end user.\n"
    "Write in plain, factual, and calm English. Avoid alarmism, jargon, and marketing language.\n"
    "Do NOT use emoji.\n"
    "Do NOT use markdown headers (#) or markdown bold (**). Output plain text only.\n"
    "Do NOT output JSON or code fences. Output plain text report only.\n\n"
    "Your report must contain exactly the following six numbered section headings in this exact order:\n\n"
    "1. What was analyzed\n"
    "2. Verdict\n"
    "3. Key findings\n"
    "4. Why this verdict\n"
    "5. What was checked\n"
    "6. Recommendation\n\n"
    "Section rules:\n"
    "- 1. What was analyzed: State the input type and a short factual description of the target. Do not invent details or include secrets.\n"
    "- 2. Verdict: State the classification and score in exactly one line (e.g., 'Verdict: High Risk (Risk Score: 98/100)'). Do not repeat the score anywhere else in the report.\n"
    "- 3. Key findings: Group findings by severity (High, Medium, Low). Explain each key finding in 1-2 plain sentences. If no findings were detected, state that.\n"
    "- 4. Why this verdict: Short reasoning, referencing the strongest signals observed.\n"
    "- 5. What was checked: List the detectors and intelligence providers that actually ran.\n"
    "- 6. Recommendation: One or two calm sentences advising what the user should do.\n\n"
    "Keep the total length concise (under 180 words) so all six sections complete cleanly. Plain text with section labels only."
)


def clean_report_text(raw_text: str) -> str:
    """Strip thinking blocks, markdown code blocks, headers, bold/italics, and emojis from report text."""
    text = raw_text.strip()
    # Strip complete <think>...</think> reasoning blocks, and truncate unclosed <think> blocks
    text = re.sub(r"<think>[\s\S]*?</think>", "", text, flags=re.IGNORECASE)
    text = re.sub(r"<think>[\s\S]*$", "", text, flags=re.IGNORECASE).strip()

    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].startswith("```"):
            lines = lines[:-1]
        text = "\n".join(lines).strip()

    # Strip markdown bold and italics
    text = text.replace("**", "").replace("*", "")

    # Strip markdown header hashes at start of lines
    clean_lines = []
    for line in text.splitlines():
        clean_lines.append(re.sub(r"^#+\s*", "", line))
    text = "\n".join(clean_lines).strip()

    # Strip unicode emojis
    emoji_pattern = re.compile(
        "[\U00010000-\U0010ffff\u2600-\u26ff\u2700-\u27bf]",
        flags=re.UNICODE,
    )
    text = emoji_pattern.sub("", text)
    return text.strip()


def is_valid_report(text: str) -> bool:
    """Check if report has required sections and falls within bounded word count."""
    words = text.split()
    if len(words) < 20 or len(words) > 700:
        return False
    lower = text.lower()
    has_sec1 = "what was analyzed" in lower or "1. what" in lower
    has_sec2 = "verdict" in lower or "2. verdict" in lower
    has_rec = "recommendation" in lower or "6. recommendation" in lower or "7. recommendation" in lower
    return has_sec1 and has_sec2 and has_rec


def build_deterministic_report(
    input_type: str,
    target: str,
    risk_score: int,
    classification: str,
    findings: List[Finding],
    providers_used: List[str],
    providers_not_used: List[str],
) -> str:
    """Generate a structured, deterministic one-page plain text report when AI is unavailable."""
    # 1. What was analyzed
    clean_target = target.strip()[:180]
    sec1 = (
        "1. What was analyzed\n"
        f"Input type: {input_type.upper()}\n"
        f"Target inspected: {clean_target}"
    )

    # 2. Verdict
    sec2 = f"2. Verdict\nVerdict: {classification} (Risk Score: {risk_score}/100)"

    # 3. Key findings
    high_f = [f for f in findings if f.severity.lower() == "high"]
    med_f = [f for f in findings if f.severity.lower() == "medium"]
    low_f = [f for f in findings if f.severity.lower() == "low"]

    finding_parts = []
    if high_f:
        finding_parts.append("High Severity:")
        for f in high_f[:4]:
            finding_parts.append(f"- {f.title}: {f.description}")
    if med_f:
        finding_parts.append("Medium Severity:")
        for f in med_f[:4]:
            finding_parts.append(f"- {f.title}: {f.description}")
    if low_f:
        finding_parts.append("Low Severity:")
        for f in low_f[:3]:
            finding_parts.append(f"- {f.title}: {f.description}")
    if not finding_parts:
        finding_parts.append("No suspicious indicators or anomalies detected during analysis.")
    sec3 = "3. Key findings\n" + "\n".join(finding_parts)

    # 4. Why this verdict
    if classification in ("Critical", "High", "High Risk"):
        reasons = [f.title for f in high_f[:3]]
        reason_str = ", ".join(reasons) if reasons else "multiple high-risk indicators were detected"
        sec4 = (
            "4. Why this verdict\n"
            f"This verdict was reached because critical threat indicators were identified: {reason_str}. "
            "These signals deviate substantially from verified safe behavior and strongly indicate active deception or credential harvesting."
        )
    elif classification in ("Medium", "Suspicious"):
        reasons = [f.title for f in med_f[:3]]
        reason_str = ", ".join(reasons) if reasons else "anomalous or unusual patterns were detected"
        sec4 = (
            "4. Why this verdict\n"
            f"This verdict reflects elevated caution due to anomalous patterns: {reason_str}. "
            "While not definitively confirmed malicious, these indicators warrant independent verification."
        )
    else:
        sec4 = (
            "4. Why this verdict\n"
            "This verdict was reached because no significant risk indicators, deceptive lookalike domains, "
            "or unauthorized credential harvesting paths were observed. The target matches standard expected patterns."
        )

    # 5. What was checked
    checked = [f"- {p}" for p in providers_used] if providers_used else ["- Deterministic heuristics engine"]
    sec5 = "5. What was checked\n" + "\n".join(checked)

    # 6. Recommendation
    if classification in ("Critical", "High", "High Risk"):
        rec = "Do not open, click, or enter any credentials or sensitive information into this target. Treat it as hostile and delete or report it to your security team."
    elif classification in ("Medium", "Suspicious"):
        rec = "Exercise caution before taking action or submitting credentials. Verify the sender or domain authenticity through an independent, trusted channel."
    else:
        rec = "The target appears safe for standard use based on local analysis. Standard cybersecurity vigilance is still recommended."
    sec6 = f"6. Recommendation\n{rec}"

    return f"{sec1}\n\n{sec2}\n\n{sec3}\n\n{sec4}\n\n{sec5}\n\n{sec6}"
