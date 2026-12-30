"""Deterministic verdict computation and evidence-gated summary rendering.

The verdict comes strictly from code (hard pre-gates + mechanically verified
findings), never from a model opinion:
- any failed pre-gate            -> "Request changes."
- any verified Critical or High  -> "Request changes."
- only Medium/Low/Info or
  unverified findings            -> "Approved with nits."
- no findings                    -> "Approved."
"""
from __future__ import annotations

import collections
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .evidence import BLOCKING_SEVERITIES, VerifiedFinding
from .gates import GateResult

VERDICT_REQUEST_CHANGES = "Request changes."
VERDICT_APPROVED_WITH_NITS = "Approved with nits."
VERDICT_APPROVED = "Approved."


@dataclass
class VerdictResult:
    verdict: str
    reason: str
    failed_gates: list[str]
    skipped_gates: list[str]
    passed_gates: list[str]
    counts_by_original_severity: dict[str, int]
    verified_blocking_count: int
    unverified_downgraded_count: int
    non_blocking_count: int
    total_findings: int
    advisory_model_verdict: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def extract_model_verdict(summary_text: str) -> str | None:
    """Extract the model-proposed verdict line from a manager summary.md."""
    m = re.search(r"(?ms)^##\s+Verdict\s*\n+(.*?)(?=^##\s+|\Z)", summary_text)
    if not m:
        return None
    for line in m.group(1).splitlines():
        s = line.strip().strip('"')
        if s:
            return s
    return None


def compute_verdict(
    gates: list[GateResult],
    findings: list[VerifiedFinding],
    advisory_model_verdict: str | None = None,
) -> VerdictResult:
    """Deterministically compute the review verdict from gates + verified findings."""
    failed_gates = [g.name for g in gates if g.status == "fail"]
    skipped_gates = [g.name for g in gates if g.status == "skipped"]
    passed_gates = [g.name for g in gates if g.status == "pass"]

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        if f.original_severity in sev_counts:
            sev_counts[f.original_severity] += 1

    verified_blocking = [
        f for f in findings
        if f.verified and f.original_severity in BLOCKING_SEVERITIES
    ]
    unverified_downgraded = [
        f for f in findings
        if f.verification_status == "unverified"
    ]
    non_blocking = [
        f for f in findings
        if f.original_severity not in BLOCKING_SEVERITIES
    ]

    if failed_gates:
        verdict = VERDICT_REQUEST_CHANGES
        reason = f"Hard pre-gate(s) failed: {", ".join(failed_gates)}."
    elif verified_blocking:
        verdict = VERDICT_REQUEST_CHANGES
        reason = (
            f"{len(verified_blocking)} verified critical/high finding(s) "
            f"with reproducible evidence."
        )
    elif findings:
        verdict = VERDICT_APPROVED_WITH_NITS
        parts = []
        if non_blocking:
            parts.append(f"{len(non_blocking)} medium/low/info finding(s)")
        if unverified_downgraded:
            parts.append(
                f"{len(unverified_downgraded)} critical/high finding(s) downgraded to unverified"
            )
        reason = (
            "All applicable pre-gates passed; no verified critical/high findings ("
            + "; ".join(parts)
            + ")."
        )
    else:
        verdict = VERDICT_APPROVED
        reason = "All applicable pre-gates passed and no findings were reported."

    return VerdictResult(
        verdict=verdict,
        reason=reason,
        failed_gates=failed_gates,
        skipped_gates=skipped_gates,
        passed_gates=passed_gates,
        counts_by_original_severity=sev_counts,
        verified_blocking_count=len(verified_blocking),
        unverified_downgraded_count=len(unverified_downgraded),
        non_blocking_count=len(non_blocking),
        total_findings=len(findings),
        advisory_model_verdict=advisory_model_verdict,
    )


def render_evidence_sections(
    verdict_result: VerdictResult,
    gates: list[GateResult],
    findings: list[VerifiedFinding],
) -> str:
    """Render deterministic Evidence Gates and Findings Verification Markdown."""
    lines: list[str] = []
    lines.append("## Evidence Gates")
    lines.append("")
    lines.append("| Gate | Status | Duration | Command | Details | Log |")
    lines.append("|------|--------|----------|---------|---------|-----|")
    for g in gates:
        cmd_disp = f"`{g.command[:80]}`" if g.command else "_(none)_"
        dur_disp = f"{g.duration_secs:.2f}s"
        summary_disp = g.summary.replace("|", "\\|")
        log_disp = f"`{g.log_path}`" if g.log_path else "_(none)_"
        lines.append(
            f"| `{g.name}` | **{g.status.upper()}** | {dur_disp} | {cmd_disp} | {summary_disp} | {log_disp} |"
        )
    lines.append("")

    lines.append("## Findings Verification")
    lines.append("")
    c = verdict_result.counts_by_original_severity
    lines.append(
        f"- **Model-reported counts:** "
        f"critical={c["critical"]}, high={c["high"]}, medium={c["medium"]}, "
        f"low={c["low"]}, info={c["info"]} (total={verdict_result.total_findings})"
    )
    lines.append(
        f"- **Verified blocking (critical/high):** {verdict_result.verified_blocking_count}"
    )
    lines.append(
        f"- **Downgraded to unverified (critical/high without verified trigger):** "
        f"{verdict_result.unverified_downgraded_count}"
    )
    lines.append(
        f"- **Non-blocking (medium/low/info):** {verdict_result.non_blocking_count}"
    )
    if verdict_result.advisory_model_verdict:
        lines.append(
            f"- **Advisory model verdict (non-binding):** `{verdict_result.advisory_model_verdict}`"
        )
    lines.append("")

    verified_blocking = [
        f for f in findings if f.verified and f.original_severity in BLOCKING_SEVERITIES
    ]
    if verified_blocking:
        lines.append("### Verified Blocking Findings")
        lines.append("")
        for f in verified_blocking:
            loc = f"{f.file}:{f.line}" if f.line else f.file
            lines.append(
                f"- **[VERIFIED {f.original_severity.upper()}]** ({f.perspective}) "
                f"`{loc}` — {f.title} (_verified: {f.verification_reason}_)"
            )
        lines.append("")

    unverified = [f for f in findings if f.verification_status == "unverified"]
    if unverified:
        lines.append("### Unverified Findings (Downgraded)")
        lines.append("")
        for f in unverified:
            loc = f"{f.file}:{f.line}" if f.line else (f.file or "unknown")
            lines.append(
                f"- **[UNVERIFIED — model rated {f.original_severity.upper()}]** "
                f"({f.perspective}) `{loc}` — {f.title} (_reason: {f.verification_reason}_)"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def rewrite_summary_with_evidence(
    summary_text: str,
    verdict_result: VerdictResult,
    gates: list[GateResult],
    findings: list[VerifiedFinding],
) -> str:
    """Replace ## Verdict with the deterministic code verdict and append evidence tables."""
    verdict_block = (
        "## Verdict\n"
        f"{verdict_result.verdict}\n\n"
        f"_Deterministic gate verdict: {verdict_result.reason}_\n"
    )
    if verdict_result.advisory_model_verdict:
        verdict_block += (
            f"_Advisory model verdict (non-binding): {verdict_result.advisory_model_verdict}_\n"
        )

    pattern = re.compile(r"(?ms)^##\s+Verdict\s*\n.*?(?=^##\s+|\Z)")
    if pattern.search(summary_text):
        updated = pattern.sub(verdict_block + "\n", summary_text, count=1)
    else:
        updated = verdict_block + "\n" + summary_text

    evidence_md = render_evidence_sections(verdict_result, gates, findings)
    return updated.rstrip() + "\n\n" + evidence_md


def write_evidence_report(
    out_dir: Path,
    verdict_result: VerdictResult,
    gates: list[GateResult],
    findings: list[VerifiedFinding],
) -> Path:
    """Write machine-readable evidence_report.json under out_dir."""
    payload = {
        "verdict": verdict_result.to_dict(),
        "gates": [g.to_dict() for g in gates],
        "findings": [f.to_dict() for f in findings],
    }
    report_path = out_dir / "evidence_report.json"
    report_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return report_path
