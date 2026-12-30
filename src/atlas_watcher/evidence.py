"""Structured finding parser and mechanical trigger verifier for atlas-watcher."""
from __future__ import annotations

import re
import shlex
import subprocess
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

from .gates import GateResult

BLOCKING_SEVERITIES = frozenset({"critical", "high"})
KNOWN_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
VALID_TRIGGER_TYPES = frozenset({"test", "sanitizer", "crash", "repro", "command"})

_NON_CONCRETE_RE = re.compile(
    r"^(none|n/?a|null|nil|unknown|tbd|manual(?:\s+inspection)?|static(?:\s+analysis|\s+inspection)?|"
    r"code\s+review|theoretical|not\s+(?:executed|run|applicable|available|verified)|see\s+above)\.?$",
    re.IGNORECASE,
)

_SANITIZER_SIG_RE = re.compile(
    r"(AddressSanitizer|UndefinedBehaviorSanitizer|LeakSanitizer|ThreadSanitizer|"
    r"MemorySanitizer|runtime error:|SUMMARY:\s+\w*Sanitizer|SIGSEGV|SIGABRT|"
    r"Segmentation fault|Assertion\s+`[^`]+`\s+failed)",
    re.IGNORECASE,
)

_ALLOWED_TEST_PREFIXES = (
    "pytest", "python -m pytest", "python3 -m pytest",
    "python -m unittest", "python3 -m unittest",
    "ctest", "go test", "cargo test", "npm test", "bash -n",
)


@dataclass
class ParsedFinding:
    perspective: str
    title: str
    file: str
    line: int | None
    original_severity: str
    issue: str = ""
    suggested_fix: str = ""
    trigger_type: str = ""
    trigger_code: str = ""
    trigger_reproducer: str = ""
    raw_block: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VerifiedFinding:
    perspective: str
    title: str
    file: str
    line: int | None
    original_severity: str
    effective_severity: str
    verified: bool
    verification_status: Literal["verified", "unverified", "not_required"]
    verification_reason: str
    issue: str = ""
    suggested_fix: str = ""
    trigger_type: str = ""
    trigger_code: str = ""
    trigger_reproducer: str = ""
    checks: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _parse_file_line(raw: str) -> tuple[str, int | None]:
    """Extract (file_path, line_number) from a **File:** field value."""
    s = raw.strip().strip("`").strip()
    if not s:
        return "", None
    # Take first comma-separated entry if multiple are listed
    first = s.split(",")[0].strip().strip("`").strip()
    # Match path:123 or path:123-130
    m = re.match(r"^([^:\s]+):(\d+)(?:\s*[-–]\s*\d+)?", first)
    if m:
        return m.group(1).strip(), int(m.group(2))
    # Match path (line 123)
    m = re.match(r"^([^\s(]+)\s*\(lines?\s*(\d+)", first, re.IGNORECASE)
    if m:
        return m.group(1).strip(), int(m.group(2))
    # Bare path without line number
    tok = first.split()[0].strip("`")
    return tok, None


def _extract_field(block: str, labels: tuple[str, ...]) -> str:
    """Extract value following **Label:** up to the next **Field:** or heading."""
    pat = "|".join(re.escape(lbl) for lbl in labels)
    m = re.search(
        rf"(?im)^\s*(?:[-*]\s*)?\*\*(?:{pat}):\*\*\s*(.*?)(?=^\s*(?:[-*]\s*)?\*\*[A-Za-z][A-Za-z0-9 _/-]*:\*\*|^###\s|\Z)",
        block,
        re.DOTALL,
    )
    if not m:
        return ""
    return m.group(1).strip()


_FENCED_BLOCK_RE = re.compile(r"```[^\n]*\n(.*?)```", re.DOTALL)


def _extract_fenced_blocks(text: str) -> list[str]:
    """Return non-empty inner contents of all Markdown fenced code blocks in text."""
    return [m.group(1).strip() for m in _FENCED_BLOCK_RE.finditer(text) if m.group(1).strip()]


def _strip_code_fences(text: str) -> str:
    t = text.strip()
    blocks = _extract_fenced_blocks(t)
    if blocks:
        return blocks[0]
    if t.startswith("```"):
        lines = t.splitlines()
        if len(lines) >= 2 and lines[-1].strip().startswith("```"):
            return "\n".join(lines[1:-1]).strip()
    return t.strip("`").strip()


def parse_perspective_markdown(perspective: str, text: str) -> list[ParsedFinding]:
    """Parse structured findings from a single perspective Markdown report."""
    stripped = re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL).strip()
    if not stripped or stripped.upper() == "NO_FINDINGS":
        return []

    # Split into ### heading sections
    parts = re.split(r"(?m)^###\s+", text)
    findings: list[ParsedFinding] = []
    for chunk in parts[1:]:
        lines = chunk.splitlines()
        if not lines:
            continue
        title = lines[0].strip()
        body = "\n".join(lines[1:])
        sev_raw = _extract_field(body, ("Severity",)).lower()
        sev_match = re.search(r"\b(critical|high|medium|low|info)\b", sev_raw)
        if not sev_match:
            continue
        severity = sev_match.group(1)

        file_raw = _extract_field(body, ("File", "Location", "Path"))
        file_path, line_num = _parse_file_line(file_raw)
        issue = _extract_field(body, ("Issue", "Description", "Finding"))
        suggested_fix = _extract_field(body, ("Suggested fix", "Fix", "Remediation"))

        trig_type_raw = _extract_field(body, ("Trigger type", "Trigger")).lower()
        tt_match = re.search(r"\b(test|sanitizer|crash|repro|command)\b", trig_type_raw)
        trigger_type = tt_match.group(1) if tt_match else ""

        trigger_code = _strip_code_fences(_extract_field(body, ("Code", "Quote", "Snippet")))
        trigger_repro = _strip_code_fences(
            _extract_field(body, ("Reproducer", "Trigger command", "Command", "Input"))
        )
        # Also allow inline trigger block under **Trigger:** if separate fields were omitted
        if not trigger_repro and trig_type_raw and not _NON_CONCRETE_RE.match(trig_type_raw):
            # If Trigger had more than just the type word, treat remainder as reproducer
            remainder = re.sub(r"^(?:test|sanitizer|crash|repro|command)\s*[:\-–]?\s*", "", trig_type_raw).strip()
            if remainder:
                trigger_repro = _strip_code_fences(remainder)

        findings.append(ParsedFinding(
            perspective=perspective,
            title=title,
            file=file_path,
            line=line_num,
            original_severity=severity,
            issue=issue,
            suggested_fix=suggested_fix,
            trigger_type=trigger_type,
            trigger_code=trigger_code,
            trigger_reproducer=trigger_repro,
            raw_block="### " + chunk.strip(),
        ))
    return findings


def parse_perspectives_dir(perspectives_dir: Path) -> list[ParsedFinding]:
    """Parse all non-hidden *.md perspective reports under perspectives_dir."""
    if not perspectives_dir.is_dir():
        return []
    all_findings: list[ParsedFinding] = []
    for md in sorted(perspectives_dir.glob("*.md")):
        if md.name.startswith("."):
            continue
        text = md.read_text(encoding="utf-8", errors="replace")
        all_findings.extend(parse_perspective_markdown(md.stem, text))
    return all_findings


def _norm_ws(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def _check_file_line_and_code(
    repo_dir: Path,
    rel_file: str,
    line_num: int | None,
    code_quote: str,
) -> tuple[dict[str, Any], str | None]:
    """Check that file exists in repo_dir, line is in range, and code quote matches."""
    checks: dict[str, Any] = {
        "file_exists": False,
        "line_in_range": False,
        "code_matches": None,
    }
    if not rel_file:
        return checks, "missing cited file path"
    root = repo_dir.resolve()
    try:
        candidate = (root / rel_file.lstrip("/")).resolve()
        candidate.relative_to(root)
    except (ValueError, OSError):
        return checks, f"cited file {rel_file!r} escapes repository root"
    if not candidate.is_file():
        return checks, f"cited file {rel_file!r} does not exist in patched tree"
    checks["file_exists"] = True

    lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
    if line_num is None or line_num < 1 or line_num > len(lines):
        return checks, f"cited line {line_num} is out of range for {rel_file!r} (1..{len(lines)})"
    checks["line_in_range"] = True

    if code_quote:
        # Handle both single snippets and multi-fence quotes (e.g. crash site + caller).
        candidates = _extract_fenced_blocks(code_quote) or [code_quote]
        matched = False
        for cand in candidates:
            needle = _norm_ws(cand)
            if not needle:
                continue
            q_lines = max(1, len(cand.splitlines()))
            pad = max(6, q_lines + 4)
            start = max(0, line_num - pad)
            end = min(len(lines), line_num + pad)
            window = _norm_ws(" ".join(lines[start:end]))
            if needle in window:
                matched = True
                break
        if matched:
            checks["code_matches"] = True
        else:
            checks["code_matches"] = False
            return checks, f"cited code quote does not match source near {rel_file}:{line_num}"
    return checks, None


def _read_gate_log(gate: GateResult) -> str:
    try:
        p = Path(gate.log_path)
        if p.is_file():
            return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        pass
    return ""


def _run_bounded(cmd: str, cwd: Path, timeout_secs: int = 60) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["bash", "-lc", cmd],
            cwd=str(cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=timeout_secs,
            check=False,
        )
        return proc.returncode, proc.stdout or ""
    except subprocess.TimeoutExpired:
        return 124, "timed out"
    except OSError as exc:
        return 127, repr(exc)


def verify_finding(
    finding: ParsedFinding,
    repo_dir: Path,
    gates: list[GateResult],
    allow_repro_exec: bool = False,
) -> VerifiedFinding:
    """Mechanically verify a finding. Critical/High without verified evidence become unverified."""
    checks, file_err = _check_file_line_and_code(
        repo_dir, finding.file, finding.line, finding.trigger_code
    )

    if finding.original_severity not in BLOCKING_SEVERITIES:
        return VerifiedFinding(
            perspective=finding.perspective,
            title=finding.title,
            file=finding.file,
            line=finding.line,
            original_severity=finding.original_severity,
            effective_severity=finding.original_severity,
            verified=False,
            verification_status="not_required",
            verification_reason="non-blocking severity (medium/low/info)",
            issue=finding.issue,
            suggested_fix=finding.suggested_fix,
            trigger_type=finding.trigger_type,
            trigger_code=finding.trigger_code,
            trigger_reproducer=finding.trigger_reproducer,
            checks=checks,
        )

    def _unverified(reason: str) -> VerifiedFinding:
        return VerifiedFinding(
            perspective=finding.perspective,
            title=finding.title,
            file=finding.file,
            line=finding.line,
            original_severity=finding.original_severity,
            effective_severity="unverified",
            verified=False,
            verification_status="unverified",
            verification_reason=reason,
            issue=finding.issue,
            suggested_fix=finding.suggested_fix,
            trigger_type=finding.trigger_type,
            trigger_code=finding.trigger_code,
            trigger_reproducer=finding.trigger_reproducer,
            checks=checks,
        )

    def _verified(reason: str) -> VerifiedFinding:
        return VerifiedFinding(
            perspective=finding.perspective,
            title=finding.title,
            file=finding.file,
            line=finding.line,
            original_severity=finding.original_severity,
            effective_severity=finding.original_severity,
            verified=True,
            verification_status="verified",
            verification_reason=reason,
            issue=finding.issue,
            suggested_fix=finding.suggested_fix,
            trigger_type=finding.trigger_type,
            trigger_code=finding.trigger_code,
            trigger_reproducer=finding.trigger_reproducer,
            checks=checks,
        )

    # Step 1: cited file:line and code quote must match patched tree
    if file_err:
        return _unverified(file_err)

    # Step 2: must carry a concrete trigger type + reproducer
    ttype = finding.trigger_type.lower().strip()
    repro = finding.trigger_reproducer.strip()
    if ttype not in VALID_TRIGGER_TYPES:
        return _unverified("no concrete trigger type provided (expected test, sanitizer, crash, or repro)")
    if not repro or _NON_CONCRETE_RE.match(repro):
        return _unverified("no concrete reproducer provided")

    gate_by_name = {g.name: g for g in gates}
    file_basename = Path(finding.file).name

    # Step 3: mechanical verification by trigger type
    if ttype == "test":
        tests_gate = gate_by_name.get("tests")
        if tests_gate and tests_gate.status == "fail":
            log_txt = _read_gate_log(tests_gate)
            # Check if reproducer token or file basename appears in failing test log
            tokens = [t for t in re.split(r"\s+", repro) if len(t) >= 4]
            if any(tok in log_txt for tok in tokens) or (file_basename and file_basename in log_txt):
                checks["trigger_reproduced"] = True
                return _verified("corroborated by failing tests gate log")
        if allow_repro_exec:
            low = repro.lower()
            if any(low.startswith(p) for p in _ALLOWED_TEST_PREFIXES):
                checks["trigger_executed"] = True
                rc, out = _run_bounded(repro, repo_dir, timeout_secs=60)
                checks["trigger_exit_code"] = rc
                if rc != 0 and rc not in (126, 127):
                    checks["trigger_reproduced"] = True
                    return _verified(f"cited test command reproduced failure (exit {rc})")
                checks["trigger_reproduced"] = False
                return _unverified(f"cited test command did not fail (exit {rc})")
        return _unverified("cited test did not fail in tests gate and no failing test execution verified it")

    if ttype in ("sanitizer", "crash"):
        for gname in ("analyzer", "tests"):
            g = gate_by_name.get(gname)
            if g and g.status == "fail":
                log_txt = _read_gate_log(g)
                if _SANITIZER_SIG_RE.search(log_txt) and (
                    file_basename in log_txt or finding.file in log_txt
                ):
                    checks["trigger_reproduced"] = True
                    return _verified(f"corroborated by sanitizer/crash output in {gname} gate log")
        if allow_repro_exec:
            checks["trigger_executed"] = True
            rc, out = _run_bounded(repro, repo_dir, timeout_secs=60)
            checks["trigger_exit_code"] = rc
            if rc != 0 and rc not in (126, 127) and _SANITIZER_SIG_RE.search(out):
                checks["trigger_reproduced"] = True
                return _verified(f"reproducer triggered sanitizer/crash signature (exit {rc})")
            checks["trigger_reproduced"] = False
            return _unverified(f"reproducer did not trigger a sanitizer/crash report (exit {rc})")
        return _unverified("no matching sanitizer or crash report in gate logs")

    # ttype in ("repro", "command")
    if allow_repro_exec:
        checks["trigger_executed"] = True
        rc, out = _run_bounded(repro, repo_dir, timeout_secs=60)
        checks["trigger_exit_code"] = rc
        if rc != 0 and rc not in (126, 127):
            checks["trigger_reproduced"] = True
            return _verified(f"reproducer command reproduced failure (exit {rc})")
        checks["trigger_reproduced"] = False
        return _unverified(f"reproducer command exited {rc} without reproducing a failure")

    # Execution disabled: only verified if a failed pre-gate directly corroborates it
    for g in gates:
        if g.status == "fail":
            log_txt = _read_gate_log(g)
            if file_basename and file_basename in log_txt:
                checks["trigger_reproduced"] = True
                return _verified(f"corroborated by failed {g.name} gate referencing {file_basename}")
    return _unverified(
        "reproducer not mechanically verified (no corroborating gate failure and repro execution disabled)"
    )


def verify_perspectives(
    perspectives_dir: Path,
    repo_dir: Path,
    gates: list[GateResult],
    allow_repro_exec: bool = False,
) -> list[VerifiedFinding]:
    """Parse and mechanically verify all findings under perspectives_dir."""
    parsed = parse_perspectives_dir(perspectives_dir)
    return [
        verify_finding(f, repo_dir, gates, allow_repro_exec=allow_repro_exec)
        for f in parsed
    ]
