"""Unit tests for hard pre-gates, mechanical trigger verifier, and deterministic verdict."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from atlas_watcher import evidence, gates, pr, verdict


def _init_git_repo(repo: Path) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True)
    (repo / "hello.sh").write_text("#!/bin/bash\necho hello\n", encoding="utf-8")
    (repo / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "base"], cwd=repo, check=True)
    return subprocess.check_output(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], text=True
    ).strip()


# --- Gate runner tests ----------------------------------------------------

def test_patch_apply_pass_and_fail(tmp_path: Path):
    repo = tmp_path / "repo"
    base = _init_git_repo(repo)

    # Create a clean patch modifying hello.sh
    (repo / "hello.sh").write_text("#!/bin/bash\necho hello world\n", encoding="utf-8")
    patch = tmp_path / "good.patch"
    patch.write_text(
        subprocess.check_output(["git", "-C", str(repo), "diff", base], text=True),
        encoding="utf-8",
    )
    gates_dir = tmp_path / "out1" / "gates"
    gates_dir.mkdir(parents=True)
    res = gates.run_patch_apply_gate(repo, base, patch, gates_dir)
    assert res.status == "pass"
    assert Path(res.log_path).is_file()

    # Bad patch that does not apply
    bad_patch = tmp_path / "bad.patch"
    bad_patch.write_text(
        "diff --git a/hello.sh b/hello.sh\n--- a/hello.sh\n+++ b/hello.sh\n"
        "@@ -1,2 +1,2 @@\n-nonexistent line\n+replacement\n",
        encoding="utf-8",
    )
    res_bad = gates.run_patch_apply_gate(repo, base, bad_patch, gates_dir)
    assert res_bad.status == "fail"
    assert res_bad.exit_code != 0


def test_build_and_test_gates_skip_explicitly_never_silent(tmp_path: Path):
    repo = tmp_path / "empty_repo"
    repo.mkdir()
    (repo / "README.md").write_text("# docs only\n", encoding="utf-8")
    gates_dir = tmp_path / "gates"
    gates_dir.mkdir()
    cfg = gates.GateConfig()

    b = gates.run_build_gate(repo, gates_dir, cfg, gates_dir / "build-out")
    assert b.status == "skipped"
    assert b.summary  # must explain why it was skipped
    assert Path(b.log_path).is_file()

    t = gates.run_tests_gate(repo, gates_dir, cfg, gates_dir / "build-out")
    assert t.status == "skipped"
    assert t.summary
    assert Path(t.log_path).is_file()


def test_differential_analyzer_detects_new_shell_syntax_error(tmp_path: Path):
    repo = tmp_path / "repo"
    base = _init_git_repo(repo)
    # Introduce a bash syntax error in hello.sh
    (repo / "hello.sh").write_text("#!/bin/bash\nif true; then\n  echo broken\n", encoding="utf-8")
    patch = tmp_path / "broken.patch"
    patch.write_text(
        subprocess.check_output(["git", "-C", str(repo), "diff", base], text=True),
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    cfg = gates.GateConfig(build_cmd="true", test_cmd="true")
    results = gates.run_pre_gates(repo, base, patch, out_dir, config=cfg)
    by_name = {r.name: r for r in results}
    assert by_name["patch_apply"].status == "pass"
    assert by_name["build"].status == "pass"
    assert by_name["tests"].status == "pass"
    assert by_name["analyzer"].status == "fail"
    data = json.loads((out_dir / "gates.json").read_text(encoding="utf-8"))
    assert data["any_failed"] is True


def test_differential_analyzer_ignores_preexisting_base_issue(tmp_path: Path):
    repo = tmp_path / "repo"
    base = _init_git_repo(repo)
    out_dir = tmp_path / "out"
    # Custom analyzer that prints the exact same pre-existing warning on both base and patched
    cfg = gates.GateConfig(
        build_cmd="true",
        test_cmd="true",
        analyzer_cmd="echo 'app.py:1: warning: pre-existing style nit'",
    )
    results = gates.run_pre_gates(repo, base, None, out_dir, config=cfg)
    by_name = {r.name: r for r in results}
    assert by_name["analyzer"].status == "pass"
    assert by_name["analyzer"].details["new_issues"] == []


# --- Parser and mechanical trigger verifier tests -------------------------

def test_parser_extracts_structured_triggers_and_ignores_dotfiles(tmp_path: Path):
    pdir = tmp_path / "perspectives"
    pdir.mkdir()
    (pdir / ".security.prompt.md").write_text(
        "### Example\n**Severity:** critical\n", encoding="utf-8"
    )
    (pdir / "security.md").write_text(
        "### Buffer overflow\n"
        "**File:** `app.py:2`\n"
        "**Severity:** high\n"
        "**Issue:** Bad thing\n"
        "**Trigger type:** test\n"
        "**Code:** `return a + b`\n"
        "**Reproducer:** `pytest -k test_add`\n"
        "**Suggested fix:** Fix it\n",
        encoding="utf-8",
    )
    (pdir / "ux.md").write_text("NO_FINDINGS\n", encoding="utf-8")

    findings = evidence.parse_perspectives_dir(pdir)
    assert len(findings) == 1
    f = findings[0]
    assert f.perspective == "security"
    assert f.file == "app.py"
    assert f.line == 2
    assert f.original_severity == "high"
    assert f.trigger_type == "test"
    assert f.trigger_code == "return a + b"
    assert f.trigger_reproducer == "pytest -k test_add"


def test_verify_downgrades_untriggered_or_wrong_line_high_critical(tmp_path: Path):
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    pass_gates = [
        gates.GateResult("patch_apply", "pass", "git apply", 0.1, str(tmp_path / "p.log"), "ok", 0),
        gates.GateResult("build", "pass", "build", 0.1, str(tmp_path / "b.log"), "ok", 0),
        gates.GateResult("tests", "pass", "tests", 0.1, str(tmp_path / "t.log"), "ok", 0),
        gates.GateResult("analyzer", "pass", "analyzer", 0.1, str(tmp_path / "a.log"), "ok", 0),
    ]

    # 1. Missing trigger
    f1 = evidence.ParsedFinding("security", "Speculative bug", "app.py", 1, "critical")
    v1 = evidence.verify_finding(f1, repo, pass_gates)
    assert not v1.verified
    assert v1.verification_status == "unverified"
    assert v1.original_severity == "critical"
    assert v1.effective_severity == "unverified"

    # 2. Mismatched code quote
    f2 = evidence.ParsedFinding(
        "correctness", "Wrong quote", "app.py", 1, "high",
        trigger_type="test", trigger_code="def totally_different():", trigger_reproducer="pytest",
    )
    v2 = evidence.verify_finding(f2, repo, pass_gates)
    assert v2.verification_status == "unverified"
    assert "does not match" in v2.verification_reason

    # 3. Nonexistent file
    f3 = evidence.ParsedFinding(
        "security", "Ghost file", "does_not_exist.c", 10, "high",
        trigger_type="repro", trigger_reproducer="./boom",
    )
    v3 = evidence.verify_finding(f3, repo, pass_gates)
    assert v3.verification_status == "unverified"
    assert "does not exist" in v3.verification_reason

    # 4. Low finding is not downgraded
    f4 = evidence.ParsedFinding("ux", "Minor nit", "app.py", 1, "low")
    v4 = evidence.verify_finding(f4, repo, pass_gates)
    assert v4.verification_status == "not_required"
    assert v4.effective_severity == "low"


def test_verify_accepts_corroborated_sanitizer_and_executable_test(tmp_path: Path):
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    (repo / "test_fail.py").write_text(
        "import unittest\nclass T(unittest.TestCase):\n    def test_bug(self):\n        self.assertEqual(1, 2)\n",
        encoding="utf-8",
    )

    # Sanitizer gate failure corroborating a sanitizer finding
    an_log = tmp_path / "analyzer.log"
    an_log.write_text("ERROR: AddressSanitizer: heap-buffer-overflow in app.py:2\n", encoding="utf-8")
    fail_gates = [
        gates.GateResult("analyzer", "fail", "asan", 0.5, str(an_log), "failed", 1),
    ]
    f_san = evidence.ParsedFinding(
        "security", "Heap overflow", "app.py", 2, "critical",
        trigger_type="sanitizer", trigger_code="return a + b", trigger_reproducer="AddressSanitizer app.py",
    )
    v_san = evidence.verify_finding(f_san, repo, fail_gates)
    assert v_san.verified is True
    assert v_san.verification_status == "verified"
    assert v_san.effective_severity == "critical"

    # Executable failing test with allow_repro_exec=True
    pass_gates = [gates.GateResult("tests", "pass", "true", 0.1, str(tmp_path / "t.log"), "ok", 0)]
    f_test = evidence.ParsedFinding(
        "correctness", "Failing unit test", "app.py", 2, "high",
        trigger_type="test", trigger_code="return a + b",
        trigger_reproducer="python3 -m unittest test_fail.py",
    )
    v_test = evidence.verify_finding(f_test, repo, pass_gates, allow_repro_exec=True)
    assert v_test.verified is True
    assert v_test.checks.get("trigger_reproduced") is True


# --- Deterministic verdict function tests ---------------------------------

def test_compute_verdict_rules():
    ok_gates = [
        gates.GateResult("patch_apply", "pass", "git", 0.1, "p.log", "ok", 0),
        gates.GateResult("build", "pass", "make", 1.0, "b.log", "ok", 0),
        gates.GateResult("tests", "pass", "pytest", 1.0, "t.log", "ok", 0),
        gates.GateResult("analyzer", "pass", "ruff", 0.5, "a.log", "ok", 0),
    ]
    # 1. No findings + all pass -> Approved.
    v_clean = verdict.compute_verdict(ok_gates, [])
    assert v_clean.verdict == verdict.VERDICT_APPROVED

    # 2. Failed gate + no findings -> Request changes.
    bad_gates = [*ok_gates[:-1], gates.GateResult("analyzer", "fail", "ruff", 0.5, "a.log", "1 new", 1)]
    v_gate_fail = verdict.compute_verdict(bad_gates, [])
    assert v_gate_fail.verdict == verdict.VERDICT_REQUEST_CHANGES
    assert v_gate_fail.failed_gates == ["analyzer"]

    # 3. 1 Critical + 11 High all unverified + 4 Low -> Approved with nits.
    findings = [
        evidence.VerifiedFinding("security", "FP crit", "a.sh", 1, "critical", "unverified", False, "unverified", "no trigger"),
        *[evidence.VerifiedFinding("correctness", f"FP high {i}", "a.sh", i, "high", "unverified", False, "unverified", "no trigger") for i in range(11)],
        *[evidence.VerifiedFinding("ux", f"Real low {i}", "a.sh", i, "low", "low", False, "not_required", "non-blocking") for i in range(4)],
    ]
    v_fp = verdict.compute_verdict(ok_gates, findings, advisory_model_verdict="Request changes.")
    assert v_fp.verdict == verdict.VERDICT_APPROVED_WITH_NITS
    assert v_fp.unverified_downgraded_count == 12
    assert v_fp.verified_blocking_count == 0
    assert v_fp.advisory_model_verdict == "Request changes."

    # 4. 1 verified High -> Request changes.
    v_block = verdict.compute_verdict(
        ok_gates,
        [evidence.VerifiedFinding("security", "Real bug", "app.py", 2, "high", "high", True, "verified", "test failed")],
    )
    assert v_block.verdict == verdict.VERDICT_REQUEST_CHANGES
    assert v_block.verified_blocking_count == 1


def test_rewrite_summary_and_apply_evidence_gates_end_to_end(tmp_path: Path):
    repo = tmp_path / "repo"
    base = _init_git_repo(repo)
    out_dir = tmp_path / "review"
    pdir = out_dir / "perspectives"
    pdir.mkdir(parents=True)
    (pdir / "security.md").write_text(
        "### False positive critical\n**File:** hello.sh:1\n**Severity:** critical\n**Issue:** Speculative\n",
        encoding="utf-8",
    )
    (pdir / "ux.md").write_text(
        "### Minor wording\n**File:** hello.sh:2\n**Severity:** low\n**Issue:** Small nit\n",
        encoding="utf-8",
    )
    summary = out_dir / "summary.md"
    summary.write_text(
        "## Summary\nTest change.\n\n## Verdict\nRequest changes.\n\n## Notes\n- Minor wording.\n",
        encoding="utf-8",
    )

    cfg = gates.GateConfig(build_cmd="true", test_cmd="true")
    v_res = pr.apply_evidence_gates(repo, base, None, out_dir, summary, gate_config=cfg)
    assert v_res.verdict == verdict.VERDICT_APPROVED_WITH_NITS
    assert v_res.advisory_model_verdict == "Request changes."
    assert (out_dir / "evidence_report.json").is_file()
    updated = summary.read_text(encoding="utf-8")
    assert "## Verdict\nApproved with nits." in updated
    assert "## Evidence Gates" in updated
    assert "## Findings Verification" in updated
    assert "[UNVERIFIED — model rated CRITICAL]" in updated


def test_code_quote_multi_fence_and_multiline_window(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    src_lines = [f"int line_{i} = {i};" for i in range(1, 35)]
    src_lines[9] = "ret->hmac_digest_used = src->hmac_digest_used;"  # line 10
    (repo / "ctx.c").write_text("\n".join(src_lines) + "\n", encoding="utf-8")

    pdir = tmp_path / "perspectives"
    pdir.mkdir()
    (pdir / "correctness.md").write_text(
        "### NULL deref in ctx dup\n"
        "**File:** ctx.c:10\n"
        "**Severity:** high\n"
        "**Trigger type:** sanitizer\n"
        "**Code:**\n"
        "```c\n"
        "ret->hmac_digest_used = src->hmac_digest_used;\n"
        "```\n"
        "Caller in another file:\n"
        "```c\n"
        "ret->hash_ctx = dup(src->hash_ctx);\n"
        "```\n"
        "**Reproducer:** Build with UBSan and call dup(NULL).\n\n"
        "### Long verbatim quote starting at line 15\n"
        "**File:** ctx.c:15\n"
        "**Severity:** high\n"
        "**Trigger type:** sanitizer\n"
        "**Code:**\n"
        "```c\n"
        + "\n".join(f"int line_{i} = {i};" for i in range(15, 26)) + "\n"
        + "```\n"
        "**Reproducer:** Build with UBSan and run test.\n\n"
        "### Fabricated quote still fails\n"
        "**File:** ctx.c:10\n"
        "**Severity:** high\n"
        "**Trigger type:** sanitizer\n"
        "**Code:**\n"
        "```c\n"
        "completely_nonexistent_code();\n"
        "```\n"
        "**Reproducer:** Build with UBSan.\n",
        encoding="utf-8",
    )

    tests_log = tmp_path / "tests.log"
    tests_log.write_text(
        "../repo/ctx.c:10:32: runtime error: member access within null pointer\n",
        encoding="utf-8",
    )
    gate_list = [
        gates.GateResult("patch_apply", "pass", "git apply", 0.1, str(tmp_path / "p.log"), "ok", 0),
        gates.GateResult("build", "pass", "make", 1.0, str(tmp_path / "b.log"), "ok", 0),
        gates.GateResult("tests", "fail", "make test", 2.0, str(tests_log), "failed", 1),
        gates.GateResult("analyzer", "skipped", "", 0.0, str(tmp_path / "a.log"), "skipped", None),
    ]

    verified = evidence.verify_perspectives(pdir, repo, gate_list, allow_repro_exec=False)
    assert len(verified) == 3
    by_title = {v.title: v for v in verified}

    assert by_title["NULL deref in ctx dup"].checks["code_matches"] is True
    assert by_title["NULL deref in ctx dup"].verified is True
    assert by_title["NULL deref in ctx dup"].verification_status == "verified"

    assert by_title["Long verbatim quote starting at line 15"].checks["code_matches"] is True
    assert by_title["Long verbatim quote starting at line 15"].verified is True

    assert by_title["Fabricated quote still fails"].checks["code_matches"] is False
    assert by_title["Fabricated quote still fails"].verified is False
    assert by_title["Fabricated quote still fails"].effective_severity == "unverified"
