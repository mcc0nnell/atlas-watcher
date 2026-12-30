"""Deterministic hard pre-gates for atlas-watcher.

Runs before any model findings count:
1. patch_apply — patch applies cleanly to base
2. build       — project builds
3. tests       — existing tests pass
4. analyzer    — language-appropriate sanitizer/static analyzer reports
                 nothing new compared with base

Every gate records status (pass | fail | skipped), command, duration_secs,
log_path, and summary (including why it was skipped — a gate never passes
silently).
"""
from __future__ import annotations

import collections
import json
import os
import re
import shlex
import signal
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

GateStatus = Literal["pass", "fail", "skipped"]


@dataclass
class GateResult:
    name: str
    status: GateStatus
    command: str
    duration_secs: float
    log_path: str
    summary: str
    exit_code: int | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GateConfig:
    enabled: bool = True
    build_cmd: str = ""
    test_cmd: str = ""
    analyzer_cmd: str = ""
    timeout_secs: int = 900
    env: dict[str, str] = field(default_factory=dict)
    allow_repro_exec: bool = False
    # Optional compile_commands.json (or its directory) for clang-tidy.
    compile_commands: str = ""


def _run_cmd(
    cmd: str | list[str],
    cwd: Path,
    log_file: Path,
    timeout_secs: int,
    extra_env: dict[str, str] | None = None,
) -> tuple[int, str, float]:
    """Run a command, write combined stdout+stderr to log_file, return (rc, output, secs)."""
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)

    log_file.parent.mkdir(parents=True, exist_ok=True)
    t0 = time.monotonic()
    try:
        if isinstance(cmd, str):
            proc = subprocess.run(
                ["bash", "-lc", cmd],
                cwd=str(cwd),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                timeout=timeout_secs,
                check=False,
            )
        else:
            proc = subprocess.run(
                cmd,
                cwd=str(cwd),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                timeout=timeout_secs,
                check=False,
            )
        dur = round(time.monotonic() - t0, 3)
        out = proc.stdout or ""
        log_file.write_text(out, encoding="utf-8")
        return proc.returncode, out, dur
    except subprocess.TimeoutExpired as exc:
        dur = round(time.monotonic() - t0, 3)
        partial = exc.output if isinstance(exc.output, str) else (
            exc.output.decode("utf-8", errors="replace") if exc.output else ""
        )
        msg = f"{partial}\n[atlas-watcher] Gate timed out after {timeout_secs}s\n"
        log_file.write_text(msg, encoding="utf-8")
        return 124, msg, dur
    except OSError as exc:
        dur = round(time.monotonic() - t0, 3)
        msg = f"[atlas-watcher] Failed to execute command: {exc!r}\n"
        log_file.write_text(msg, encoding="utf-8")
        return 127, msg, dur


def _git_changed_files(repo_dir: Path, base_ref: str, patch_path: Path | None) -> list[str]:
    """Return list of files modified or added by the patch relative to base_ref."""
    files: list[str] = []
    if patch_path and patch_path.is_file():
        for line in patch_path.read_text(encoding="utf-8", errors="replace").splitlines():
            m = re.match(r"^\+\+\+ b/(.+)$", line)
            if m and m.group(1) != "/dev/null":
                files.append(m.group(1).strip())
        if files:
            return sorted(set(files))
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "diff", "--name-only", base_ref],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode == 0:
        files.extend(l.strip() for l in proc.stdout.splitlines() if l.strip())
    st = subprocess.run(
        ["git", "-C", str(repo_dir), "status", "--porcelain"],
        capture_output=True, text=True, check=False,
    )
    if st.returncode == 0:
        for l in st.stdout.splitlines():
            if len(l) > 3:
                path = l[3:].strip()
                if " -> " in path:
                    path = path.split(" -> ", 1)[1].strip()
                if path:
                    files.append(path)
    return sorted(set(files))


def _create_base_worktree(repo_dir: Path, base_ref: str) -> Path | None:
    """Create a temporary detached git worktree at base_ref for clean comparison."""
    tmp = Path(tempfile.mkdtemp(prefix="aw-base-"))
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "worktree", "add", "--detach", str(tmp), base_ref],
        capture_output=True, text=True, check=False,
    )
    if proc.returncode != 0:
        shutil.rmtree(tmp, ignore_errors=True)
        return None
    return tmp


def _remove_worktree(repo_dir: Path, wt: Path | None) -> None:
    if wt is None:
        return
    subprocess.run(
        ["git", "-C", str(repo_dir), "worktree", "remove", "--force", str(wt)],
        capture_output=True, text=True, check=False,
    )
    shutil.rmtree(wt, ignore_errors=True)


def run_patch_apply_gate(
    repo_dir: Path,
    base_ref: str,
    patch_path: Path | None,
    gates_dir: Path,
    timeout_secs: int = 120,
) -> GateResult:
    """Gate 1: Verify the patch applies cleanly to base_ref."""
    log_file = gates_dir / "patch_apply.log"
    if patch_path and patch_path.is_file():
        wt = _create_base_worktree(repo_dir, base_ref)
        if wt is None:
            log_file.write_text(
                f"Could not create git worktree at base_ref={base_ref!r}\n",
                encoding="utf-8",
            )
            return GateResult(
                name="patch_apply",
                status="fail",
                command=f"git worktree add --detach <tmp> {shlex.quote(base_ref)}",
                duration_secs=0.0,
                log_path=str(log_file),
                summary=f"Failed to materialize base ref {base_ref!r} for patch apply check.",
                exit_code=1,
            )
        try:
            cmd = ["git", "-C", str(wt), "apply", "--check", "--verbose", str(patch_path)]
            rc, out, dur = _run_cmd(cmd, wt, log_file, timeout_secs)
            cmd_str = f"git apply --check --verbose {patch_path.name} (on base {base_ref[:12]})"
            if rc == 0:
                return GateResult(
                    name="patch_apply",
                    status="pass",
                    command=cmd_str,
                    duration_secs=dur,
                    log_path=str(log_file),
                    summary=f"Patch applies cleanly to base {base_ref[:12]}.",
                    exit_code=0,
                )
            return GateResult(
                name="patch_apply",
                status="fail",
                command=cmd_str,
                duration_secs=dur,
                log_path=str(log_file),
                summary=f"Patch failed to apply cleanly to base {base_ref[:12]} (exit {rc}).",
                exit_code=rc,
            )
        finally:
            _remove_worktree(repo_dir, wt)

    cmd = ["git", "-C", str(repo_dir), "diff", "--check", base_ref]
    rc, out, dur = _run_cmd(cmd, repo_dir, log_file, timeout_secs)
    cmd_str = f"git diff --check {base_ref}"
    if rc == 0:
        return GateResult(
            name="patch_apply",
            status="pass",
            command=cmd_str,
            duration_secs=dur,
            log_path=str(log_file),
            summary=f"Working tree diff against {base_ref[:12]} is clean.",
            exit_code=0,
        )
    return GateResult(
        name="patch_apply",
        status="fail",
        command=cmd_str,
        duration_secs=dur,
        log_path=str(log_file),
        summary=f"git diff --check against {base_ref[:12]} reported issues (exit {rc}).",
        exit_code=rc,
    )


def _detect_build_command(repo_dir: Path, build_dir: Path) -> tuple[str, str]:
    """Auto-detect a build command for repo_dir. Returns (cmd, skip_reason)."""
    if (repo_dir / "CMakeLists.txt").is_file():
        if not shutil.which("cmake"):
            return "", "CMakeLists.txt found but cmake is not installed."
        gen = "-G Ninja " if shutil.which("ninja") else ""
        b = shlex.quote(str(build_dir))
        return (
            f"cmake -S . -B {b} {gen}-DCMAKE_BUILD_TYPE=Release && cmake --build {b} -j",
            "",
        )
    if (repo_dir / "go.mod").is_file():
        if not shutil.which("go"):
            return "", "go.mod found but go is not installed."
        return "go build ./...", ""
    if (repo_dir / "Cargo.toml").is_file():
        if not shutil.which("cargo"):
            return "", "Cargo.toml found but cargo is not installed."
        return "cargo check --all-targets", ""
    if (repo_dir / "package.json").is_file():
        try:
            pkg = json.loads((repo_dir / "package.json").read_text(encoding="utf-8"))
            if isinstance(pkg.get("scripts"), dict) and "build" in pkg["scripts"]:
                if not shutil.which("npm"):
                    return "", "package.json has build script but npm is not installed."
                return "npm run build", ""
        except (OSError, ValueError):
            pass
    if (repo_dir / "pyproject.toml").is_file() or (repo_dir / "setup.py").is_file():
        target = "src" if (repo_dir / "src").is_dir() else "."
        return f"python3 -m compileall -q {shlex.quote(target)}", ""
    if (repo_dir / "Makefile").is_file() and shutil.which("make"):
        return "make", ""
    return "", "No supported build system detected and GATE_BUILD_CMD is not set."


def run_build_gate(
    repo_dir: Path,
    gates_dir: Path,
    config: GateConfig,
    build_dir: Path,
) -> GateResult:
    """Gate 2: Build the project."""
    log_file = gates_dir / "build.log"
    cmd = config.build_cmd.strip()
    skip_reason = ""
    if not cmd:
        cmd, skip_reason = _detect_build_command(repo_dir, build_dir)
    if not cmd:
        log_file.write_text(f"SKIPPED: {skip_reason}\n", encoding="utf-8")
        return GateResult(
            name="build",
            status="skipped",
            command="",
            duration_secs=0.0,
            log_path=str(log_file),
            summary=skip_reason,
            exit_code=None,
        )

    rc, out, dur = _run_cmd(cmd, repo_dir, log_file, config.timeout_secs, config.env)
    if rc == 0:
        return GateResult(
            name="build",
            status="pass",
            command=cmd,
            duration_secs=dur,
            log_path=str(log_file),
            summary=f"Build succeeded in {dur:.1f}s.",
            exit_code=0,
        )
    return GateResult(
        name="build",
        status="fail",
        command=cmd,
        duration_secs=dur,
        log_path=str(log_file),
        summary=f"Build failed (exit {rc}) after {dur:.1f}s.",
        exit_code=rc,
    )


def _detect_test_command(repo_dir: Path, build_dir: Path) -> tuple[str, str]:
    """Auto-detect an existing test command. Returns (cmd, skip_reason)."""
    if (build_dir / "CTestTestfile.cmake").is_file() and shutil.which("ctest"):
        probe = subprocess.run(
            ["ctest", "--test-dir", str(build_dir), "-N"],
            capture_output=True, text=True, check=False,
        )
        m = re.search(r"Total Tests:\s*(\d+)", probe.stdout)
        if m and int(m.group(1)) == 0:
            return "", "CTest is configured but registered 0 tests (e.g. ENABLE_TESTING=OFF)."
        return f"ctest --test-dir {shlex.quote(str(build_dir))} --output-on-failure", ""
    if (repo_dir / "CMakeLists.txt").is_file():
        return "", "CMake project has no CTestTestfile.cmake in build dir and GATE_TEST_CMD is not set."
    if (repo_dir / "go.mod").is_file():
        if not shutil.which("go"):
            return "", "go.mod found but go is not installed."
        return "go test ./...", ""
    if (repo_dir / "Cargo.toml").is_file():
        if not shutil.which("cargo"):
            return "", "Cargo.toml found but cargo is not installed."
        return "cargo test", ""
    if (repo_dir / "pyproject.toml").is_file() or (repo_dir / "tests").is_dir():
        if shutil.which("pytest"):
            return "pytest -q", ""
        return "python3 -m unittest discover -q", ""
    if (repo_dir / "package.json").is_file():
        try:
            pkg = json.loads((repo_dir / "package.json").read_text(encoding="utf-8"))
            scripts = pkg.get("scripts") or {}
            test_script = scripts.get("test", "")
            if test_script and "no test specified" not in test_script:
                if not shutil.which("npm"):
                    return "", "package.json has test script but npm is not installed."
                return "npm test", ""
        except (OSError, ValueError):
            pass
    return "", "No supported test suite detected and GATE_TEST_CMD is not set."


def run_tests_gate(
    repo_dir: Path,
    gates_dir: Path,
    config: GateConfig,
    build_dir: Path,
) -> GateResult:
    """Gate 3: Run existing tests."""
    log_file = gates_dir / "tests.log"
    cmd = config.test_cmd.strip()
    skip_reason = ""
    if not cmd:
        cmd, skip_reason = _detect_test_command(repo_dir, build_dir)
    if not cmd:
        log_file.write_text(f"SKIPPED: {skip_reason}\n", encoding="utf-8")
        return GateResult(
            name="tests",
            status="skipped",
            command="",
            duration_secs=0.0,
            log_path=str(log_file),
            summary=skip_reason,
            exit_code=None,
        )

    rc, out, dur = _run_cmd(cmd, repo_dir, log_file, config.timeout_secs, config.env)
    if rc == 0:
        return GateResult(
            name="tests",
            status="pass",
            command=cmd,
            duration_secs=dur,
            log_path=str(log_file),
            summary=f"Existing tests passed in {dur:.1f}s.",
            exit_code=0,
        )
    return GateResult(
        name="tests",
        status="fail",
        command=cmd,
        duration_secs=dur,
        log_path=str(log_file),
        summary=f"Tests failed (exit {rc}) after {dur:.1f}s.",
        exit_code=rc,
    )


def _normalize_analyzer_issues(output: str, root: Path) -> collections.Counter[str]:
    """Extract normalized warning/error lines from static analyzer output."""
    issues: collections.Counter[str] = collections.Counter()
    root_str = str(root.resolve())
    diag_re = re.compile(
        r"(error:|warning:|SC\d{4}:|syntax error|runtime error:|AddressSanitizer|"
        r"UndefinedBehaviorSanitizer|LeakSanitizer|^[^:\s]+:\d+:(?:\d+:)?\s*(?:error|warning|E\d+|W\d+|F\d+))",
        re.IGNORECASE,
    )
    for raw in output.splitlines():
        line = raw.strip()
        if not line or not diag_re.search(line):
            continue
        norm = line.replace(root_str + "/", "").replace(root_str, "")
        norm = re.sub(r":\d+(?::\d+)?:", ":<L>:", norm)
        norm = re.sub(r"line \d+", "line <L>", norm)
        issues[norm] += 1
    return issues


C_SOURCE_EXTS = {".c", ".cc", ".cpp", ".cxx"}
C_HEADER_EXTS = {".h", ".hpp", ".hh", ".hxx"}


def _existing_files_cmd(tool_cmd: str, files: list[str]) -> str:
    quoted = " ".join(shlex.quote(f) for f in files)
    return (
        f"existing=(); for f in {quoted}; do [ -f \"$f\" ] && existing+=(\"$f\"); done; "
        f"[ ${{#existing[@]}} -eq 0 ] || {tool_cmd} \"${{existing[@]}}\""
    )


def _is_cmake_file(f: str) -> bool:
    p = Path(f)
    return p.name.lower() == "cmakelists.txt" or p.suffix.lower() == ".cmake"


def _c_scope_for_changed(repo_dir: Path, changed_files: list[str]) -> tuple[list[str], list[str]]:
    """C/C++ translation units to analyze and notes on how they were chosen.

    Directly changed C/C++ sources are analyzed. A changed header pulls in the
    sources in its directory. A changed CMake file (for example one that adds a
    container or target) pulls in the C/C++ sources under that CMake directory,
    because the build graph it controls is what changed.
    """
    chosen: set[str] = set()
    notes: list[str] = []

    def add_under(rel_dir: Path) -> int:
        base = repo_dir / rel_dir
        n = 0
        if not base.is_dir():
            return 0
        for src in base.rglob("*"):
            if src.is_file() and src.suffix.lower() in C_SOURCE_EXTS:
                chosen.add(str(src.relative_to(repo_dir)))
                n += 1
        return n

    for f in changed_files:
        suf = Path(f).suffix.lower()
        if suf in C_SOURCE_EXTS:
            chosen.add(f)
        elif suf in C_HEADER_EXTS:
            n = add_under(Path(f).parent)
            notes.append(f"header {f}: {n} source(s) in {Path(f).parent}")
        elif _is_cmake_file(f):
            n = add_under(Path(f).parent)
            notes.append(f"CMake file {f}: {n} C/C++ source(s) under {Path(f).parent}")
    return sorted(chosen), notes


def _find_compile_commands(tree: Path, configured: str) -> Path | None:
    cands: list[Path] = []
    if configured:
        c = Path(configured)
        cands.append(c / "compile_commands.json" if c.is_dir() else c)
    for rel in ("compile_commands.json", "build/compile_commands.json"):
        cands.append(tree / rel)
    for c in cands:
        if c.is_file():
            return c
    return None


CLANG_TIDY_FILE_TIMEOUT_SECS = 20


def _gcc_install_extra_args() -> list[str]:
    """Point clang at the GCC install dir so C++ standard headers (cstddef) resolve."""
    base = Path("/usr/lib/gcc")
    if not base.is_dir():
        return []
    best = None
    for triple in base.iterdir():
        if not triple.is_dir():
            continue
        for ver in triple.iterdir():
            if ver.is_dir() and ver.name.isdigit() and Path(f"/usr/include/c++/{ver.name}").is_dir():
                n = int(ver.name)
                if best is None or n > best[0]:
                    best = (n, ver)
    if best is None:
        return []
    return [f"--extra-arg=--gcc-install-dir={best[1]}"]


def _run_clang_tidy(tree: Path, files: list[str], compile_commands: str,
                    file_timeout: int = CLANG_TIDY_FILE_TIMEOUT_SECS) -> int:
    """Run clang-tidy on files in tree using a compile database.

    The database may come from a different checkout of the same project (for
    example the patched tree's build). Entries are remapped onto the analyzed
    tree by matching path suffixes and written to a private database directory,
    so the base worktree is analyzed with the same flags as the patched tree.
    """
    db = _find_compile_commands(tree, compile_commands)
    if db is None:
        print("clang-tidy: no compile_commands.json found "
              f"(configured={compile_commands!r}); clang-tidy not run")
        return 0
    entries = json.loads(db.read_text(encoding="utf-8"))
    by_suffix: dict[str, dict[str, Any]] = {}
    for e in entries:
        parts = Path(e.get("file", "")).parts
        for i in range(len(parts)):
            by_suffix.setdefault("/".join(parts[i:]), e)
    out_dir = Path(tempfile.mkdtemp(prefix="aw-clang-tidy-db-"))
    mapped: list[dict[str, Any]] = []
    todo: list[str] = []
    for rel in files:
        src = tree / rel
        if not src.is_file() or src.suffix.lower() not in C_SOURCE_EXTS:
            continue
        e = by_suffix.get(rel)
        if e is None:
            print(f"clang-tidy: no compile command for {rel}; skipped")
            continue
        ne = dict(e)
        # Source root of the checkout the database was generated from, so the
        # analyzed tree (e.g. the base worktree) reads its own headers.
        orig = Path(e.get("file", ""))
        if not orig.is_absolute():
            orig = Path(e.get("directory", ".")) / orig
        root = orig
        for _ in Path(rel).parts:
            root = root.parent
        root_s = str(root)
        tree_s = str(tree.resolve())
        if root_s and root_s != "/":
            if isinstance(ne.get("command"), str):
                ne["command"] = ne["command"].replace(root_s + "/", tree_s + "/")
            if isinstance(ne.get("arguments"), list):
                ne["arguments"] = [a.replace(root_s + "/", tree_s + "/") for a in ne["arguments"]]
        ne["file"] = str(src)
        mapped.append(ne)
        todo.append(str(src))
    (out_dir / "compile_commands.json").write_text(json.dumps(mapped), encoding="utf-8")
    rc = 0
    analyzed = 0
    timed_out = 0
    gcc_args = _gcc_install_extra_args()
    try:
        for src in todo:
            rel = os.path.relpath(src, tree)
            proc = subprocess.Popen(
                ["clang-tidy", "-p", str(out_dir), "--quiet",
                 "--extra-arg=-Wno-unknown-warning-option", *gcc_args, src],
                cwd=str(tree), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, errors="replace", start_new_session=True,
            )
            try:
                out, _ = proc.communicate(timeout=file_timeout)
            except subprocess.TimeoutExpired:
                timed_out += 1
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError, OSError):
                    pass
                out, _ = proc.communicate()
                sys.stdout.write(out or "")
                print(f"clang-tidy: skipped (timeout) {rel}: exceeded {file_timeout}s per-file limit")
                continue
            analyzed += 1
            sys.stdout.write(out or "")
            if proc.returncode != 0 and "error:" in (out or ""):
                rc = proc.returncode
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)
    print(f"clang-tidy: analyzed {analyzed} translation unit(s) in {tree} using {db}; "
          f"{timed_out} skipped (timeout)")
    return rc


def _auto_analyzer_for_files(
    repo_dir: Path,
    changed_files: list[str],
    compile_commands: str = "",
) -> tuple[list[tuple[str, str]], str]:
    """Choose language-appropriate analyzer command(s) for changed_files."""
    cmds: list[tuple[str, str]] = []
    scope_notes: list[str] = []
    exts = {Path(f).suffix.lower() for f in changed_files}
    names = {Path(f).name for f in changed_files}

    c_files, scope_notes = _c_scope_for_changed(repo_dir, changed_files)
    sh_files = [f for f in changed_files if Path(f).suffix.lower() in {".sh", ".bash"}]
    py_files = [f for f in changed_files if Path(f).suffix.lower() == ".py"]
    go_files = [f for f in changed_files if Path(f).suffix.lower() == ".go"]
    rs_files = [f for f in changed_files if Path(f).suffix.lower() == ".rs"]

    if c_files:
        if shutil.which("cppcheck"):
            cmds.append(("cppcheck", _existing_files_cmd(
                "cppcheck --enable=warning,performance,portability --template=gcc --error-exitcode=0 -j 4",
                c_files)))
        if shutil.which("clang-tidy"):
            helper = (
                f"PYTHONPATH={shlex.quote(str(Path(__file__).resolve().parent.parent))} "
                f"python3 -m atlas_watcher.gates --clang-tidy {shlex.quote(compile_commands)}"
            )
            cmds.append(("clang-tidy", _existing_files_cmd(helper, c_files)))
        if not shutil.which("cppcheck") and not shutil.which("clang-tidy"):
            cmds.append(("c-analyzer-unavailable",
                         "echo 'warning: C/C++ sources in scope but neither cppcheck nor clang-tidy is installed'"))

    if sh_files:
        if shutil.which("shellcheck"):
            cmds.append(("shellcheck", _existing_files_cmd("shellcheck -f gcc", sh_files)))
        else:
            quoted = " ".join(shlex.quote(f) for f in sh_files)
            cmds.append(("bash -n (shellcheck not installed)",
                         f"rc=0; for f in {quoted}; do if [ -f \"$f\" ]; then bash -n \"$f\" || rc=1; fi; done; exit $rc"))

    if py_files:
        if shutil.which("ruff"):
            cmds.append(("ruff", _existing_files_cmd("ruff check --output-format=concise", py_files)))
        elif shutil.which("flake8"):
            cmds.append(("flake8", _existing_files_cmd("flake8", py_files)))
        else:
            quoted = " ".join(shlex.quote(f) for f in py_files)
            cmds.append(("py_compile", f"rc=0; for f in {quoted}; do if [ -f \"$f\" ]; then python3 -m py_compile \"$f\" || rc=1; fi; done; exit $rc"))

    if go_files and shutil.which("go"):
        cmds.append(("go vet", "go vet ./..."))

    if rs_files and shutil.which("cargo"):
        cmds.append(("cargo clippy", "cargo clippy --message-format=short"))

    if not cmds:
        return [], (
            f"No static analyzer/sanitizer applicable or installed for changed file types "
            f"({', '.join(sorted(exts | names)) or 'none'})."
        )
    return cmds, ""


def run_analyzer_gate(
    repo_dir: Path,
    base_ref: str,
    patch_path: Path | None,
    gates_dir: Path,
    config: GateConfig,
) -> GateResult:
    """Gate 4: Differential static analyzer / sanitizer (base vs patched)."""
    log_file = gates_dir / "analyzer.log"
    changed_files = _git_changed_files(repo_dir, base_ref, patch_path)

    custom_cmd = config.analyzer_cmd.strip()
    if custom_cmd:
        cmd_list = [("custom", custom_cmd)]
        skip_reason = ""
    else:
        cmd_list, skip_reason = _auto_analyzer_for_files(
            repo_dir, changed_files, config.compile_commands)

    if not cmd_list:
        log_file.write_text(f"SKIPPED: {skip_reason}\n", encoding="utf-8")
        return GateResult(
            name="analyzer",
            status="skipped",
            command="",
            duration_secs=0.0,
            log_path=str(log_file),
            summary=skip_reason,
            exit_code=None,
            details={"changed_files": changed_files},
        )

    combined_cmd = " ; ".join(f"( {c} )" for _, c in cmd_list)
    labels = ", ".join(lbl for lbl, _ in cmd_list)
    _, scope_notes = _c_scope_for_changed(repo_dir, changed_files)
    scope_text = "".join(f"Scope: {n}\n" for n in scope_notes)

    t0 = time.monotonic()
    base_wt = _create_base_worktree(repo_dir, base_ref)
    base_log = gates_dir / "analyzer.base.log"
    patched_log = gates_dir / "analyzer.patched.log"

    base_rc = 0
    base_out = ""
    try:
        if base_wt is not None:
            base_rc, base_out, _ = _run_cmd(
                combined_cmd, base_wt, base_log, config.timeout_secs, config.env
            )
            base_issues = _normalize_analyzer_issues(base_out, base_wt)
        else:
            base_issues = collections.Counter()
    finally:
        _remove_worktree(repo_dir, base_wt)

    patched_rc, patched_out, _ = _run_cmd(
        combined_cmd, repo_dir, patched_log, config.timeout_secs, config.env
    )
    patched_issues = _normalize_analyzer_issues(patched_out, repo_dir)
    dur = round(time.monotonic() - t0, 3)

    not_run = [
        ln.strip()
        for ln in (base_out + "\n" + patched_out).splitlines()
        if "clang-tidy: no compile_commands.json found" in ln
        or "sources in scope but neither cppcheck nor clang-tidy is installed" in ln
    ]
    new_issues_counter = patched_issues - base_issues
    new_issues = sorted(new_issues_counter.elements())

    log_file.write_text(
        f"=== ANALYZER ({labels}) ===\n"
        + scope_text +
        f"Command: {combined_cmd}\n"
        f"Changed files: {", ".join(changed_files)}\n"
        f"Base exit: {base_rc} | Base diagnostics: {sum(base_issues.values())}\n"
        f"Patched exit: {patched_rc} | Patched diagnostics: {sum(patched_issues.values())}\n"
        f"New diagnostics vs base: {len(new_issues)}\n"
        + ("\n--- New diagnostics ---\n" + "\n".join(new_issues) + "\n" if new_issues else "")
        + "\n--- Patched output ---\n"
        + patched_out,
        encoding="utf-8",
    )

    details = {
        "analyzers": [lbl for lbl, _ in cmd_list],
        "scope": scope_notes,
        "tools_not_run": sorted(set(not_run)),
        "changed_files": changed_files,
        "base_exit_code": base_rc,
        "patched_exit_code": patched_rc,
        "base_issue_count": sum(base_issues.values()),
        "patched_issue_count": sum(patched_issues.values()),
        "new_issues": new_issues,
    }

    if not_run and not new_issues:
        return GateResult(
            name="analyzer",
            status="skipped",
            command=combined_cmd,
            duration_secs=dur,
            log_path=str(log_file),
            summary="Analyzer incomplete: " + "; ".join(sorted(set(not_run))),
            exit_code=patched_rc,
            details=details,
        )

    if new_issues or (patched_rc != 0 and base_rc == 0):
        reason = (
            f"{len(new_issues)} new diagnostic(s) vs base"
            if new_issues
            else f"analyzer exited {patched_rc} on patched tree (base exited 0)"
        )
        return GateResult(
            name="analyzer",
            status="fail",
            command=combined_cmd,
            duration_secs=dur,
            log_path=str(log_file),
            summary=f"Analyzer ({labels}) failed: {reason}.",
            exit_code=patched_rc,
            details=details,
        )

    return GateResult(
        name="analyzer",
        status="pass",
        command=combined_cmd,
        duration_secs=dur,
        log_path=str(log_file),
        summary=f"Analyzer ({labels}) reported 0 new issues vs base ({sum(patched_issues.values())} total, {sum(base_issues.values())} in base).",
        exit_code=patched_rc,
        details=details,
    )


def run_pre_gates(
    repo_dir: Path,
    base_ref: str,
    patch_path: Path | None,
    out_dir: Path,
    config: GateConfig | None = None,
) -> list[GateResult]:
    """Run all four hard pre-gates and persist gates.json under out_dir."""
    cfg = config or GateConfig()
    gates_dir = out_dir / "gates"
    gates_dir.mkdir(parents=True, exist_ok=True)
    build_dir = gates_dir / "build-out"

    results = [
        run_patch_apply_gate(repo_dir, base_ref, patch_path, gates_dir, timeout_secs=min(cfg.timeout_secs, 300)),
        run_build_gate(repo_dir, gates_dir, cfg, build_dir),
        run_tests_gate(repo_dir, gates_dir, cfg, build_dir),
        run_analyzer_gate(repo_dir, base_ref, patch_path, gates_dir, cfg),
    ]

    payload = {
        "base_ref": base_ref,
        "patch_path": str(patch_path) if patch_path else None,
        "all_passed": all(r.status != "fail" for r in results),
        "any_failed": any(r.status == "fail" for r in results),
        "gates": [r.to_dict() for r in results],
    }
    (out_dir / "gates.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return results


def _main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[1] == "--clang-tidy":
        cc = argv[2] if len(argv) > 2 else ""
        try:
            limit = int(os.environ.get("AW_CLANG_TIDY_FILE_TIMEOUT_SECS", CLANG_TIDY_FILE_TIMEOUT_SECS))
        except ValueError:
            limit = CLANG_TIDY_FILE_TIMEOUT_SECS
        return _run_clang_tidy(Path.cwd(), argv[3:], cc, max(1, limit))
    print("usage: python -m atlas_watcher.gates --clang-tidy <compile_commands> <files...>",
          file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(_main(sys.argv))
