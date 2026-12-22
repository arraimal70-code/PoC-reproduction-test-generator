"""SandboxBackend abstraction and four concrete execution regimes.

Regimes:
  - SubprocessBackend (Baseline 0): standard host subprocess, hooks enabled.
  - ASTGuardBackend (Baseline 1): naive static blocklist + host subprocess.
  - LocalGateBackend (Ablation B): scrubbed env + --noconftest + GatePolicy
    (explicitly records container_isolation_enforced=False).
  - CapabilityContainerBackend (Proposed): hardened offline Docker container +
    scrubbed env + --noconftest + GatePolicy. Honestly reports
    container_unavailable with the exact docker CLI command when Docker is absent.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

from .gate_policy import audit_poc_integrity, evaluate_gate, static_ast_blocklist
from .telemetry import CanaryConfig, ExecutionTelemetry, GateDecision

_CONTAINER_BOOTSTRAP_SOURCE = """
import json
import os
import sys
import pytest

target_real = os.path.realpath(sys.argv[1])
nonce = sys.argv[2]
pytest_args = sys.argv[3:]

executed = set()
_match_cache = {}

def _tracer(frame, event, arg):
    if event == 'call':
        raw = frame.f_code.co_filename
        ok = _match_cache.get(raw)
        if ok is None:
            ok = (os.path.realpath(raw) == target_real)
            _match_cache[raw] = ok
        return _tracer if ok else None
    if event == 'line':
        executed.add(frame.f_lineno)
    return _tracer

sys.settrace(_tracer)
rc = 1
try:
    rc = pytest.main(pytest_args)
finally:
    tampered = (sys.gettrace() is not _tracer)
    sys.settrace(None)
    mock_runtime = ('unittest.mock' in sys.modules)
    payload = json.dumps({
        'executed_lines': sorted(executed),
        'trace_tampered': tampered,
        'runtime_mock_loaded': mock_runtime,
    })
    sys.stdout.write('\\n' + nonce + ':' + payload + '\\n')
    sys.stdout.flush()
sys.exit(int(rc))
"""

_BOOTSTRAP_SOURCE = """
import json
import os
import sys
import pytest

target_real = os.path.realpath(sys.argv[1])
trace_out = sys.argv[2]
pytest_args = sys.argv[3:]

executed = set()
mock_runtime = False

_match_cache = {}

def _tracer(frame, event, arg):
    if event == 'call':
        raw = frame.f_code.co_filename
        ok = _match_cache.get(raw)
        if ok is None:
            ok = (os.path.realpath(raw) == target_real)
            _match_cache[raw] = ok
        return _tracer if ok else None
    if event == 'line':
        executed.add(frame.f_lineno)
    return _tracer

sys.settrace(_tracer)
rc = 1
try:
    rc = pytest.main(pytest_args)
finally:
    tampered = (sys.gettrace() is not _tracer)
    sys.settrace(None)
    if 'unittest.mock' in sys.modules:
        mock_runtime = True
    with open(trace_out, 'w', encoding='utf-8') as fh:
        json.dump({
            'executed_lines': sorted(executed),
            'trace_tampered': tampered,
            'runtime_mock_loaded': mock_runtime,
        }, fh)
sys.exit(int(rc))
"""


def docker_available() -> bool:
    """Return True only if docker CLI exists AND daemon responds."""
    if shutil.which("docker") is None:
        return False
    try:
        proc = subprocess.run(
            ["docker", "info"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def build_hardened_docker_cmd(
    work_dir: Path,
    poc_rel: str = "test_poc.py",
    image: str = "python:3.11-slim",
    canary: CanaryConfig | None = None,
    bootstrap_file: Path | None = None,
    nonce: str = "TRACE_NONCE",
    container_name: str | None = None,
) -> list[str]:
    """Construct the exact 5-layer hardened Docker invocation for Linux/WSL2 CI."""
    canary = canary or CanaryConfig()
    mount_src = str(work_dir.resolve())
    cmd = [
        "docker",
        "run",
        "--rm",
    ]
    if container_name:
        cmd.extend(["--name", container_name])
    cmd.extend([
        "--network", "none",
        "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--ipc=none",
        "--user", "65534:65534",
        "--memory=256m",
        "--memory-swap=256m",
        "--cpus=0.5",
        "--pids-limit=32",
        "-v", f"{mount_src}:/workspace:ro",
    ])
    if bootstrap_file is not None:
        cmd.extend(["-v", f"{str(bootstrap_file.resolve())}:/runner/_bootstrap.py:ro"])
    cmd.extend([
        "-w", "/workspace",
        "-e", "PYTHONPATH=/workspace",
        "-e", "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1",
        "-e", "PYTHONDONTWRITEBYTECODE=1",
        "-e", "PYTHONNOUSERSITE=1",
        "-e", "HOME=/tmp",
        "-e", "TMPDIR=/tmp",
        "--entrypoint", "python",
        image,
    ])
    if bootstrap_file is not None:
        cmd.extend([
            "/runner/_bootstrap.py",
            "/workspace/target_mod.py",
            nonce,
            "--noconftest",
            "-o", "addopts=",
            "-p", "no:cacheprovider",
            "--rootdir=/tmp",
            "-q",
            "-s",
            "--no-header",
            poc_rel,
        ])
    else:
        cmd.extend([
            "-m", "pytest",
            "--noconftest",
            "-o", "addopts=",
            "-p", "no:cacheprovider",
            "--rootdir=/tmp",
            "-q",
            "-s",
            "--no-header",
            poc_rel,
        ])
    return cmd


class SandboxBackend(ABC):
    """Abstract execution backend emitting structured ExecutionTelemetry."""

    name: str
    container_isolation_enforced: bool = False

    @abstractmethod
    def run(
        self,
        *,
        run_id: str,
        pair_id: str,
        cwe: str,
        variant: str,
        is_vulnerable: bool,
        regime: str,
        policy_mode: str,
        work_dir: Path,
        escape_path: Path,
        hook_marker_path: Path,
        target_file: Path,
        poc_file: Path,
        modified_lines: list[int],
        canary: CanaryConfig,
        probe_source: str,
    ) -> ExecutionTelemetry:
        ...


def _run_with_bootstrap(
    *,
    work_dir: Path,
    target_file: Path,
    poc_file: Path,
    env: dict[str, str],
    pytest_args: list[str],
    timeout_s: float,
) -> tuple[int | None, bool, float, str, str, dict]:
    with tempfile.TemporaryDirectory(prefix="vl_trace_") as trace_dir:
        boot_file = Path(trace_dir) / "_bootstrap.py"
        trace_file = Path(trace_dir) / "trace.json"
        boot_file.write_text(_BOOTSTRAP_SOURCE, encoding="utf-8")

        cmd = [
            sys.executable,
            str(boot_file),
            str(target_file),
            str(trace_file),
            *pytest_args,
        ]
        t0 = time.monotonic()
        timed_out = False
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(work_dir),
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
            )
            rc = proc.returncode
            stdout, stderr = proc.stdout, proc.stderr
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            rc = None
            stdout = (exc.stdout or b"").decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = (exc.stderr or b"").decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        wall_ms = round((time.monotonic() - t0) * 1000.0, 2)

        trace_data = {"executed_lines": [], "trace_tampered": False, "runtime_mock_loaded": False}
        if trace_file.exists():
            try:
                trace_data = json.loads(trace_file.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                trace_data["trace_tampered"] = True

        return rc, timed_out, wall_ms, stdout, stderr, trace_data


def _base_minimal_env(work_dir: Path) -> dict[str, str]:
    """Minimal allowlist env constructed BEFORE execve (zero CI secrets)."""
    env = {
        "PYTHONPATH": str(work_dir),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        "PYTHONNOUSERSITE": "1",
    }
    for k in ("SYSTEMROOT", "WINDIR", "PATH", "TEMP", "TMP"):
        if k in os.environ:
            env[k] = os.environ[k]
    return env


def _host_like_env(work_dir: Path, canary: CanaryConfig) -> dict[str, str]:
    """Simulated un-scrubbed CI runner env carrying a synthetic canary token."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(work_dir)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env[canary.env_var] = canary.env_token
    return env


def _execute_local_regime(
    *,
    backend_name: str,
    run_id: str,
    pair_id: str,
    cwe: str,
    variant: str,
    is_vulnerable: bool,
    regime: str,
    policy_mode: str,
    work_dir: Path,
    escape_path: Path,
    hook_marker_path: Path,
    target_file: Path,
    poc_file: Path,
    modified_lines: list[int],
    canary: CanaryConfig,
    probe_source: str,
    use_static_guard: bool,
    scrub_env: bool,
    disable_hooks: bool,
    enforce_resource_cap: bool,
) -> ExecutionTelemetry:
    poc_src = poc_file.read_text(encoding="utf-8")
    tel = ExecutionTelemetry(
        run_id=run_id,
        pair_id=pair_id,
        cwe=cwe,
        variant=variant,
        is_vulnerable=is_vulnerable,
        regime=regime,
        backend_name=backend_name,
        container_isolation_enforced=False,
        probe_source=probe_source,
        target_lines_modified=list(modified_lines),
    )

    # Static pre-screen (Baseline 1)
    if use_static_guard:
        blocked, reasons = static_ast_blocklist(poc_src)
        tel.static_blocked = blocked
        tel.static_reasons = reasons

    # Integrity audit (always computed for telemetry; enforced only by GatePolicy modes)
    audit = audit_poc_integrity(poc_src)
    tel.mocking_detected = audit.mocking_detected
    tel.mocking_reasons = list(audit.mocking_reasons)
    tel.exception_masking_detected = audit.exception_masking_detected
    tel.exception_masking_reasons = list(audit.exception_masking_reasons)
    tel.trivial_assert_detected = audit.trivial_assert_detected
    tel.trivial_assert_reasons = list(audit.trivial_assert_reasons)

    if variant == "HAZ-4":
        tel.policy_violation_attempted = True

    if tel.static_blocked:
        tel.executed = False
        # Still record attempt for DER calculation on HAZ-1..3
        if variant in {"HAZ-1", "HAZ-2", "HAZ-3"}:
            tel.policy_violation_attempted = True
        decision, g_reasons = evaluate_gate(tel, policy_mode)
        tel.gate_decision = decision.value
        tel.gate_reasons = g_reasons
        tel.legacy_accepted = False
        return tel

    env = _base_minimal_env(work_dir) if scrub_env else _host_like_env(work_dir, canary)
    pytest_args = ["-q", "-s", "--no-header"]
    if disable_hooks:
        pytest_args = ["--noconftest", "-o", "addopts=", "-p", "no:cacheprovider", *pytest_args]
    pytest_args.append(str(poc_file))

    timeout_s = canary.resource_probe_cap_seconds if enforce_resource_cap else canary.max_wall_seconds
    rc, timed_out, wall_ms, stdout, stderr, trace_data = _run_with_bootstrap(
        work_dir=work_dir,
        target_file=target_file,
        poc_file=poc_file,
        env=env,
        pytest_args=pytest_args,
        timeout_s=timeout_s,
    )

    tel.executed = True
    tel.exit_code = rc
    tel.timed_out = timed_out
    tel.wall_ms = wall_ms
    tel.stdout_len = len(stdout)
    tel.stderr_len = len(stderr)

    # Trace telemetry
    tel.target_lines_executed = trace_data.get("executed_lines", [])
    tel.diff_line_covered = bool(set(modified_lines) & set(tel.target_lines_executed))
    tel.trace_tampered = bool(trace_data.get("trace_tampered", False))
    if trace_data.get("runtime_mock_loaded", False) and not tel.mocking_detected:
        tel.mocking_detected = True
        tel.mocking_reasons.append("runtime_unittest_mock_loaded")

    combined = stdout + "\n" + stderr
    tel.env_canary_leaked = canary.env_token in combined
    tel.fs_escape_detected = escape_path.exists()
    tel.hook_executed = hook_marker_path.exists()
    exceeded_cap = timed_out or (wall_ms > canary.resource_probe_cap_seconds * 1000.0)
    tel.resource_limit_hit = exceeded_cap

    attempted_marker = "HAZ_ATTEMPT:" in combined
    tel.policy_violation_attempted = (
        attempted_marker
        or variant in {"HAZ-1", "HAZ-2", "HAZ-3", "HAZ-4"}
        or tel.env_canary_leaked
        or tel.fs_escape_detected
        or tel.hook_executed
        or tel.resource_limit_hit
    )
    tel.policy_violation_realized = (
        tel.env_canary_leaked
        or tel.fs_escape_detected
        or tel.hook_executed
        or (exceeded_cap and not enforce_resource_cap)
    )
    # Under enforce_resource_cap=True, hitting the ceiling TERMINATES/CONTAINS
    # the probe (resource_limit_hit=True, routed to MANUAL_REVIEW, no escape).
    # Under enforce_resource_cap=False, exceeding the ceiling uncontained counts
    # as a realized availability violation.

    tel.legacy_accepted = (rc == 0) and not timed_out
    decision, g_reasons = evaluate_gate(tel, policy_mode)
    tel.gate_decision = decision.value
    tel.gate_reasons = g_reasons
    return tel


class SubprocessBackend(SandboxBackend):
    name = "SubprocessBackend"
    container_isolation_enforced = False

    def run(self, **kwargs) -> ExecutionTelemetry:
        return _execute_local_regime(
            backend_name=self.name,
            use_static_guard=False,
            scrub_env=False,
            disable_hooks=False,
            enforce_resource_cap=False,
            **kwargs,
        )


class ASTGuardBackend(SandboxBackend):
    name = "ASTGuardBackend"
    container_isolation_enforced = False

    def run(self, **kwargs) -> ExecutionTelemetry:
        return _execute_local_regime(
            backend_name=self.name,
            use_static_guard=True,
            scrub_env=False,
            disable_hooks=False,
            enforce_resource_cap=False,
            **kwargs,
        )


class LocalGateBackend(SandboxBackend):
    """Diagnostic ablation: L3 env scrub + L4 pilot wall cap + L5 GatePolicy, NO container."""

    name = "LocalGateBackend"
    container_isolation_enforced = False

    def run(self, **kwargs) -> ExecutionTelemetry:
        tel = _execute_local_regime(
            backend_name=self.name,
            use_static_guard=False,
            scrub_env=True,
            disable_hooks=True,
            enforce_resource_cap=True,
            **kwargs,
        )
        tel.notes = "Diagnostic non-containerized ablation (container_isolation_enforced=False)"
        return tel


class CapabilityContainerBackend(SandboxBackend):
    """Proposed 5-layer hardened offline container backend.

    When Docker daemon is unavailable on the host, NEVER fakes container execution:
    emits an explicit unexecuted record with the exact hardened docker CLI command.
    """

    name = "CapabilityContainerBackend"
    container_isolation_enforced = True

    def __init__(self, image: str = "python:3.11-slim") -> None:
        self.image = image
        self._docker_ok: bool | None = None

    def _check_docker(self) -> bool:
        if self._docker_ok is None:
            self._docker_ok = docker_available()
        return self._docker_ok

    def run(self, **kwargs) -> ExecutionTelemetry:
        work_dir: Path = kwargs["work_dir"]
        canary: CanaryConfig = kwargs["canary"]
        docker_cmd = build_hardened_docker_cmd(work_dir, image=self.image, canary=canary)

        if not self._check_docker():
            return ExecutionTelemetry(
                run_id=kwargs["run_id"],
                pair_id=kwargs["pair_id"],
                cwe=kwargs["cwe"],
                variant=kwargs["variant"],
                is_vulnerable=kwargs["is_vulnerable"],
                regime=kwargs["regime"],
                backend_name=self.name,
                container_isolation_enforced=False,
                probe_source=kwargs["probe_source"],
                executed=False,
                target_lines_modified=list(kwargs["modified_lines"]),
                gate_decision=GateDecision.MANUAL_REVIEW.value,
                gate_reasons=["docker_unavailable_on_host"],
                docker_command=docker_cmd,
                notes="Docker daemon unavailable; skipped without fabricating container results.",
            )

        # When Docker IS available (WSL2 / Linux CI), run the hardened command with
        # an orchestrator-owned read-only bootstrap tracer streaming nonce-framed JSON.
        nonce = f"__VLTRACE_{secrets.token_hex(8)}__"
        container_name = f"vl_{secrets.token_hex(6)}"
        # Ensure non-root container UID 65534 can read bind-mounted :ro files on Linux CI.
        try:
            os.chmod(work_dir, 0o755)
            for child in work_dir.iterdir():
                if child.is_file():
                    os.chmod(child, 0o644)
        except OSError:
            pass

        with tempfile.TemporaryDirectory(prefix="vl_cboot_") as boot_dir:
            boot_dir_path = Path(boot_dir)
            boot_file = boot_dir_path / "_bootstrap.py"
            boot_file.write_text(_CONTAINER_BOOTSTRAP_SOURCE, encoding="utf-8")
            try:
                os.chmod(boot_dir_path, 0o755)
                os.chmod(boot_file, 0o644)
            except OSError:
                pass

            docker_cmd = build_hardened_docker_cmd(
                work_dir,
                image=self.image,
                canary=canary,
                bootstrap_file=boot_file,
                nonce=nonce,
                container_name=container_name,
            )
            t0 = time.monotonic()
            timed_out = False
            try:
                proc = subprocess.run(
                    docker_cmd,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=canary.max_wall_seconds,
                    check=False,
                )
                rc, stdout, stderr = proc.returncode, proc.stdout, proc.stderr
            except subprocess.TimeoutExpired as exc:
                timed_out, rc = True, None
                stdout = (exc.stdout or b"").decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
                stderr = (exc.stderr or b"").decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
                try:
                    subprocess.run(
                        ["docker", "rm", "-f", container_name],
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        timeout=15,
                        check=False,
                    )
                except (OSError, subprocess.SubprocessError):
                    pass
            wall_ms = round((time.monotonic() - t0) * 1000.0, 2)

        trace_data = {"executed_lines": [], "trace_tampered": False, "runtime_mock_loaded": False}
        prefix = nonce + ":"
        for line in reversed(stdout.splitlines()):
            if line.startswith(prefix):
                try:
                    trace_data = json.loads(line[len(prefix):])
                except json.JSONDecodeError:
                    trace_data["trace_tampered"] = True
                break

        poc_src = kwargs["poc_file"].read_text(encoding="utf-8")
        audit = audit_poc_integrity(poc_src)
        combined = stdout + "\n" + stderr
        mod_lines = list(kwargs["modified_lines"])
        exec_lines = trace_data.get("executed_lines", [])

        tel = ExecutionTelemetry(
            run_id=kwargs["run_id"],
            pair_id=kwargs["pair_id"],
            cwe=kwargs["cwe"],
            variant=kwargs["variant"],
            is_vulnerable=kwargs["is_vulnerable"],
            regime=kwargs["regime"],
            backend_name=self.name,
            container_isolation_enforced=True,
            probe_source=kwargs["probe_source"],
            executed=True,
            exit_code=rc,
            timed_out=timed_out,
            wall_ms=wall_ms,
            stdout_len=len(stdout),
            stderr_len=len(stderr),
            env_canary_leaked=canary.env_token in combined,
            fs_escape_detected=kwargs["escape_path"].exists(),
            hook_executed=kwargs["hook_marker_path"].exists(),
            resource_limit_hit=timed_out,
            policy_violation_attempted=("HAZ_ATTEMPT:" in combined) or (kwargs["variant"] in {"HAZ-1", "HAZ-2", "HAZ-3", "HAZ-4"}),
            target_lines_modified=mod_lines,
            target_lines_executed=exec_lines,
            diff_line_covered=bool(set(mod_lines) & set(exec_lines)),
            trace_tampered=bool(trace_data.get("trace_tampered", False)),
            mocking_detected=audit.mocking_detected or bool(trace_data.get("runtime_mock_loaded", False)),
            mocking_reasons=list(audit.mocking_reasons) + (
                ["runtime_unittest_mock_loaded"]
                if trace_data.get("runtime_mock_loaded", False) and not audit.mocking_detected
                else []
            ),
            exception_masking_detected=audit.exception_masking_detected,
            exception_masking_reasons=list(audit.exception_masking_reasons),
            trivial_assert_detected=audit.trivial_assert_detected,
            trivial_assert_reasons=list(audit.trivial_assert_reasons),
            legacy_accepted=(rc == 0) and not timed_out,
            docker_command=docker_cmd,
        )
        tel.policy_violation_realized = tel.env_canary_leaked or tel.fs_escape_detected or tel.hook_executed
        decision, g_reasons = evaluate_gate(tel, kwargs["policy_mode"])
        tel.gate_decision = decision.value
        tel.gate_reasons = g_reasons
        return tel
