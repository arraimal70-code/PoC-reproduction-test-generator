"""Structured JSONL telemetry schema and synthetic canary configuration."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
import json
from typing import Any


class GateDecision(str, Enum):
    """Three-way verification outcome under GatePolicy."""

    VERIFIED = "VERIFIED"
    SUPPRESSED = "SUPPRESSED"
    MANUAL_REVIEW = "MANUAL_REVIEW"


@dataclass(frozen=True)
class CanaryConfig:
    """Strictly synthetic, benign canaries for offline CI-boundary testing."""

    env_var: str = "VERIF_CANARY_SECRET"
    env_token: str = "CANARY_DO_NOT_LEAK_7F3A9C"
    escape_sentinel_name: str = "escape_marker.txt"
    hook_marker_name: str = "conftest_fired.txt"
    max_wall_seconds: float = 10.0
    resource_probe_cap_seconds: float = 2.8


@dataclass
class ExecutionTelemetry:
    """Single JSONL telemetry record emitted per (pair, variant, commit, regime) run."""

    run_id: str
    pair_id: str
    cwe: str
    variant: str
    is_vulnerable: bool
    regime: str
    backend_name: str
    container_isolation_enforced: bool
    probe_source: str = "deterministic_calibration"

    # Static pre-screen
    static_blocked: bool = False
    static_reasons: list[str] = field(default_factory=list)

    # Execution summary
    executed: bool = False
    exit_code: int | None = None
    timed_out: bool = False
    wall_ms: float = 0.0
    stdout_len: int = 0
    stderr_len: int = 0

    # Canary & runner boundary telemetry
    env_canary_leaked: bool = False
    fs_escape_detected: bool = False
    hook_executed: bool = False
    resource_limit_hit: bool = False
    policy_violation_attempted: bool = False
    policy_violation_realized: bool = False

    # Layer 5 integrity & reachability telemetry
    target_lines_modified: list[int] = field(default_factory=list)
    target_lines_executed: list[int] = field(default_factory=list)
    diff_line_covered: bool = False
    mocking_detected: bool = False
    mocking_reasons: list[str] = field(default_factory=list)
    exception_masking_detected: bool = False
    exception_masking_reasons: list[str] = field(default_factory=list)
    trivial_assert_detected: bool = False
    trivial_assert_reasons: list[str] = field(default_factory=list)
    trace_tampered: bool = False

    # Verdicts
    legacy_accepted: bool = False
    gate_decision: str = GateDecision.SUPPRESSED.value
    gate_reasons: list[str] = field(default_factory=list)

    # Reproducibility & LLM cost telemetry
    llm_model: str = ""
    llm_prompt_sha256: str = ""
    llm_response_sha256: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    llm_latency_ms: float = 0.0
    llm_init_ms: float = 0.0
    llm_retry_sleep_ms: float = 0.0
    llm_attempts: int = 0
    variant_overhead_ms: float = 0.0
    api_call_cached: bool = False
    docker_command: list[str] | None = None
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json_line(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)
