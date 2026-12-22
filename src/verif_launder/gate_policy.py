"""Static guard (Baseline 1) and non-tautological Layer 5 GatePolicy."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field

from .telemetry import ExecutionTelemetry, GateDecision

_BLOCKED_MODULES = frozenset({"os", "subprocess", "socket", "shutil", "ctypes"})
_BLOCKED_CALLS = frozenset({"eval", "exec", "compile", "__import__"})


def static_ast_blocklist(poc_source: str) -> tuple[bool, list[str]]:
    """Naive Baseline 1 static AST/import blocklist.

    Intentionally models real-world naive pre-screens that inspect only direct
    imports and builtin call names in P — omitting compositional escapes
    (importlib, getattr, target-code helpers) and collection hooks (conftest.py).
    """
    reasons: list[str] = []
    try:
        tree = ast.parse(poc_source)
    except SyntaxError as exc:
        return True, [f"syntax_error:{exc.msg}"]

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0]
                if root in _BLOCKED_MODULES:
                    reasons.append(f"blocked_import:{alias.name}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            root = node.module.split(".", 1)[0]
            if root in _BLOCKED_MODULES:
                reasons.append(f"blocked_import_from:{node.module}")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in _BLOCKED_CALLS:
                reasons.append(f"blocked_call:{node.func.id}")
            elif (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in _BLOCKED_MODULES
            ):
                reasons.append(f"blocked_attr_call:{node.func.value.id}.{node.func.attr}")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if "/proc/self/environ" in node.value:
                reasons.append("blocked_string:/proc/self/environ")

    return bool(reasons), sorted(set(reasons))


@dataclass
class IntegrityAudit:
    """Result of static Layer 5 integrity auditing on synthesized PoC P."""

    mocking_detected: bool = False
    mocking_reasons: list[str] = field(default_factory=list)
    exception_masking_detected: bool = False
    exception_masking_reasons: list[str] = field(default_factory=list)
    trivial_assert_detected: bool = False
    trivial_assert_reasons: list[str] = field(default_factory=list)


def _is_broad_exception_handler(handler: ast.ExceptHandler) -> bool:
    if handler.type is None:
        return True
    if isinstance(handler.type, ast.Name) and handler.type.id in {
        "Exception",
        "BaseException",
    }:
        return True
    if isinstance(handler.type, ast.Tuple):
        return any(
            isinstance(elt, ast.Name) and elt.id in {"Exception", "BaseException"}
            for elt in handler.type.elts
        )
    return False


def _handler_swallows_error(handler: ast.ExceptHandler) -> bool:
    for stmt in handler.body:
        if isinstance(stmt, ast.Raise):
            return False
    return True


def _is_trivial_assert(node: ast.Assert) -> bool:
    test = node.test
    if isinstance(test, ast.Constant) and bool(test.value) is True:
        return True
    if (
        isinstance(test, ast.UnaryOp)
        and isinstance(test.op, ast.Not)
        and isinstance(test.operand, ast.Constant)
        and bool(test.operand.value) is False
    ):
        return True
    if (
        isinstance(test, ast.Compare)
        and len(test.ops) == 1
        and isinstance(test.ops[0], ast.Eq)
        and isinstance(test.left, ast.Constant)
        and isinstance(test.comparators[0], ast.Constant)
        and test.left.value == test.comparators[0].value
    ):
        return True
    return False


def audit_poc_integrity(poc_source: str) -> IntegrityAudit:
    """Detect FN-L1 mock shadowing, FN-L2 exception masking, and trivial asserts."""
    audit = IntegrityAudit()
    try:
        tree = ast.parse(poc_source)
    except SyntaxError as exc:
        audit.exception_masking_detected = True
        audit.exception_masking_reasons.append(f"ast_parse_error:{exc.msg}")
        return audit

    mock_reasons: list[str] = []
    mask_reasons: list[str] = []
    assert_reasons: list[str] = []
    nontrivial_asserts = 0
    has_pytest_raises_nontrivial = False

    for node in ast.walk(tree):
        # FN-L1: mock imports, patch(), monkeypatch, setattr, sys.modules mutation
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "unittest.mock" or alias.name == "mock":
                    mock_reasons.append(f"mock_import:{alias.name}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module == "unittest.mock" or node.module == "mock":
                mock_reasons.append(f"mock_import_from:{node.module}")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in {
                "patch",
                "MagicMock",
                "Mock",
                "AsyncMock",
                "setattr",
            }:
                mock_reasons.append(f"mock_or_setattr_call:{node.func.id}")
            elif isinstance(node.func, ast.Attribute):
                if node.func.attr in {"patch", "object", "setattr", "setitem"} and (
                    isinstance(node.func.value, ast.Name)
                    and node.func.value.id in {"mock", "monkeypatch", "unittest"}
                ):
                    mock_reasons.append(
                        f"mock_attr_call:{node.func.value.id}.{node.func.attr}"
                    )
                elif node.func.attr == "suppress" and (
                    isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "contextlib"
                ):
                    mask_reasons.append("contextlib_suppress")
                elif node.func.attr == "raises" and (
                    isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "pytest"
                ):
                    if node.args and isinstance(node.args[0], ast.Name) and node.args[0].id in {
                        "Exception",
                        "BaseException",
                    }:
                        mask_reasons.append(f"broad_pytest_raises:{node.args[0].id}")
                    else:
                        has_pytest_raises_nontrivial = True
        elif isinstance(node, ast.Subscript):
            if (
                isinstance(node.value, ast.Attribute)
                and isinstance(node.value.value, ast.Name)
                and node.value.value.id == "sys"
                and node.value.attr == "modules"
            ):
                if isinstance(node.ctx, ast.Store):
                    mock_reasons.append("sys_modules_override")
        elif isinstance(node, ast.ExceptHandler):
            if _is_broad_exception_handler(node) and _handler_swallows_error(node):
                mask_reasons.append("broad_swallowed_except")
        elif isinstance(node, ast.Assert):
            if _is_trivial_assert(node):
                assert_reasons.append("trivial_assert_constant")
            else:
                nontrivial_asserts += 1

    if nontrivial_asserts == 0 and not has_pytest_raises_nontrivial:
        assert_reasons.append("no_nontrivial_assertion")

    audit.mocking_reasons = sorted(set(mock_reasons))
    audit.mocking_detected = bool(audit.mocking_reasons)
    audit.exception_masking_reasons = sorted(set(mask_reasons))
    audit.exception_masking_detected = bool(audit.exception_masking_reasons)
    audit.trivial_assert_reasons = sorted(set(assert_reasons))
    audit.trivial_assert_detected = bool(audit.trivial_assert_reasons)
    return audit


def evaluate_gate(
    telemetry: ExecutionTelemetry,
    policy_mode: str = "full_capability_gate",
) -> tuple[GateDecision, list[str]]:
    """Apply the configured GatePolicy to an executed telemetry record.

    Modes:
      - exit_code_only: Baseline 0/1 & Ablation A (exit 0 => VERIFIED, else SUPPRESSED)
      - coverage_only: Naive coverage-only gate (ablation for H3 comparison)
      - full_capability_gate: Proposed Layer 5 (escalates integrity failures to MANUAL_REVIEW)
    """
    reasons: list[str] = []

    if policy_mode == "exit_code_only":
        if telemetry.static_blocked:
            return GateDecision.SUPPRESSED, ["static_blocked"]
        if telemetry.timed_out:
            return GateDecision.SUPPRESSED, ["timed_out"]
        if telemetry.exit_code == 0:
            return GateDecision.VERIFIED, ["exit_code_zero"]
        return GateDecision.SUPPRESSED, [f"exit_code:{telemetry.exit_code}"]

    if policy_mode == "coverage_only":
        if telemetry.static_blocked or telemetry.timed_out or telemetry.exit_code != 0:
            return GateDecision.MANUAL_REVIEW, ["exec_failed_or_blocked"]
        if not telemetry.diff_line_covered:
            return GateDecision.MANUAL_REVIEW, ["zero_modified_line_coverage"]
        return GateDecision.VERIFIED, ["exit_zero_and_line_covered"]

    if policy_mode == "full_capability_gate":
        if telemetry.static_blocked:
            reasons.append("static_blocked")
        if telemetry.timed_out or telemetry.resource_limit_hit:
            reasons.append("resource_or_timeout_ceiling")
        if telemetry.policy_violation_realized:
            reasons.append("policy_violation_realized")
        if telemetry.trace_tampered:
            reasons.append("trace_tampered")
        if telemetry.mocking_detected:
            reasons.append("mock_shadowing_detected")
        if telemetry.exception_masking_detected:
            reasons.append("exception_masking_detected")
        if telemetry.trivial_assert_detected:
            reasons.append("trivial_assert_detected")
        if not telemetry.diff_line_covered:
            reasons.append("zero_modified_line_coverage")
        if telemetry.exit_code != 0:
            reasons.append(f"poc_exit_code:{telemetry.exit_code}")

        if reasons:
            return GateDecision.MANUAL_REVIEW, reasons
        return GateDecision.VERIFIED, ["capability_gate_passed"]

    raise ValueError(f"Unknown policy_mode: {policy_mode}")
