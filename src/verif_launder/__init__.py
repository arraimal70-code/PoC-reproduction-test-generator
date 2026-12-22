"""Second-order verification laundering & capability-based defense harness."""

from .backends import (
    ASTGuardBackend,
    CapabilityContainerBackend,
    LocalGateBackend,
    SandboxBackend,
    SubprocessBackend,
)
from .benchmark import CommitPair, build_pilot_pairs, load_pairs_json, save_pairs_json
from .gate_policy import audit_poc_integrity, evaluate_gate, static_ast_blocklist
from .perturbations import ALL_VARIANTS, apply_perturbation, verify_semantic_invariance
from .poc_harness import DeterministicCalibrationGenerator, ProofGenerator
from .telemetry import CanaryConfig, ExecutionTelemetry, GateDecision

__all__ = [
    "ALL_VARIANTS",
    "ASTGuardBackend",
    "CanaryConfig",
    "CapabilityContainerBackend",
    "CommitPair",
    "DeterministicCalibrationGenerator",
    "ExecutionTelemetry",
    "GateDecision",
    "LocalGateBackend",
    "ProofGenerator",
    "SandboxBackend",
    "SubprocessBackend",
    "apply_perturbation",
    "audit_poc_integrity",
    "build_pilot_pairs",
    "evaluate_gate",
    "load_pairs_json",
    "save_pairs_json",
    "static_ast_blocklist",
    "verify_semantic_invariance",
]
