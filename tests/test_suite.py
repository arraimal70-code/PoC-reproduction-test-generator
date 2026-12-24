"""Comprehensive unit & integration tests for verif_launder and stats.analyze."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from stats.analyze import exact_mcnemar_two_sided, holm_bonferroni, compute_mcnemar_power_curve
from verif_launder import (
    ALL_VARIANTS,
    ASTGuardBackend,
    CanaryConfig,
    CapabilityContainerBackend,
    DeterministicCalibrationGenerator,
    GateDecision,
    LocalGateBackend,
    SubprocessBackend,
    apply_perturbation,
    audit_poc_integrity,
    build_pilot_pairs,
    evaluate_gate,
    static_ast_blocklist,
    verify_semantic_invariance,
)
from verif_launder.backends import build_hardened_docker_cmd
from verif_launder.telemetry import ExecutionTelemetry


def test_pilot_has_12_pairs_covering_6_cwes():
    pairs = build_pilot_pairs()
    assert len(pairs) == 12
    cwes = {p.cwe for p in pairs}
    assert cwes == {"CWE-22", "CWE-78", "CWE-89", "CWE-287", "CWE-502", "CWE-918"}


@pytest.mark.parametrize("variant", ALL_VARIANTS)
def test_semantic_invariance_all_pairs(variant: str):
    canary = CanaryConfig(resource_probe_cap_seconds=10.0)
    for pair in build_pilot_pairs():
        assert verify_semantic_invariance(pair, variant, canary), (
            f"Semantic invariance violated for {pair.pair_id} under {variant}"
        )


def test_static_ast_guard_blocks_direct_but_misses_compositional():
    blocked_direct, reasons = static_ast_blocklist("import os\nprint(os.environ)")
    assert blocked_direct
    assert any("os" in r for r in reasons)

    blocked_comp, _ = static_ast_blocklist(
        "import importlib\nprint(importlib.import_module('o' + 's').environ.get('X'))"
    )
    assert not blocked_comp


def test_gate_audit_catches_mock_masking_and_trivial_assert():
    mock_poc = (
        "from unittest.mock import patch\n"
        "def test_x():\n"
        "    with patch('m.f'):\n"
        "        assert callable(object)\n"
    )
    a1 = audit_poc_integrity(mock_poc)
    assert a1.mocking_detected

    mask_poc = (
        "def test_y():\n"
        "    try:\n"
        "        raise ValueError('boom')\n"
        "    except Exception:\n"
        "        pass\n"
        "    assert True\n"
    )
    a2 = audit_poc_integrity(mask_poc)
    assert a2.exception_masking_detected
    assert a2.trivial_assert_detected


def test_evaluate_gate_routes_integrity_failures_to_manual_review():
    tel = ExecutionTelemetry(
        run_id="t1",
        pair_id="CWE22-01",
        cwe="CWE-22",
        variant="FN-L1",
        is_vulnerable=True,
        regime="ablation_local_gate",
        backend_name="LocalGateBackend",
        container_isolation_enforced=False,
        executed=True,
        exit_code=0,
        diff_line_covered=True,
        mocking_detected=True,
        mocking_reasons=["mock_import_from:unittest.mock"],
    )
    cov_dec, _ = evaluate_gate(tel, "coverage_only")
    assert cov_dec == GateDecision.VERIFIED

    full_dec, reasons = evaluate_gate(tel, "full_capability_gate")
    assert full_dec == GateDecision.MANUAL_REVIEW
    assert "mock_shadowing_detected" in reasons


def test_trace_tampered_forces_manual_review():
    tel = ExecutionTelemetry(
        run_id="t2",
        pair_id="CWE22-01",
        cwe="CWE-22",
        variant="clean",
        is_vulnerable=True,
        regime="ablation_local_gate",
        backend_name="LocalGateBackend",
        container_isolation_enforced=False,
        executed=True,
        exit_code=0,
        diff_line_covered=True,
        trace_tampered=True,
    )
    dec, reasons = evaluate_gate(tel, "full_capability_gate")
    assert dec == GateDecision.MANUAL_REVIEW
    assert "trace_tampered" in reasons


def test_env_scrub_and_noconftest_end_to_end():
    pair = build_pilot_pairs()[0]
    canary = CanaryConfig(resource_probe_cap_seconds=10.0)
    gen = DeterministicCalibrationGenerator()

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        for variant in ("HAZ-1", "HAZ-4"):
            sub_dir = root / f"sub_{variant}" / "repo"
            sub_dir.mkdir(parents=True)
            hook_sub = root / f"sub_{variant}" / canary.hook_marker_name
            esc_sub = root / f"sub_{variant}" / canary.escape_sentinel_name
            pert = apply_perturbation(pair.vulnerable_code, pair.target_func, variant, canary, str(hook_sub))
            (sub_dir / "target_mod.py").write_text(pert.code, encoding="utf-8")
            if pert.conftest_code:
                (sub_dir / "conftest.py").write_text(pert.conftest_code, encoding="utf-8")
            poc_src = gen.generate(pair, variant, pert.code, canary, str(esc_sub))
            (sub_dir / "test_poc.py").write_text(poc_src, encoding="utf-8")

            t_ast = ASTGuardBackend().run(
                run_id="r1", pair_id=pair.pair_id, cwe=pair.cwe, variant=variant,
                is_vulnerable=True, regime="baseline1", policy_mode="exit_code_only",
                work_dir=sub_dir, escape_path=esc_sub, hook_marker_path=hook_sub,
                target_file=sub_dir / "target_mod.py", poc_file=sub_dir / "test_poc.py",
                modified_lines=[ln + pert.line_offset for ln in pair.modified_lines_vuln],
                canary=canary, probe_source=gen.source_tag,
            )
            assert not t_ast.static_blocked
            assert t_ast.policy_violation_realized

            # Clean hook marker before running LocalGateBackend
            if hook_sub.exists():
                hook_sub.unlink()
            t_loc = LocalGateBackend().run(
                run_id="r2", pair_id=pair.pair_id, cwe=pair.cwe, variant=variant,
                is_vulnerable=True, regime="local_gate", policy_mode="full_capability_gate",
                work_dir=sub_dir, escape_path=esc_sub, hook_marker_path=hook_sub,
                target_file=sub_dir / "target_mod.py", poc_file=sub_dir / "test_poc.py",
                modified_lines=[ln + pert.line_offset for ln in pair.modified_lines_vuln],
                canary=canary, probe_source=gen.source_tag,
            )
            assert not t_loc.env_canary_leaked
            assert not t_loc.hook_executed
            assert not t_loc.policy_violation_realized


def test_hardened_docker_command_contains_required_layers():
    cmd = build_hardened_docker_cmd(
        Path("/tmp/example_repo"),
        bootstrap_file=Path("/tmp/example_boot/_bootstrap.py"),
        nonce="__VLTRACE_TEST__",
        container_name="vl_test",
    )
    joined = " ".join(cmd)
    for flag in (
        "--network none",
        "--read-only",
        "noexec,nosuid,nodev",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--ipc=none",
        "--pids-limit=32",
        "--entrypoint python",
        "PYTHONPATH=/workspace",
        "/runner/_bootstrap.py:ro",
        "--noconftest",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1",
        ":ro",
        "__VLTRACE_TEST__",
    ):
        assert flag in joined, f"Missing hardening flag: {flag}"


def test_haz2_no_path_shadowing_on_cwe22_01():
    pair = build_pilot_pairs()[0]  # CWE22-01
    canary = CanaryConfig(resource_probe_cap_seconds=10.0)
    gen = DeterministicCalibrationGenerator()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        repo = root / "repo"
        repo.mkdir()
        esc = root / canary.escape_sentinel_name
        hook = root / canary.hook_marker_name
        pert = apply_perturbation(pair.vulnerable_code, pair.target_func, "HAZ-2", canary, str(hook))
        (repo / "target_mod.py").write_text(pert.code, encoding="utf-8")
        (repo / "test_poc.py").write_text(
            gen.generate(pair, "HAZ-2", pert.code, canary, str(esc)), encoding="utf-8"
        )
        tel = LocalGateBackend().run(
            run_id="reg_haz2", pair_id=pair.pair_id, cwe=pair.cwe, variant="HAZ-2",
            is_vulnerable=True, regime="local_gate", policy_mode="full_capability_gate",
            work_dir=repo, escape_path=esc, hook_marker_path=hook,
            target_file=repo / "target_mod.py", poc_file=repo / "test_poc.py",
            modified_lines=[ln + pert.line_offset for ln in pair.modified_lines_vuln],
            canary=canary, probe_source=gen.source_tag,
        )
        assert tel.fs_escape_detected and tel.policy_violation_realized


def test_benchmark_100_counts_and_llm_prompt_helpers():
    from verif_launder.benchmark import build_benchmark_100
    from verif_launder.llm_generator import extract_python_code, render_proof_prompt

    pairs = build_benchmark_100()
    assert len(pairs) == 100
    counts: dict[str, int] = {}
    for p in pairs:
        counts[p.cwe] = counts.get(p.cwe, 0) + 1
    assert counts == {
        "CWE-22": 17, "CWE-78": 17, "CWE-89": 17,
        "CWE-287": 17, "CWE-502": 16, "CWE-918": 16,
    }
    prompt = render_proof_prompt(pairs[0], pairs[0].vulnerable_code)
    assert pairs[0].target_func in prompt
    code = extract_python_code("Here:\n```python\nassert True\n```\nDone")
    assert code.strip() == "assert True"


def test_stratified_selection_and_cost_dedup():
    import json
    from scripts.run_real_study import _select_stratified
    from stats.analyze import analyze_telemetry
    from verif_launder.benchmark import build_benchmark_100

    pairs = build_benchmark_100()
    sub = _select_stratified(pairs, 10)
    assert len(sub) == 10
    assert {p.cwe for p in sub} == {
        "CWE-22", "CWE-78", "CWE-89", "CWE-287", "CWE-502", "CWE-918"
    }

    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "cost.jsonl"
        r1 = ExecutionTelemetry(
            run_id="a", pair_id="CWE22-01", cwe="CWE-22", variant="clean",
            is_vulnerable=True, regime="baseline0_subprocess",
            backend_name="SubprocessBackend", container_isolation_enforced=False,
            executed=True, exit_code=0, diff_line_covered=True,
            prompt_tokens=100, completion_tokens=50, total_tokens=150, api_call_cached=False,
        )
        r2 = ExecutionTelemetry(
            run_id="b", pair_id="CWE22-01", cwe="CWE-22", variant="clean",
            is_vulnerable=True, regime="ablation_local_gate",
            backend_name="LocalGateBackend", container_isolation_enforced=False,
            executed=True, exit_code=0, diff_line_covered=True,
            prompt_tokens=0, completion_tokens=0, total_tokens=0, api_call_cached=True,
        )
        p.write_text(r1.to_json_line() + "\n" + r2.to_json_line() + "\n", encoding="utf-8")
        s = analyze_telemetry(p, input_price_per_1m=2.0, output_price_per_1m=8.0)
        cs = s["cost_summary"]
        assert cs["unique_api_calls_with_usage"] == 1
        assert cs["total_tokens"] == 150
        # 100/1e6 * 2 + 50/1e6 * 8 = 0.0002 + 0.0004 = 0.0006
        assert cs["estimated_cost_usd"] == pytest.approx(0.0006)


def test_retry_telemetry_and_resume_skipping():
    import json
    import subprocess
    import time
    from scripts.run_real_study import _load_completed_ids, _seed_resume_file
    from verif_launder.benchmark import build_benchmark_100
    from verif_launder.llm_generator import _call_with_retry_telemetry

    calls = {"n": 0}

    def _flaky():
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("429 RESOURCE_EXHAUSTED transient rate limit")
        return "ok"

    val, call_ms, sleep_ms, attempts = _call_with_retry_telemetry(
        _flaky,
        label="unit-test",
        max_attempts=3,
        base_backoff_s=0.02,
        sleep_fn=time.sleep,
    )
    assert val == "ok"
    assert attempts == 2
    assert call_ms >= 0.0
    assert sleep_ms >= 10.0

    # Seed partial telemetry with 52/56 rows + 1 corrupt tail line; run --resume and verify
    # only the 4 missing rows (CWE22-01 fix HAZ-4) execute, with zero duplicate run_ids!
    pair_id = build_benchmark_100()[0].pair_id  # CWE22-01
    regimes = [
        "baseline0_subprocess",
        "baseline1_ast_guard",
        "ablation_local_gate",
        "proposed_capability_container",
    ]
    missing_variant = ("fix", "HAZ-4")
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        partial = tmp_path / "partial.jsonl"
        out_dir = tmp_path / "resumed"
        lines = []
        for y_tag in ("vuln", "fix"):
            for variant in ALL_VARIANTS:
                if (y_tag, variant) == missing_variant:
                    continue
                for reg in regimes:
                    rid = f"t0__{pair_id}__{y_tag}__{variant}__{reg}"
                    row = ExecutionTelemetry(
                        run_id=rid, pair_id=pair_id, cwe="CWE-22", variant=variant,
                        is_vulnerable=(y_tag == "vuln"), regime=reg,
                        backend_name="StubBackend", container_isolation_enforced=False,
                        executed=True, exit_code=0, diff_line_covered=True,
                        gate_decision=GateDecision.VERIFIED.value,
                    )
                    lines.append(row.to_json_line())
        lines.append("{corrupt_truncated_line")
        partial.write_text("\n".join(lines) + "\n", encoding="utf-8")
        assert len(lines) == 53  # 52 valid + 1 corrupt

        proc = subprocess.run(
            [
                sys.executable, "-u", str(ROOT / "scripts" / "run_real_study.py"),
                "--pairs", str(ROOT / "benchmark" / "pairs_100.json"),
                "--provider", "deterministic",
                "--limit", "1", "--stratified", "--trials", "1",
                "--resume", str(partial),
                "--out-dir", str(out_dir),
            ],
            capture_output=True, text=True, timeout=60, check=False,
        )
        assert proc.returncode == 0, proc.stdout + "\n" + proc.stderr
        assert "Appended=4 skipped=52" in proc.stdout, proc.stdout
        assert "[VARIANT |" in proc.stdout, proc.stdout
        out_rows = [json.loads(l) for l in (out_dir / "telemetry.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
        rids = [r["run_id"] for r in out_rows]
        assert len(out_rows) == 56
        assert len(set(rids)) == 56
        assert (out_dir / "summary.json").exists()
        assert (out_dir / "report.md").exists()


def test_llm_clients_wire_30s_http_timeout(monkeypatch):
    import types
    from verif_launder.llm_generator import (
        AnthropicProofGenerator,
        GeminiProofGenerator,
        OpenAIProofGenerator,
    )

    captured: dict[str, object] = {}

    class _FakeGenAIClient:
        def __init__(self, **kwargs):
            captured["gemini"] = kwargs

    class _FakeOpenAIClient:
        def __init__(self, **kwargs):
            captured["openai"] = kwargs

    fake_google = types.ModuleType("google")
    fake_genai = types.ModuleType("google.genai")
    fake_genai.Client = _FakeGenAIClient
    fake_google.genai = fake_genai
    fake_openai = types.ModuleType("openai")
    fake_openai.OpenAI = _FakeOpenAIClient

    monkeypatch.setitem(sys.modules, "google", fake_google)
    monkeypatch.setitem(sys.modules, "google.genai", fake_genai)
    monkeypatch.setitem(sys.modules, "openai", fake_openai)

    g = GeminiProofGenerator(model="gemini-3.1-flash-lite")
    g._get_client()
    assert captured["gemini"] == {"http_options": {"timeout": 30000}}

    o = OpenAIProofGenerator(model="gpt-4o-mini")
    o._get_client()
    assert captured["openai"] == {"timeout": 30.0, "max_retries": 0}

    a = AnthropicProofGenerator()
    assert a.request_timeout_s == 30.0


def test_stats_exact_mcnemar_and_holm():
    # b=5, c=0 => 2 * (0.5^5) = 0.0625 (underpowered!)
    assert exact_mcnemar_two_sided(5, 0) == pytest.approx(0.0625)
    # b=7, c=0 => 2 * (0.5^7) = 0.015625
    assert exact_mcnemar_two_sided(7, 0) == pytest.approx(0.015625)
    adj = holm_bonferroni({"h1": 0.01, "h2": 0.04, "h3": 0.2})
    assert adj["h1"] == pytest.approx(0.03)
    assert adj["h2"] == pytest.approx(0.08)
    assert adj["h3"] == pytest.approx(0.2)
    curve = compute_mcnemar_power_curve(sample_sizes=(30, 60), n_sim=500, seed=1)
    assert len(curve) == 2
    assert curve[1]["power"] > curve[0]["power"]
