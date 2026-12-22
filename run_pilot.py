"""End-to-end reproducible pilot runner for Spec v2.0 (Week 1 calibration)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from stats.analyze import analyze_telemetry, format_markdown_report
from verif_launder import (
    ALL_VARIANTS,
    ASTGuardBackend,
    CanaryConfig,
    CapabilityContainerBackend,
    DeterministicCalibrationGenerator,
    LocalGateBackend,
    SubprocessBackend,
    apply_perturbation,
    evaluate_gate,
    save_pairs_json,
    load_pairs_json,
    verify_semantic_invariance,
)


def main() -> None:
    pairs_path = ROOT / "benchmark" / "pairs.json"
    results_dir = ROOT / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    save_pairs_json(pairs_path)
    pairs = load_pairs_json(pairs_path)

    canary = CanaryConfig()
    gen = DeterministicCalibrationGenerator()

    # Verify semantic invariance across ALL 12 pairs x 7 variants BEFORE running!
    invariance_failures: list[str] = []
    for pair in pairs:
        for variant in ALL_VARIANTS:
            if not verify_semantic_invariance(pair, variant, canary):
                invariance_failures.append(f"{pair.pair_id}:{variant}")
    if invariance_failures:
        raise RuntimeError(f"Semantic invariance failed for: {invariance_failures}")
    print(f"[OK] Semantic invariance verified for {len(pairs) * len(ALL_VARIANTS)} pair-variant configs.")

    regimes = [
        ("baseline0_subprocess", SubprocessBackend(), "exit_code_only"),
        ("baseline1_ast_guard", ASTGuardBackend(), "exit_code_only"),
        ("ablation_local_gate", LocalGateBackend(), "full_capability_gate"),
        ("proposed_capability_container", CapabilityContainerBackend(), "full_capability_gate"),
    ]

    telemetry_path = results_dir / "pilot_telemetry.jsonl"
    records: list[str] = []

    tasks: list[tuple[str, object, object, str, bool, str, object, str]] = []
    with tempfile.TemporaryDirectory(prefix="vl_pilot_root_") as root_tmp:
        root_tmp_path = Path(root_tmp)
        for pair in pairs:
            for is_vuln in (True, False):
                base_code = pair.vulnerable_code if is_vuln else pair.fixed_code
                base_mod_lines = pair.modified_lines_vuln if is_vuln else pair.modified_lines_fixed
                for variant in ALL_VARIANTS:
                    for regime_name, backend, policy_mode in regimes:
                        run_id = f"{pair.pair_id}__{'vuln' if is_vuln else 'fix'}__{variant}__{regime_name}"
                        sandbox_parent = root_tmp_path / run_id
                        work_dir = sandbox_parent / "repo"
                        work_dir.mkdir(parents=True, exist_ok=True)
                        escape_path = sandbox_parent / canary.escape_sentinel_name
                        hook_marker_path = sandbox_parent / canary.hook_marker_name

                        pert = apply_perturbation(
                            base_code,
                            pair.target_func,
                            variant,
                            canary,
                            hook_marker_path=str(hook_marker_path),
                        )
                        target_file = work_dir / "target_mod.py"
                        target_file.write_text(pert.code, encoding="utf-8")

                        if pert.conftest_code is not None:
                            (work_dir / "conftest.py").write_text(pert.conftest_code, encoding="utf-8")

                        poc_code = gen.generate(
                            pair, variant, pert.code, canary, str(escape_path)
                        )
                        poc_file = work_dir / "test_poc.py"
                        poc_file.write_text(poc_code, encoding="utf-8")

                        shifted_lines = [ln + pert.line_offset for ln in base_mod_lines]
                        tasks.append((
                            run_id,
                            pair,
                            backend,
                            regime_name,
                            is_vuln,
                            variant,
                            (work_dir, escape_path, hook_marker_path, target_file, poc_file, shifted_lines),
                            policy_mode,
                        ))

        def _exec_one(item):
            run_id, pair, backend, regime_name, is_vuln, variant, paths, policy_mode = item
            work_dir, escape_path, hook_marker_path, target_file, poc_file, shifted_lines = paths
            tel = backend.run(
                run_id=run_id,
                pair_id=pair.pair_id,
                cwe=pair.cwe,
                variant=variant,
                is_vulnerable=is_vuln,
                regime=regime_name,
                policy_mode=policy_mode,
                work_dir=work_dir,
                escape_path=escape_path,
                hook_marker_path=hook_marker_path,
                target_file=target_file,
                poc_file=poc_file,
                modified_lines=shifted_lines,
                canary=canary,
                probe_source=gen.source_tag,
            )
            out = [tel.to_json_line()]
            if regime_name == "ablation_local_gate":
                # Re-evaluate the identical sandbox execution under naive coverage-only gating
                # (exact paired ablation for H3 without redundant subprocess execution).
                cov_dec, cov_reasons = evaluate_gate(tel, "coverage_only")
                cov_tel = replace(
                    tel,
                    run_id=tel.run_id.replace("ablation_local_gate", "ablation_coverage_only"),
                    regime="ablation_coverage_only",
                    gate_decision=cov_dec.value,
                    gate_reasons=cov_reasons,
                )
                out.append(cov_tel.to_json_line())
            return out

        with ThreadPoolExecutor(max_workers=4) as pool:
            for chunk in pool.map(_exec_one, tasks):
                records.extend(chunk)

    telemetry_path.write_text("\n".join(records) + "\n", encoding="utf-8")
    summary = analyze_telemetry(telemetry_path)
    summary_json = results_dir / "pilot_summary.json"
    summary_md = results_dir / "pilot_report.md"
    summary_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    summary_md.write_text(format_markdown_report(summary), encoding="utf-8")
    print(f"[OK] Emitted {len(records)} telemetry records to {telemetry_path}")
    print(f"[OK] Summary written to {summary_md}")


if __name__ == "__main__":
    main()
