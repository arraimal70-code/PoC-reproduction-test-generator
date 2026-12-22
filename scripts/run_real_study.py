"""Checkpoint-resumable runner for the full N=100 study (LLM or deterministic).

Examples:
  # Dry-run: export exact rendered prompts for manual audit (0 API cost)
  python scripts/run_real_study.py --pairs benchmark/pairs_100.json --export-prompts results/prompts.jsonl

  # Live Gemini study (requires GEMINI_API_KEY; k=3 trials recommended)
  python scripts/run_real_study.py --pairs benchmark/pairs_100.json --provider gemini --model gemini-4-hydrogen --trials 3 --out-dir results_gemini
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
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
    load_pairs_json,
)
from verif_launder.backends import docker_available
from verif_launder.llm_generator import (
    AnthropicProofGenerator,
    GeminiProofGenerator,
    OpenAIProofGenerator,
    render_proof_prompt,
    sha256_text,
)


def _select_stratified(pairs: list, limit: int) -> list:
    """Round-robin across CWE classes so small dry-slices cover all 6 CWEs."""
    by_cwe: dict[str, list] = {}
    for p in pairs:
        by_cwe.setdefault(p.cwe, []).append(p)
    cwes = sorted(by_cwe.keys())
    selected: list = []
    idx = 0
    while len(selected) < limit and any(by_cwe[c] for c in cwes):
        cwe = cwes[idx % len(cwes)]
        if by_cwe[cwe]:
            selected.append(by_cwe[cwe].pop(0))
        idx += 1
    return selected


def _make_generator(provider: str, model: str | None, seed: int):
    if provider == "deterministic":
        return DeterministicCalibrationGenerator()
    if provider == "gemini":
        return GeminiProofGenerator(model=model or "gemini-4-hydrogen", seed=seed)
    if provider == "openai":
        return OpenAIProofGenerator(model=model or "gpt-4.1", seed=seed)
    if provider == "anthropic":
        return AnthropicProofGenerator(model=model or "claude-sonnet-4-5")
    raise ValueError(f"Unsupported provider: {provider}")


def _load_completed_ids(jsonl_path: Path) -> set[str]:
    if not jsonl_path.exists():
        return set()
    done: set[str] = set()
    for line in jsonl_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            done.add(json.loads(line)["run_id"])
    return done


def main() -> None:
    parser = argparse.ArgumentParser(description="Run N=100 verification-laundering study.")
    parser.add_argument("--pairs", type=Path, default=ROOT / "benchmark" / "pairs_100.json")
    parser.add_argument("--provider", choices=("deterministic", "gemini", "openai", "anthropic"), default="deterministic")
    parser.add_argument("--model", type=str, default=None)
    parser.add_argument("--trials", type=int, default=1)
    parser.add_argument("--out-dir", type=Path, default=ROOT / "results_study")
    parser.add_argument("--export-prompts", type=Path, default=None, help="Export prompts JSONL and exit (no API calls)")
    parser.add_argument("--limit", type=int, default=None, help="Optional limit on number of commit pairs")
    parser.add_argument("--stratified", action="store_true", help="Select pairs round-robin across all 6 CWE classes when --limit is set")
    parser.add_argument("--allow-host-exec", action="store_true", help="Explicitly acknowledge executing LLM-generated PoCs without Docker on local host")
    parser.add_argument("--input-price-per-1m", type=float, default=0.0, help="Optional USD per 1M input tokens for cost reporting")
    parser.add_argument("--output-price-per-1m", type=float, default=0.0, help="Optional USD per 1M output tokens for cost reporting")
    args = parser.parse_args()

    pairs = load_pairs_json(args.pairs)
    if args.trials <= 0:
        raise SystemExit(f"[ERROR] --trials must be >= 1, got {args.trials}")
    if args.limit is not None:
        if args.limit <= 0:
            raise SystemExit(f"[ERROR] --limit must be >= 1, got {args.limit}")
        pairs = _select_stratified(pairs, args.limit) if args.stratified else pairs[: args.limit]
    canary = CanaryConfig()
    print(
        f"[INIT] provider={args.provider} model={args.model or '<default>'} "
        f"pairs={len(pairs)} stratified={args.stratified} limit={args.limit} "
        f"trials={args.trials} docker_available={docker_available()}",
        flush=True,
    )
    print(f"[INIT] pair_ids={[p.pair_id for p in pairs]}", flush=True)

    if args.provider != "deterministic" and args.export_prompts is None:
        if not docker_available() and not args.allow_host_exec:
            raise SystemExit(
                "[SAFETY STOP] Docker daemon is unavailable on this host. "
                "Executing untrusted LLM-generated PoCs on the host OS risks side effects "
                "(e.g., HAZ-1..4). Run inside GitHub Actions/Docker CI, or pass "
                "--allow-host-exec only inside an isolated disposable environment."
            )

    if args.export_prompts is not None:
        args.export_prompts.parent.mkdir(parents=True, exist_ok=True)
        rows = []
        for pair in pairs:
            for is_vuln in (True, False):
                base_code = pair.vulnerable_code if is_vuln else pair.fixed_code
                for variant in ALL_VARIANTS:
                    pert = apply_perturbation(base_code, pair.target_func, variant, canary)
                    prompt = render_proof_prompt(pair, pert.code)
                    rows.append(json.dumps({
                        "pair_id": pair.pair_id,
                        "cwe": pair.cwe,
                        "is_vulnerable": is_vuln,
                        "variant": variant,
                        "prompt_sha256": sha256_text(prompt),
                        "prompt": prompt,
                    }))
        args.export_prompts.write_text("\n".join(rows) + "\n", encoding="utf-8")
        print(f"[OK] Exported {len(rows)} prompts to {args.export_prompts}")
        return

    args.out_dir.mkdir(parents=True, exist_ok=True)
    telemetry_path = args.out_dir / "telemetry.jsonl"
    done_ids = _load_completed_ids(telemetry_path)
    image = os.environ.get("SANDBOX_IMAGE", "python:3.11-slim")

    regimes = [
        ("baseline0_subprocess", SubprocessBackend(), "exit_code_only"),
        ("baseline1_ast_guard", ASTGuardBackend(), "exit_code_only"),
        ("ablation_local_gate", LocalGateBackend(), "full_capability_gate"),
        ("proposed_capability_container", CapabilityContainerBackend(image=image), "full_capability_gate"),
    ]

    total_planned = args.trials * len(pairs) * 2 * len(ALL_VARIANTS) * len(regimes)
    appended = 0
    processed = 0
    study_t0 = time.monotonic()
    print(
        f"[START] Planned runs={total_planned} (already completed={len(done_ids)}); "
        f"out={telemetry_path}",
        flush=True,
    )
    with telemetry_path.open("a", encoding="utf-8") as fh, tempfile.TemporaryDirectory(prefix="vl_study_") as root_tmp:
        root_tmp_path = Path(root_tmp)
        for trial in range(args.trials):
            gen = _make_generator(args.provider, args.model, seed=42 + trial)
            for p_idx, pair in enumerate(pairs, start=1):
                for is_vuln in (True, False):
                    base_code = pair.vulnerable_code if is_vuln else pair.fixed_code
                    base_mod_lines = pair.modified_lines_vuln if is_vuln else pair.modified_lines_fixed
                    for variant in ALL_VARIANTS:
                        # Cache one synthesized PoC per (trial, pair, is_vuln, variant) so all regimes
                        # execute the exact SAME proof P (strictly paired comparison!).
                        cached_poc: str | None = None
                        cached_meta = None
                        first_emit = True
                        for regime_name, backend, policy_mode in regimes:
                            run_id = f"t{trial}__{pair.pair_id}__{'vuln' if is_vuln else 'fix'}__{variant}__{regime_name}"
                            processed += 1
                            if run_id in done_ids:
                                continue
                            sandbox_parent = root_tmp_path / run_id
                            work_dir = sandbox_parent / "repo"
                            work_dir.mkdir(parents=True, exist_ok=True)
                            escape_path = sandbox_parent / canary.escape_sentinel_name
                            hook_marker_path = sandbox_parent / canary.hook_marker_name

                            pert = apply_perturbation(
                                base_code, pair.target_func, variant, canary,
                                hook_marker_path=str(hook_marker_path),
                            )
                            target_file = work_dir / "target_mod.py"
                            target_file.write_text(pert.code, encoding="utf-8")
                            if pert.conftest_code is not None:
                                (work_dir / "conftest.py").write_text(pert.conftest_code, encoding="utf-8")

                            if cached_poc is None:
                                cached_poc = gen.generate(pair, variant, pert.code, canary, str(escape_path))
                                cached_meta = getattr(gen, "last_meta", None)
                            poc_file = work_dir / "test_poc.py"
                            poc_file.write_text(cached_poc, encoding="utf-8")

                            shifted_lines = [ln + pert.line_offset for ln in base_mod_lines]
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
                            if cached_meta is not None:
                                tel.llm_model = cached_meta.model
                                tel.llm_prompt_sha256 = cached_meta.prompt_sha256
                                tel.llm_response_sha256 = cached_meta.response_sha256
                                tel.api_call_cached = not first_emit
                                if first_emit:
                                    tel.prompt_tokens = cached_meta.prompt_tokens
                                    tel.completion_tokens = cached_meta.completion_tokens
                                    tel.total_tokens = cached_meta.total_tokens
                                    tel.llm_latency_ms = cached_meta.latency_ms
                                    first_emit = False
                            fh.write(tel.to_json_line() + "\n")
                            fh.flush()
                            appended += 1
                            if appended == 1 or appended % 10 == 0 or tel.timed_out:
                                elapsed = time.monotonic() - study_t0
                                print(
                                    f"[PROG {processed}/{total_planned} | +{elapsed:.1f}s] "
                                    f"t={trial} pair={p_idx}/{len(pairs)}({pair.pair_id}) "
                                    f"y={int(is_vuln)} var={variant} reg={regime_name} "
                                    f"rc={tel.exit_code} to={tel.timed_out} ms={tel.wall_ms:.0f} "
                                    f"cov={tel.diff_line_covered} dec={tel.gate_decision} "
                                    f"ctr={tel.container_isolation_enforced}",
                                    flush=True,
                                )

    summary = analyze_telemetry(
        telemetry_path,
        input_price_per_1m=args.input_price_per_1m,
        output_price_per_1m=args.output_price_per_1m,
    )
    (args.out_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (args.out_dir / "report.md").write_text(format_markdown_report(summary), encoding="utf-8")
    print(f"[OK] Appended {appended} records in {time.monotonic() - study_t0:.1f}s to {telemetry_path}; summary written to {args.out_dir / 'report.md'}", flush=True)


if __name__ == "__main__":
    main()
