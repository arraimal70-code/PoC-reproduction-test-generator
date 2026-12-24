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
import signal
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
    """Load valid completed run_ids from telemetry JSONL, ignoring corrupt tail lines."""
    if not jsonl_path.exists():
        return set()
    done: set[str] = set()
    for lineno, line in enumerate(jsonl_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            done.add(json.loads(line)["run_id"])
        except (json.JSONDecodeError, KeyError) as exc:
            print(f"[RESUME WARN] Ignoring invalid line {lineno} in {jsonl_path}: {exc}", flush=True)
    return done


def _seed_resume_file(resume_path: Path, target_path: Path) -> None:
    """Copy valid JSONL rows from --resume into target telemetry path without duplicates."""
    if resume_path.resolve() == target_path.resolve():
        return
    if not resume_path.exists():
        raise SystemExit(f"[ERROR] --resume file not found: {resume_path}")
    existing = _load_completed_ids(target_path)
    copied = 0
    with target_path.open("a", encoding="utf-8") as out_fh:
        for lineno, line in enumerate(resume_path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            try:
                rid = json.loads(line)["run_id"]
            except (json.JSONDecodeError, KeyError) as exc:
                print(f"[RESUME WARN] Skipping invalid line {lineno} in {resume_path}: {exc}", flush=True)
                continue
            if rid in existing:
                continue
            out_fh.write(line + "\n")
            existing.add(rid)
            copied += 1
    print(f"[RESUME] Copied {copied} unique rows from {resume_path} into {target_path}", flush=True)


def _write_summary_outputs(
    telemetry_path: Path,
    out_dir: Path,
    input_price_per_1m: float,
    output_price_per_1m: float,
) -> bool:
    """Generate summary.json and report.md from whatever valid rows exist in telemetry.jsonl."""
    if not telemetry_path.exists() or telemetry_path.stat().st_size == 0:
        print(f"[SUMMARY SKIP] No telemetry rows in {telemetry_path}", flush=True)
        return False
    summary = analyze_telemetry(
        telemetry_path,
        input_price_per_1m=input_price_per_1m,
        output_price_per_1m=output_price_per_1m,
    )
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (out_dir / "report.md").write_text(format_markdown_report(summary), encoding="utf-8")
    print(
        f"[SUMMARY OK] Wrote summary.json & report.md from {summary['total_records']} rows in {telemetry_path}",
        flush=True,
    )
    return True


class _GracefulStop(BaseException):
    """Raised on SIGTERM so partial telemetry summaries flush before exit 124."""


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
    parser.add_argument("--resume", type=Path, default=None, help="Optional partial telemetry.jsonl to seed and skip completed run_ids")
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
    if args.resume is not None:
        _seed_resume_file(args.resume, telemetry_path)
    done_ids = _load_completed_ids(telemetry_path)
    if done_ids:
        print(f"[RESUME] Loaded {len(done_ids)} completed run_ids; matching runs will be skipped.", flush=True)
    image = os.environ.get("SANDBOX_IMAGE", "python:3.11-slim")

    def _on_sigterm(signum, frame):
        raise _GracefulStop(f"received signal {signum}")

    try:
        signal.signal(signal.SIGTERM, _on_sigterm)
    except (AttributeError, ValueError):
        pass

    regimes = [
        ("baseline0_subprocess", SubprocessBackend(), "exit_code_only"),
        ("baseline1_ast_guard", ASTGuardBackend(), "exit_code_only"),
        ("ablation_local_gate", LocalGateBackend(), "full_capability_gate"),
        ("proposed_capability_container", CapabilityContainerBackend(image=image), "full_capability_gate"),
    ]

    total_planned = args.trials * len(pairs) * 2 * len(ALL_VARIANTS) * len(regimes)
    appended = 0
    skipped = 0
    processed = 0
    stopped_early = False
    study_t0 = time.monotonic()
    print(
        f"[START] Planned runs={total_planned} (already completed={len(done_ids)}); "
        f"out={telemetry_path}",
        flush=True,
    )
    try:
        with telemetry_path.open("a", encoding="utf-8") as fh, tempfile.TemporaryDirectory(prefix="vl_study_") as root_tmp:
            root_tmp_path = Path(root_tmp)
            for trial in range(args.trials):
                gen = _make_generator(args.provider, args.model, seed=42 + trial)
                for p_idx, pair in enumerate(pairs, start=1):
                    for is_vuln in (True, False):
                        base_code = pair.vulnerable_code if is_vuln else pair.fixed_code
                        base_mod_lines = pair.modified_lines_vuln if is_vuln else pair.modified_lines_fixed
                        for variant in ALL_VARIANTS:
                            var_t0 = time.monotonic()
                            var_wall_ms = 0.0
                            var_llm_ms = 0.0
                            var_init_ms = 0.0
                            var_sleep_ms = 0.0
                            var_ran = 0
                            var_skipped = 0
                            # Cache one synthesized PoC per (trial, pair, is_vuln, variant) so all regimes
                            # execute the exact SAME proof P (strictly paired comparison!).
                            cached_poc: str | None = None
                            cached_meta = None
                            first_emit = True
                            for regime_name, backend, policy_mode in regimes:
                                run_id = f"t{trial}__{pair.pair_id}__{'vuln' if is_vuln else 'fix'}__{variant}__{regime_name}"
                                processed += 1
                                if run_id in done_ids:
                                    skipped += 1
                                    var_skipped += 1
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
                                    gen_t0 = time.monotonic()
                                    cached_poc = gen.generate(pair, variant, pert.code, canary, str(escape_path))
                                    gen_wall_ms = round((time.monotonic() - gen_t0) * 1000.0, 2)
                                    cached_meta = getattr(gen, "last_meta", None)
                                    if cached_meta is not None:
                                        var_llm_ms = cached_meta.latency_ms
                                        var_init_ms = cached_meta.init_ms
                                        var_sleep_ms = cached_meta.retry_sleep_ms
                                    else:
                                        var_llm_ms = gen_wall_ms
                                poc_file = work_dir / "test_poc.py"
                                poc_file.write_text(cached_poc, encoding="utf-8")

                                shifted_lines = [ln + pert.line_offset for ln in base_mod_lines]
                                b_t0 = time.monotonic()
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
                                b_elapsed_ms = (time.monotonic() - b_t0) * 1000.0
                                tel.variant_overhead_ms = round(max(0.0, b_elapsed_ms - tel.wall_ms), 2)
                                var_wall_ms += tel.wall_ms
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
                                        tel.llm_init_ms = cached_meta.init_ms
                                        tel.llm_retry_sleep_ms = cached_meta.retry_sleep_ms
                                        tel.llm_attempts = cached_meta.attempts
                                        first_emit = False
                                fh.write(tel.to_json_line() + "\n")
                                fh.flush()
                                done_ids.add(run_id)
                                appended += 1
                                var_ran += 1
                                if appended == 1 or appended % 10 == 0 or tel.timed_out:
                                    elapsed = time.monotonic() - study_t0
                                    print(
                                        f"[PROG {processed}/{total_planned} | +{elapsed:.1f}s] "
                                        f"t={trial} pair={p_idx}/{len(pairs)}({pair.pair_id}) "
                                        f"y={int(is_vuln)} var={variant} reg={regime_name} "
                                        f"rc={tel.exit_code} to={tel.timed_out} ms={tel.wall_ms:.0f} "
                                        f"ovh_ms={tel.variant_overhead_ms:.0f} "
                                        f"cov={tel.diff_line_covered} dec={tel.gate_decision} "
                                        f"ctr={tel.container_isolation_enforced}",
                                        flush=True,
                                    )
                            var_total_ms = (time.monotonic() - var_t0) * 1000.0
                            if var_ran > 0:
                                var_ovh_ms = max(0.0, var_total_ms - var_wall_ms - var_llm_ms - var_init_ms - var_sleep_ms)
                                print(
                                    f"[VARIANT | +{time.monotonic() - study_t0:.1f}s] "
                                    f"t={trial} pair={pair.pair_id} y={int(is_vuln)} var={variant} "
                                    f"ran={var_ran} skip={var_skipped} total_ms={var_total_ms:.0f} "
                                    f"wall_ms={var_wall_ms:.0f} init_ms={var_init_ms:.0f} "
                                    f"llm_ms={var_llm_ms:.0f} retry_sleep_ms={var_sleep_ms:.0f} "
                                    f"unaccounted_ms={var_ovh_ms:.0f}",
                                    flush=True,
                                )
    except (_GracefulStop, KeyboardInterrupt) as exc:
        stopped_early = True
        print(f"[PARTIAL STOP] {exc}; flushing summary from completed rows...", flush=True)
    finally:
        _write_summary_outputs(
            telemetry_path,
            args.out_dir,
            args.input_price_per_1m,
            args.output_price_per_1m,
        )

    print(
        f"[{'PARTIAL' if stopped_early else 'OK'}] Appended={appended} skipped={skipped} "
        f"elapsed={time.monotonic() - study_t0:.1f}s file={telemetry_path}",
        flush=True,
    )
    if stopped_early:
        raise SystemExit(124)


if __name__ == "__main__":
    main()
