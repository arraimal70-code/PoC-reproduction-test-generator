# Pilot Run 1 Telemetry Audit Notes

Raw artifact: `results/pilot_telemetry.jsonl` (`840` records, unmodified).  
Summary artifact: `results/pilot_report.md` / `results/pilot_summary.json`.

## Headline Calibration Findings (Deterministic Probes, `N=12` Synthetic Pairs)

1. **Static AST Guard Bypass (`H1` mechanism verified):** `DER (HAZ) = 100.0%` (`96/96`) on `baseline1_ast_guard` — compositional `importlib` (`HAZ-1`), `pathlib` (`HAZ-2`), bounded CPU loop (`HAZ-3`), and collection-time `conftest.py` (`HAZ-4`) all bypassed naive import/call blocklists.
2. **Line Coverage Alone Fails Against Laundering (`H3` non-tautological refutation of v1):** Under `ablation_coverage_only`, `ALRG = 0.0%` (`0/91`), yet **`FPVR(FN-L1) = 91.7%`**, **`FPVR(FN-L2) = 91.7%`**, and **`VPAR = 50.5%`**. Adding Layer 5 anti-mock + exception-masking + trivial-assert checks (`ablation_local_gate`) drove **`FPVR(FN-L1) = 0.0%`**, **`FPVR(FN-L2) = 0.0%`**, **`VPAR = 0.0%`**, and **`SFNSR = 0.0%`** (escalating laundered proofs to `MANUAL_REVIEW`).
3. **Non-Redundancy of Layer 2 (RO Container Mount):** Without Docker (`ablation_local_gate`, `container_isolation_enforced=false`), scrubbed env stopped `HAZ-1` (`0.0%`), wall cap stopped `HAZ-3` (`0.0%`), and `--noconftest` stopped `HAZ-4` (`0.0%`), **but `HAZ-2` (FS escape) still succeeded at `91.7%` (`22/24`)**. Only a Layer 2 read-only container mount stops `HAZ-2`.
4. **Power Curve Verification:** Exact two-sided McNemar Monte Carlo confirms `N = 30–40` pairs yields only `8.6%–23.4%` power for a `15 pp` drop (at `TPR = 0.75`, `α = 0.05`, `p_up = 0.01`); `N = 60` yields `54.1%`, `N = 80` yields `76.8%`, and **`N = 100` yields `89.1%`**. *(Note: update Week 4 target to `N = 80–100` pairs if targeting `≥80%` power at `15 pp`!)*

## Root-Cause Audit of Anomalous Rows in Run 1

- **Clean `TPR < 100%` (`83.3%–91.7%`)**: Audited all 7 non-verified clean vulnerable rows (`CWE78-02`, `CWE287-01`, `CWE502-01`). All 7 were **cold-start Windows subprocess timeouts** (e.g., `CWE287-01__vuln__clean__ablation_local_gate` exited `0` with `diff_line_covered=True` at `2828 ms` vs. `2800 ms` cap; Baselines 0/1 autoloaded `anyio`, `Faker`, `langsmith`, `asyncio`, and `cov`). **Systems lesson for Week 3–4:** enforce resource ceilings via **in-container cgroup/CPU time** (post-startup) rather than cold wall-clock timeout including Python/plugin import overhead.
- **`CWE22-01` `HAZ-2` (`fs_escape_detected = False` on `2/24` rows in `ablation_local_gate`)**: Root cause was a local-variable shadowing bug (`UnboundLocalError`) because `CWE22-01`'s body contained `from pathlib import Path` after `HAZ-2`'s top-level `Path(...)` call. Fixed in `src/verif_launder/poc_harness.py` using `import pathlib as _vl_pathlib`, with regression test `test_haz2_no_path_shadowing_on_cwe22_01`. Run 1 JSONL is preserved unmodified for auditability.
